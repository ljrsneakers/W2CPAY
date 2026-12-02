<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  ElMessage,
  ElMessageBox,
  type FormInstance,
  type FormItemRule,
  type FormRules,
} from 'element-plus'

import {
  activateWebhookEndpoint,
  disableWebhookEndpoint,
  getWebhookEndpoint,
  requestWebhookEndpointVerification,
  rotateWebhookEndpointSecret,
  WEBHOOK_ROTATE_GRACE_MAX_SECONDS,
  WEBHOOK_ROTATE_GRACE_MIN_SECONDS,
  type ActivateWebhookEndpointInput,
  type DisableWebhookEndpointInput,
  type RequestWebhookVerificationInput,
  type RotateWebhookSecretInput,
  type WebhookEndpoint,
} from '@/api/webhookEndpoints'
import { messageForApiError, toApiError } from '@/api/errors'
import { Permission } from '@/api/types'
import { promptForStepUpCode, StepUpCancelledError } from '@/components/stepUpController'
import { useAuthStore } from '@/stores/auth'
import WebhookSecretDialog from './WebhookSecretDialog.vue'
import {
  GRACE_SECONDS_PRESETS,
  isLikelyEndpointNo,
  isLikelyMerchantNo,
  isLikelyStoreNo,
  isLikelyVerificationId,
  webhookStatusMeta,
} from './format'

// Webhook 端点查询/详情页：后端只提供“按 endpoint_no 取单个”的只读端点（无列表端点），
// 因此本页在“商户 + 门店”范围内，按 endpoint_no 查询单个端点并展示全部非密字段；
// 并在此承载完整的写生命周期（发起验证 → 激活 → 轮换密钥 / 停用）。
// 写命令全部为高风险：走 Step-up（TOTP）+ 乐观锁 CAS（expected_version）+ 内容寻址幂等键，
// RBAC 为 store.write（后端 permissionWebhookEndpointWrite="store.write"，并无 webhook.write）。
// 查询范围（merchant_no / store_no / endpoint_no）同步到 URL query 以支持深链与刷新。
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

// 查询范围（可由 URL query 预填，便于深链）。
const scope = reactive({
  merchantNo: typeof route.query.merchant_no === 'string' ? route.query.merchant_no : '',
  storeNo: typeof route.query.store_no === 'string' ? route.query.store_no : '',
  endpointNo: typeof route.query.endpoint_no === 'string' ? route.query.endpoint_no : '',
})

const endpoint = ref<WebhookEndpoint | null>(null)
const loading = ref(false)
const loaded = ref(false)

// 最近一次“发起验证”返回的 verification_id（UUID，约 10 分钟有效），供随后“激活”回传。
// 仅存于内存，用于预填激活弹窗；不做持久化。
const lastVerificationId = ref('')

const scopeValid = computed(
  () =>
    isLikelyMerchantNo(scope.merchantNo.trim()) &&
    isLikelyStoreNo(scope.storeNo.trim()) &&
    isLikelyEndpointNo(scope.endpointNo.trim()),
)

const statusMeta = computed(() => webhookStatusMeta(endpoint.value?.status ?? ''))
const currentStatus = computed(() => endpoint.value?.status ?? '')

// 写权限门控：后端写生命周期统一要求 store.write（并非 webhook.write）。
const canWrite = computed(() => auth.hasAllPermissions([Permission.StoreWrite]))

// 状态感知的按钮可用性（最终以后端状态机为准，这里只做即时可用性提示）：
//   - 发起验证 / 激活：仅在 PENDING_VERIFY（待验证）时可用；
//   - 轮换密钥：非 DISABLED 且已有密钥（secret_version>=1）时可用；
//   - 停用：非 DISABLED 时可用（破坏性）。
const canRequestVerification = computed(
  () => canWrite.value && !!endpoint.value && currentStatus.value === 'PENDING_VERIFY',
)
const canActivate = computed(
  () => canWrite.value && !!endpoint.value && currentStatus.value === 'PENDING_VERIFY',
)
const canRotate = computed(
  () =>
    canWrite.value &&
    !!endpoint.value &&
    currentStatus.value !== 'DISABLED' &&
    (endpoint.value?.secret_version ?? 0) >= 1,
)
const canDisable = computed(
  () => canWrite.value && !!endpoint.value && currentStatus.value !== 'DISABLED',
)

async function load(): Promise<void> {
  const merchantNo = scope.merchantNo.trim()
  const storeNo = scope.storeNo.trim()
  const endpointNo = scope.endpointNo.trim()
  loading.value = true
  try {
    endpoint.value = await getWebhookEndpoint(merchantNo, storeNo, endpointNo)
    loaded.value = true
  } catch (error) {
    const apiError = toApiError(error)
    // 403：无权访问，跳转统一的 ForbiddenView。
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    // 404（RESOURCE_NOT_FOUND）与 400（INVALID_REQUEST）等，统一走中文文案提示；
    // 清空上次结果，避免展示过期数据。
    endpoint.value = null
    loaded.value = true
    ElMessage.error(messageForApiError(apiError))
  } finally {
    loading.value = false
  }
}

function onQuery(): void {
  if (!scopeValid.value) {
    ElMessage.warning('请填写合法的商户编号（m_…）、门店编号（s_…）与端点编号（whep_…）')
    return
  }
  // 切换查询目标时清空上次的 verification_id，避免误用到别的端点。
  lastVerificationId.value = ''
  // 把当前范围同步到 URL query，便于深链与刷新。
  void router.replace({
    name: 'webhook-endpoint',
    query: {
      merchant_no: scope.merchantNo.trim(),
      store_no: scope.storeNo.trim(),
      endpoint_no: scope.endpointNo.trim(),
    },
  })
  void load()
}

// 当前范围（去空白），写命令统一从这里取，避免与输入框中未提交的编辑串味。
function currentScope(): { merchantNo: string; storeNo: string; endpointNo: string } {
  return {
    merchantNo: scope.merchantNo.trim(),
    storeNo: scope.storeNo.trim(),
    endpointNo: scope.endpointNo.trim(),
  }
}

// 写命令统一的 reason 校验（对齐后端 validAdminWriteReason：1..500，这里用 512 上限与其它页一致，
// 由后端做最终裁决；实际填写建议 <=500）。
const reasonRule: FormItemRule[] = [
  {
    required: true,
    validator: (_rule, value: string, callback) => {
      const trimmed = (value ?? '').trim()
      if (trimmed.length < 1 || trimmed.length > 500) {
        callback(new Error('操作原因需为 1-500 个字符'))
        return
      }
      callback()
    },
    trigger: 'blur',
  },
]

// 写命令的通用错误处理：Step-up 取消给出中性提示；其余走中文文案；
// 409（WEBHOOK_ENDPOINT_CONFLICT，状态/版本冲突）时关闭弹窗并刷新为最新数据以便重试。
async function handleWriteError(
  error: unknown,
  cancelledMessage: string,
  closeDialog: () => void,
): Promise<void> {
  if (error instanceof StepUpCancelledError) {
    ElMessage.info(cancelledMessage)
    return
  }
  const apiError = toApiError(error)
  ElMessage.error(messageForApiError(apiError))
  if (apiError.isConflict) {
    closeDialog()
    await load()
  }
}

// ---- 发起验证（request-verification）----
const verifyVisible = ref(false)
const verifySubmitting = ref(false)
const verifyFormRef = ref<FormInstance>()
const verifyForm = reactive<{ reason: string }>({ reason: '' })
const verifyRules: FormRules<{ reason: string }> = { reason: reasonRule }

function openVerify(): void {
  verifyForm.reason = ''
  verifyVisible.value = true
}

async function onVerifySubmit(): Promise<void> {
  const current = endpoint.value
  const instance = verifyFormRef.value
  if (!current || !instance) {
    return
  }
  const valid = await instance.validate().catch(() => false)
  if (!valid) {
    return
  }
  const { merchantNo, storeNo, endpointNo } = currentScope()
  const input: RequestWebhookVerificationInput = {
    expected_version: current.version,
    reason: verifyForm.reason.trim(),
  }
  verifySubmitting.value = true
  try {
    const result = await requestWebhookEndpointVerification(
      merchantNo,
      storeNo,
      endpointNo,
      input,
      promptForStepUpCode,
    )
    // 记录 verification_id 供“激活”回传，并刷新端点以获取最新 version。
    lastVerificationId.value = result.verification_id
    verifyVisible.value = false
    ElMessage.success('已发起端点验证，请在有效期内完成“激活”')
    await load()
  } catch (error) {
    await handleWriteError(error, '已取消二次验证，未发起验证', () => {
      verifyVisible.value = false
    })
  } finally {
    verifySubmitting.value = false
  }
}

// ---- 激活（activate）----
const activateVisible = ref(false)
const activateSubmitting = ref(false)
const activateFormRef = ref<FormInstance>()
const activateForm = reactive<{ verificationId: string; reason: string }>({
  verificationId: '',
  reason: '',
})
const activateRules: FormRules<{ verificationId: string; reason: string }> = {
  verificationId: [
    {
      required: true,
      validator: (_rule, value: string, callback) => {
        if (!isLikelyVerificationId((value ?? '').trim())) {
          callback(new Error('验证 ID 需为 UUID（由“发起验证”返回；8-4-4-4-12 十六进制）'))
          return
        }
        callback()
      },
      trigger: 'blur',
    },
  ],
  reason: reasonRule,
}

function openActivate(): void {
  // 预填最近一次“发起验证”返回的 verification_id（若有），也允许手工粘贴。
  activateForm.verificationId = lastVerificationId.value
  activateForm.reason = ''
  activateVisible.value = true
}

async function onActivateSubmit(): Promise<void> {
  const current = endpoint.value
  const instance = activateFormRef.value
  if (!current || !instance) {
    return
  }
  const valid = await instance.validate().catch(() => false)
  if (!valid) {
    return
  }
  const { merchantNo, storeNo, endpointNo } = currentScope()
  const input: ActivateWebhookEndpointInput = {
    expected_version: current.version,
    verification_id: activateForm.verificationId.trim(),
    reason: activateForm.reason.trim(),
  }
  activateSubmitting.value = true
  try {
    const result = await activateWebhookEndpoint(
      merchantNo,
      storeNo,
      endpointNo,
      input,
      promptForStepUpCode,
    )
    endpoint.value = result.endpoint
    lastVerificationId.value = ''
    activateVisible.value = false
    ElMessage.success('Webhook 端点已激活')
  } catch (error) {
    await handleWriteError(error, '已取消二次验证，未激活端点', () => {
      activateVisible.value = false
    })
  } finally {
    activateSubmitting.value = false
  }
}

// ---- 轮换密钥（rotate-secret）----
const rotateVisible = ref(false)
const rotateSubmitting = ref(false)
const rotateFormRef = ref<FormInstance>()
// graceChoice 存字符串（预设秒值的字符串 或 'custom'）；'custom' 时用 customGrace 数值。
const rotateForm = reactive<{ graceChoice: string; customGrace: number; reason: string }>({
  graceChoice: String(GRACE_SECONDS_PRESETS[0]?.seconds ?? WEBHOOK_ROTATE_GRACE_MIN_SECONDS),
  customGrace: WEBHOOK_ROTATE_GRACE_MIN_SECONDS,
  reason: '',
})
const rotateRules: FormRules<{ reason: string }> = { reason: reasonRule }

function openRotate(): void {
  rotateForm.graceChoice = String(GRACE_SECONDS_PRESETS[0]?.seconds ?? WEBHOOK_ROTATE_GRACE_MIN_SECONDS)
  rotateForm.customGrace = WEBHOOK_ROTATE_GRACE_MIN_SECONDS
  rotateForm.reason = ''
  rotateVisible.value = true
}

// 解析出最终 grace_seconds；返回 { ok, value?, error? }（后端边界 60..86400）。
function resolveGraceSeconds(): { ok: boolean; value?: number; error?: string } {
  const seconds =
    rotateForm.graceChoice === 'custom' ? Number(rotateForm.customGrace) : Number(rotateForm.graceChoice)
  if (!Number.isInteger(seconds)) {
    return { ok: false, error: '旧密钥宽限期需为整数秒' }
  }
  if (seconds < WEBHOOK_ROTATE_GRACE_MIN_SECONDS || seconds > WEBHOOK_ROTATE_GRACE_MAX_SECONDS) {
    return {
      ok: false,
      error: `旧密钥宽限期需在 ${WEBHOOK_ROTATE_GRACE_MIN_SECONDS}..${WEBHOOK_ROTATE_GRACE_MAX_SECONDS} 秒之间`,
    }
  }
  return { ok: true, value: seconds }
}

async function onRotateSubmit(): Promise<void> {
  const current = endpoint.value
  const instance = rotateFormRef.value
  if (!current || !instance) {
    return
  }
  const valid = await instance.validate().catch(() => false)
  if (!valid) {
    return
  }
  const grace = resolveGraceSeconds()
  if (!grace.ok || grace.value == null) {
    ElMessage.error(grace.error ?? '旧密钥宽限期无效')
    return
  }
  const { merchantNo, storeNo, endpointNo } = currentScope()
  const input: RotateWebhookSecretInput = {
    expected_version: current.version,
    grace_seconds: grace.value,
    reason: rotateForm.reason.trim(),
  }
  rotateSubmitting.value = true
  try {
    const result = await rotateWebhookEndpointSecret(
      merchantNo,
      storeNo,
      endpointNo,
      input,
      promptForStepUpCode,
    )
    // 无论是否披露明文，都用返回的端点刷新（secret_version / version 已变化）。
    endpoint.value = result.endpoint
    rotateVisible.value = false

    if (result.secret_disclosed && result.webhook_secret) {
      // 轮换成功：以一次性弹窗展示新的明文签名密钥。
      disclosedEndpointNo.value = result.endpoint.endpoint_no
      disclosedSecret.value = result.webhook_secret
      disclosedSecretVersion.value = result.endpoint.secret_version
      secretDialogVisible.value = true
      return
    }

    // 幂等重放：新明文不再返回。提示补救路径。
    await ElMessageBox.alert(
      '检测到与既有请求完全相同的提交（幂等重放），后端未再次返回新的明文签名密钥。' +
        '若你未保存过本次轮换的明文，请再次“轮换密钥”以获取新值并更新消费方。',
      '轮换已完成（未返回明文）',
      { type: 'warning', confirmButtonText: '知道了' },
    ).catch(() => undefined)
  } catch (error) {
    await handleWriteError(error, '已取消二次验证，未轮换密钥', () => {
      rotateVisible.value = false
    })
  } finally {
    rotateSubmitting.value = false
  }
}

// ---- 停用（disable，破坏性）----
const disableVisible = ref(false)
const disableSubmitting = ref(false)
const disableFormRef = ref<FormInstance>()
const disableForm = reactive<{ reason: string }>({ reason: '' })
const disableRules: FormRules<{ reason: string }> = { reason: reasonRule }

function openDisable(): void {
  disableForm.reason = ''
  disableVisible.value = true
}

async function onDisableSubmit(): Promise<void> {
  const current = endpoint.value
  const instance = disableFormRef.value
  if (!current || !instance) {
    return
  }
  const valid = await instance.validate().catch(() => false)
  if (!valid) {
    return
  }
  const { merchantNo, storeNo, endpointNo } = currentScope()
  const input: DisableWebhookEndpointInput = {
    expected_version: current.version,
    reason: disableForm.reason.trim(),
  }
  disableSubmitting.value = true
  try {
    const result = await disableWebhookEndpoint(
      merchantNo,
      storeNo,
      endpointNo,
      input,
      promptForStepUpCode,
    )
    endpoint.value = result.endpoint
    disableVisible.value = false
    ElMessage.success('Webhook 端点已停用，将停止投递')
  } catch (error) {
    await handleWriteError(error, '已取消二次验证，未停用端点', () => {
      disableVisible.value = false
    })
  } finally {
    disableSubmitting.value = false
  }
}

// ---- 一次性明文签名密钥披露（供轮换复用）----
const secretDialogVisible = ref(false)
const disclosedEndpointNo = ref('')
const disclosedSecret = ref('')
const disclosedSecretVersion = ref(0)

function onSecretAcknowledged(): void {
  // 立即清空内存中的明文。
  secretDialogVisible.value = false
  disclosedSecret.value = ''
  ElMessage.success('新签名密钥已生效（旧密钥在宽限期后失效）')
}

function goCreate(): void {
  // 带上当前范围里的商户/门店，便于创建页预填归属。
  router.push({
    name: 'webhook-endpoint-create',
    query: { merchant_no: scope.merchantNo.trim(), store_no: scope.storeNo.trim() },
  })
}

onMounted(() => {
  // 深链带入完整且合法的范围时自动查询。
  if (scopeValid.value) {
    void load()
  }
})
</script>

<template>
  <div class="webhook-endpoint">
    <div class="webhook-endpoint__head">
      <h2 class="webhook-endpoint__title">Webhook 端点</h2>
      <el-button v-if="canWrite" type="primary" @click="goCreate">创建端点</el-button>
    </div>

    <el-card shadow="never" class="webhook-endpoint__scope">
      <div class="webhook-endpoint__scope-row">
        <el-input
          v-model="scope.merchantNo"
          class="webhook-endpoint__scope-input"
          placeholder="商户编号 m_…"
          clearable
          @keyup.enter="onQuery"
        />
        <el-input
          v-model="scope.storeNo"
          class="webhook-endpoint__scope-input"
          placeholder="门店编号 s_…"
          clearable
          @keyup.enter="onQuery"
        />
        <el-input
          v-model="scope.endpointNo"
          class="webhook-endpoint__scope-input"
          placeholder="端点编号 whep_…"
          clearable
          @keyup.enter="onQuery"
        />
        <el-button type="primary" :loading="loading" @click="onQuery">查询</el-button>
      </div>
      <div class="webhook-endpoint__scope-tip">
        Webhook 端点归属于具体门店，请填写商户编号、门店编号与端点编号后查询单个端点。
      </div>
    </el-card>

    <el-alert
      class="webhook-endpoint__note"
      type="info"
      :closable="false"
      show-icon
      title="出于安全约定，本页仅展示非敏感字段，绝不返回明文 Webhook 密钥；轮换成功时新密钥仅显示一次。"
    />

    <el-card v-if="loaded && endpoint" v-loading="loading" shadow="never">
      <div class="webhook-endpoint__actions">
        <el-button
          v-if="canRequestVerification"
          type="primary"
          plain
          @click="openVerify"
        >
          发起验证
        </el-button>
        <el-button v-if="canActivate" type="success" plain @click="openActivate">激活</el-button>
        <el-button v-if="canRotate" type="warning" plain @click="openRotate">轮换密钥</el-button>
        <el-button v-if="canDisable" type="danger" plain @click="openDisable">停用</el-button>
      </div>

      <el-alert
        v-if="lastVerificationId"
        class="webhook-endpoint__verify-hint"
        type="success"
        :closable="false"
        show-icon
      >
        <template #default>
          已发起验证，verification_id（约 10 分钟内有效）：
          <span class="webhook-endpoint__mono">{{ lastVerificationId }}</span>
          。请点击“激活”在有效期内完成激活。
        </template>
      </el-alert>

      <el-descriptions :column="2" border>
        <el-descriptions-item label="端点编号（endpoint_no）" :span="2">
          <span class="webhook-endpoint__mono">{{ endpoint.endpoint_no }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="回调 URL" :span="2">
          <span class="webhook-endpoint__mono">{{ endpoint.url }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="描述" :span="2">
          <span v-if="endpoint.description">{{ endpoint.description }}</span>
          <span v-else class="webhook-endpoint__muted">—</span>
        </el-descriptions-item>
        <el-descriptions-item label="状态">
          <el-tag :type="statusMeta.type" effect="plain">{{ statusMeta.label }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="是否默认端点">
          <el-tag v-if="endpoint.is_default" type="success" effect="plain">是</el-tag>
          <span v-else class="webhook-endpoint__muted">否</span>
        </el-descriptions-item>
        <el-descriptions-item label="密钥版本（secret_version）">
          {{ endpoint.secret_version }}
        </el-descriptions-item>
        <el-descriptions-item label="版本（version）">{{ endpoint.version }}</el-descriptions-item>
      </el-descriptions>
    </el-card>

    <el-empty
      v-else-if="loaded && !loading"
      description="未找到该 Webhook 端点，请核对商户、门店与端点编号"
    />
    <el-empty v-else-if="!loaded" description="请填写商户、门店与端点编号后点击“查询”" />

    <!-- 发起验证弹窗 -->
    <el-dialog
      v-model="verifyVisible"
      title="发起端点验证"
      width="520px"
      :close-on-click-modal="false"
    >
      <el-alert
        class="webhook-endpoint__dialog-note"
        type="info"
        :closable="false"
        show-icon
        title="将对当前端点发起所有权验证（需二次验证）。成功后会返回一个有效期约 10 分钟的 verification_id，请随后在其有效期内“激活”。"
      />
      <p class="webhook-endpoint__confirm">
        目标端点：<span class="webhook-endpoint__mono">{{ endpoint?.endpoint_no }}</span>
      </p>
      <el-form
        ref="verifyFormRef"
        :model="verifyForm"
        :rules="verifyRules"
        label-width="90px"
        :disabled="verifySubmitting"
        @submit.prevent
      >
        <el-form-item label="操作原因" prop="reason">
          <el-input
            v-model="verifyForm.reason"
            type="textarea"
            :rows="3"
            maxlength="500"
            show-word-limit
            placeholder="记录本次发起验证的业务原因（将写入审计日志）"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button :disabled="verifySubmitting" @click="verifyVisible = false">取消</el-button>
        <el-button type="primary" :loading="verifySubmitting" @click="onVerifySubmit">
          提交并二次验证
        </el-button>
      </template>
    </el-dialog>

    <!-- 激活弹窗 -->
    <el-dialog v-model="activateVisible" title="激活端点" width="540px" :close-on-click-modal="false">
      <el-alert
        class="webhook-endpoint__dialog-note"
        type="info"
        :closable="false"
        show-icon
        title="激活需回传一个有效的 verification_id（由“发起验证”返回、约 10 分钟内有效）。激活成功后端点状态变为“已启用”，开始投递。"
      />
      <p class="webhook-endpoint__confirm">
        目标端点：<span class="webhook-endpoint__mono">{{ endpoint?.endpoint_no }}</span>
      </p>
      <el-form
        ref="activateFormRef"
        :model="activateForm"
        :rules="activateRules"
        label-width="110px"
        :disabled="activateSubmitting"
        @submit.prevent
      >
        <el-form-item label="验证 ID" prop="verificationId">
          <el-input
            v-model="activateForm.verificationId"
            placeholder="verification_id（UUID，由“发起验证”返回）"
          />
        </el-form-item>
        <el-form-item label="操作原因" prop="reason">
          <el-input
            v-model="activateForm.reason"
            type="textarea"
            :rows="3"
            maxlength="500"
            show-word-limit
            placeholder="记录本次激活的业务原因（将写入审计日志）"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button :disabled="activateSubmitting" @click="activateVisible = false">取消</el-button>
        <el-button type="success" :loading="activateSubmitting" @click="onActivateSubmit">
          提交并二次验证
        </el-button>
      </template>
    </el-dialog>

    <!-- 轮换密钥弹窗 -->
    <el-dialog
      v-model="rotateVisible"
      title="轮换签名密钥"
      width="560px"
      :close-on-click-modal="false"
    >
      <el-alert
        class="webhook-endpoint__dialog-note"
        type="warning"
        :closable="false"
        show-icon
        title="轮换将生成新的签名密钥；新明文仅在成功后显示一次。旧密钥将在你设置的宽限期内继续有效，以便消费方平滑切换。"
      />
      <p class="webhook-endpoint__confirm">
        目标端点：<span class="webhook-endpoint__mono">{{ endpoint?.endpoint_no }}</span>
      </p>
      <el-form
        ref="rotateFormRef"
        :model="rotateForm"
        :rules="rotateRules"
        label-width="120px"
        :disabled="rotateSubmitting"
        @submit.prevent
      >
        <el-form-item label="旧密钥宽限期">
          <el-select v-model="rotateForm.graceChoice" style="width: 260px">
            <el-option
              v-for="preset in GRACE_SECONDS_PRESETS"
              :key="preset.seconds"
              :label="preset.label"
              :value="String(preset.seconds)"
            />
            <el-option label="自定义（秒）…" value="custom" />
          </el-select>
          <el-input-number
            v-if="rotateForm.graceChoice === 'custom'"
            v-model="rotateForm.customGrace"
            :min="WEBHOOK_ROTATE_GRACE_MIN_SECONDS"
            :max="WEBHOOK_ROTATE_GRACE_MAX_SECONDS"
            :step="60"
            style="margin-left: 12px"
          />
          <div class="webhook-endpoint__hint">
            宽限期范围 {{ WEBHOOK_ROTATE_GRACE_MIN_SECONDS }}..{{ WEBHOOK_ROTATE_GRACE_MAX_SECONDS }} 秒。
          </div>
        </el-form-item>
        <el-form-item label="操作原因" prop="reason">
          <el-input
            v-model="rotateForm.reason"
            type="textarea"
            :rows="3"
            maxlength="500"
            show-word-limit
            placeholder="记录本次轮换的业务原因（将写入审计日志；请勿填写任何密钥/口令）"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button :disabled="rotateSubmitting" @click="rotateVisible = false">取消</el-button>
        <el-button type="warning" :loading="rotateSubmitting" @click="onRotateSubmit">
          提交并二次验证
        </el-button>
      </template>
    </el-dialog>

    <!-- 停用弹窗（破坏性，二次确认）-->
    <el-dialog v-model="disableVisible" title="停用端点" width="520px" :close-on-click-modal="false">
      <el-alert
        class="webhook-endpoint__dialog-note"
        type="error"
        :closable="false"
        show-icon
        title="停用后该端点将立即停止接收投递。请确认相关集成已切换到其它端点后再执行。"
      />
      <p class="webhook-endpoint__confirm">
        即将停用：<span class="webhook-endpoint__mono">{{ endpoint?.endpoint_no }}</span>
      </p>
      <el-form
        ref="disableFormRef"
        :model="disableForm"
        :rules="disableRules"
        label-width="90px"
        :disabled="disableSubmitting"
        @submit.prevent
      >
        <el-form-item label="操作原因" prop="reason">
          <el-input
            v-model="disableForm.reason"
            type="textarea"
            :rows="3"
            maxlength="500"
            show-word-limit
            placeholder="记录本次停用的业务原因（将写入审计日志）"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button :disabled="disableSubmitting" @click="disableVisible = false">取消</el-button>
        <el-button type="danger" :loading="disableSubmitting" @click="onDisableSubmit">
          确认停用
        </el-button>
      </template>
    </el-dialog>

    <!-- 轮换成功后的一次性明文密钥披露 -->
    <WebhookSecretDialog
      :visible="secretDialogVisible"
      title="签名密钥轮换成功"
      :endpoint-no="disclosedEndpointNo"
      :secret="disclosedSecret"
      :secret-version="disclosedSecretVersion"
      @confirm="onSecretAcknowledged"
    />
  </div>
</template>

<style scoped>
.webhook-endpoint__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.webhook-endpoint__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.webhook-endpoint__scope {
  margin-bottom: 16px;
}
.webhook-endpoint__scope-row {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.webhook-endpoint__scope-input {
  max-width: 260px;
}
.webhook-endpoint__scope-tip {
  margin-top: 10px;
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
.webhook-endpoint__note {
  margin-bottom: 16px;
}
.webhook-endpoint__actions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 16px;
}
.webhook-endpoint__verify-hint {
  margin-bottom: 16px;
}
.webhook-endpoint__mono {
  font-family: var(--el-font-family-mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
  font-size: 13px;
  word-break: break-all;
}
.webhook-endpoint__muted {
  color: var(--el-text-color-secondary);
}
.webhook-endpoint__dialog-note {
  margin-bottom: 12px;
}
.webhook-endpoint__confirm {
  margin: 0 0 12px;
  font-size: 13px;
  color: var(--el-text-color-regular);
}
.webhook-endpoint__hint {
  margin-top: 6px;
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
</style>
