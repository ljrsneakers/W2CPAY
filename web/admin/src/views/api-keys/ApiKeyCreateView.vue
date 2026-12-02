<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox, type FormInstance, type FormRules } from 'element-plus'

import {
  createApiKey,
  API_KEY_ISSUABLE_PERMISSION,
  type CreateApiKeyInput,
} from '@/api/apiKeys'
import { messageForApiError } from '@/api/errors'
import { promptForStepUpCode, StepUpCancelledError } from '@/components/stepUpController'
import ApiKeySecretDialog from './ApiKeySecretDialog.vue'
import {
  apiKeyPermissionLabel,
  isLikelyCidr,
  isLikelyMerchantNo,
  isLikelyStoreNo,
  MAX_ALLOWED_IPS,
  toCanonicalRfc3339,
} from './format'

// 创建 API 密钥：门店归属 + 权限(固定) + 允许 IP + 过期时间 + 原因 →
// 提交触发 Step-up（TOTP）→ 成功后以一次性弹窗展示明文密钥。
const route = useRoute()
const router = useRouter()

// 从 query 预填门店归属（可由列表页“创建密钥”带入）。
const initialMerchantNo = typeof route.query.merchant_no === 'string' ? route.query.merchant_no : ''
const initialStoreNo = typeof route.query.store_no === 'string' ? route.query.store_no : ''

type ExpiryChoice = 'never' | '30' | '90' | '180' | '365' | 'custom'

interface CreateForm {
  merchantNo: string
  storeNo: string
  allowedIps: string[]
  expiryChoice: ExpiryChoice
  customExpiry: string
  reason: string
}

const form = reactive<CreateForm>({
  merchantNo: initialMerchantNo,
  storeNo: initialStoreNo,
  allowedIps: [],
  expiryChoice: 'never',
  customExpiry: '',
  reason: '',
})

const formRef = ref<FormInstance>()
const submitting = ref(false)

// 一次性密钥弹窗状态。confirm 后立即清空内存中的明文。
const secretDialogVisible = ref(false)
const createdKeyId = ref('')
const createdSecret = ref('')
const createdFingerprint = ref('')

const rules: FormRules<CreateForm> = {
  merchantNo: [
    {
      required: true,
      validator: (_rule, value: string, callback) => {
        if (!isLikelyMerchantNo((value ?? '').trim())) {
          callback(new Error('商户编号形如 m_xxx（3-32 位字母/数字/下划线）'))
          return
        }
        callback()
      },
      trigger: 'blur',
    },
  ],
  storeNo: [
    {
      required: true,
      validator: (_rule, value: string, callback) => {
        if (!isLikelyStoreNo((value ?? '').trim())) {
          callback(new Error('门店编号形如 s_xxx（3-32 位字母/数字/下划线）'))
          return
        }
        callback()
      },
      trigger: 'blur',
    },
  ],
  reason: [
    {
      required: true,
      validator: (_rule, value: string, callback) => {
        const trimmed = (value ?? '').trim()
        if (trimmed.length < 1 || trimmed.length > 512) {
          callback(new Error('操作原因需为 1-512 个字符'))
          return
        }
        callback()
      },
      trigger: 'blur',
    },
  ],
}

// 依据过期选择解析出规范 expires_at；返回 { ok, value?, error? }。
function resolveExpiresAt(): { ok: boolean; value?: string; error?: string } {
  switch (form.expiryChoice) {
    case 'never':
      return { ok: true, value: undefined }
    case 'custom': {
      if (!form.customExpiry) {
        return { ok: false, error: '请选择自定义过期时间' }
      }
      const date = new Date(form.customExpiry)
      if (Number.isNaN(date.getTime())) {
        return { ok: false, error: '自定义过期时间无效' }
      }
      if (date.getTime() <= Date.now()) {
        return { ok: false, error: '过期时间必须晚于当前时刻' }
      }
      return { ok: true, value: toCanonicalRfc3339(date) }
    }
    default: {
      const days = Number(form.expiryChoice)
      const date = new Date(Date.now() + days * 24 * 60 * 60 * 1000)
      return { ok: true, value: toCanonicalRfc3339(date) }
    }
  }
}

function validateAllowedIps(): string | null {
  if (form.allowedIps.length > MAX_ALLOWED_IPS) {
    return `允许 IP 最多 ${MAX_ALLOWED_IPS} 条`
  }
  for (const entry of form.allowedIps) {
    if (!isLikelyCidr(entry)) {
      return `“${entry}” 不是合法的 CIDR（需带前缀长度，如 203.0.113.0/24）`
    }
  }
  return null
}

async function onSubmit(): Promise<void> {
  const instance = formRef.value
  if (!instance) {
    return
  }
  const valid = await instance.validate().catch(() => false)
  if (!valid) {
    return
  }

  const ipError = validateAllowedIps()
  if (ipError) {
    ElMessage.error(ipError)
    return
  }
  const expiry = resolveExpiresAt()
  if (!expiry.ok) {
    ElMessage.error(expiry.error ?? '过期时间无效')
    return
  }

  const merchantNo = form.merchantNo.trim()
  const storeNo = form.storeNo.trim()
  const input: CreateApiKeyInput = {
    // 后端 HTTP 边界只放行 payment_intent.create 这一个权限，固定发送。
    permissions: [API_KEY_ISSUABLE_PERMISSION],
    allowed_ips: form.allowedIps.map((ip) => ip.trim()),
    reason: form.reason.trim(),
  }
  if (expiry.value) {
    input.expires_at = expiry.value
  }

  submitting.value = true
  try {
    const result = await createApiKey(merchantNo, storeNo, input, promptForStepUpCode)

    if (result.secret_disclosed && result.api_secret) {
      // 全新创建：以一次性弹窗展示明文。
      createdKeyId.value = result.api_key.key_id
      createdSecret.value = result.api_secret
      createdFingerprint.value = result.api_key.secret_fingerprint
      secretDialogVisible.value = true
      return
    }

    // 幂等重放：明文不再返回。提示补救路径并跳转到该密钥详情。
    await ElMessageBox.alert(
      '检测到与既有请求完全相同的提交（幂等重放），后端未再次返回明文密钥。' +
        '若你没有保存过该密钥的明文，请创建一个新密钥并吊销此密钥。',
      '密钥已存在（未返回明文）',
      { type: 'warning', confirmButtonText: '知道了' },
    ).catch(() => undefined)
    await gotoDetail(result.api_key.merchant_no, result.api_key.store_no, result.api_key.key_id)
  } catch (error) {
    if (error instanceof StepUpCancelledError) {
      ElMessage.info('已取消二次验证，未创建密钥')
      return
    }
    ElMessage.error(messageForApiError(error))
  } finally {
    submitting.value = false
  }
}

async function onSecretAcknowledged(): Promise<void> {
  const merchantNo = form.merchantNo.trim()
  const storeNo = form.storeNo.trim()
  const keyId = createdKeyId.value
  // 立即清空内存中的明文。
  secretDialogVisible.value = false
  createdSecret.value = ''
  ElMessage.success('API 密钥已创建')
  await gotoDetail(merchantNo, storeNo, keyId)
}

async function gotoDetail(merchantNo: string, storeNo: string, keyId: string): Promise<void> {
  await router.push({
    name: 'api-key-detail',
    query: { merchant_no: merchantNo, store_no: storeNo, key_id: keyId },
  })
}

function onCancel(): void {
  router.push({ name: 'api-key-list' })
}

const permissionLabel = computed(() => apiKeyPermissionLabel(API_KEY_ISSUABLE_PERMISSION))
</script>

<template>
  <div class="api-key-create">
    <div class="api-key-create__head">
      <h2 class="api-key-create__title">创建 API 密钥</h2>
      <el-button text @click="onCancel">返回列表</el-button>
    </div>

    <el-alert
      class="api-key-create__note"
      type="warning"
      :closable="false"
      show-icon
      title="创建为高风险操作：提交时需完成二次验证（TOTP），且明文密钥仅在创建成功后显示一次。"
    />

    <el-card shadow="never">
      <el-form
        ref="formRef"
        :model="form"
        :rules="rules"
        label-width="140px"
        :disabled="submitting"
        @submit.prevent
      >
        <el-form-item label="商户编号" prop="merchantNo">
          <el-input v-model="form.merchantNo" placeholder="如 m_acme（密钥所属商户）" maxlength="32" />
        </el-form-item>

        <el-form-item label="门店编号" prop="storeNo">
          <el-input v-model="form.storeNo" placeholder="如 s_flagship（密钥所属门店）" maxlength="32" />
        </el-form-item>

        <el-form-item label="授予权限">
          <el-tag type="primary" effect="plain">
            {{ permissionLabel }}（{{ API_KEY_ISSUABLE_PERMISSION }}）
          </el-tag>
          <span class="api-key-create__hint">控制台当前仅支持签发该权限，固定授予。</span>
        </el-form-item>

        <el-form-item label="允许 IP（CIDR）">
          <el-select
            v-model="form.allowedIps"
            multiple
            filterable
            allow-create
            default-first-option
            :reserve-keyword="false"
            :multiple-limit="MAX_ALLOWED_IPS"
            placeholder="留空=不限制来源 IP；输入 CIDR 后回车添加，如 203.0.113.0/24"
            style="width: 100%"
          />
          <span class="api-key-create__hint">
            每项须为带前缀长度的 CIDR；最多 {{ MAX_ALLOWED_IPS }} 条，后端会规范化并去重。
          </span>
        </el-form-item>

        <el-form-item label="过期时间">
          <el-select v-model="form.expiryChoice" style="width: 200px">
            <el-option label="永不过期" value="never" />
            <el-option label="30 天后" value="30" />
            <el-option label="90 天后" value="90" />
            <el-option label="180 天后" value="180" />
            <el-option label="365 天后" value="365" />
            <el-option label="自定义…" value="custom" />
          </el-select>
          <el-date-picker
            v-if="form.expiryChoice === 'custom'"
            v-model="form.customExpiry"
            type="datetime"
            placeholder="选择过期时间（须晚于当前）"
            style="margin-left: 12px"
          />
        </el-form-item>

        <el-form-item label="操作原因" prop="reason">
          <el-input
            v-model="form.reason"
            type="textarea"
            :rows="3"
            maxlength="512"
            show-word-limit
            placeholder="记录本次创建的业务原因（将写入审计日志；请勿填写任何密钥/口令）"
          />
        </el-form-item>

        <el-form-item>
          <el-button type="primary" :loading="submitting" @click="onSubmit">
            提交并二次验证
          </el-button>
          <el-button @click="onCancel">取消</el-button>
        </el-form-item>
      </el-form>
    </el-card>

    <ApiKeySecretDialog
      :visible="secretDialogVisible"
      :key-id="createdKeyId"
      :secret="createdSecret"
      :fingerprint="createdFingerprint"
      @confirm="onSecretAcknowledged"
    />
  </div>
</template>

<style scoped>
.api-key-create__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.api-key-create__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.api-key-create__note {
  margin-bottom: 16px;
}
.api-key-create__hint {
  margin-left: 12px;
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
</style>
