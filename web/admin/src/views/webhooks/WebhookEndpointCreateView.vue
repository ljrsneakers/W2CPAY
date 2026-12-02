<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, ElMessageBox, type FormInstance, type FormRules } from 'element-plus'

import {
  createWebhookEndpoint,
  type CreateWebhookEndpointInput,
} from '@/api/webhookEndpoints'
import { messageForApiError } from '@/api/errors'
import { promptForStepUpCode, StepUpCancelledError } from '@/components/stepUpController'
import WebhookSecretDialog from './WebhookSecretDialog.vue'
import { isLikelyMerchantNo, isLikelyStoreNo, isLikelyWebhookUrl } from './format'

// 创建 Webhook 端点：门店归属 + 回调 URL + 描述(可选) + 原因 →
// 提交触发 Step-up（TOTP）→ 成功后以一次性弹窗展示明文签名密钥（webhook_secret）。
// 端点创建后初始状态为 PENDING_VERIFY，需再经“发起验证 → 激活”方可投递。
const route = useRoute()
const router = useRouter()

// 从 query 预填门店归属（可由查询页“创建端点”带入）。
const initialMerchantNo = typeof route.query.merchant_no === 'string' ? route.query.merchant_no : ''
const initialStoreNo = typeof route.query.store_no === 'string' ? route.query.store_no : ''

interface CreateForm {
  merchantNo: string
  storeNo: string
  url: string
  description: string
  reason: string
}

const form = reactive<CreateForm>({
  merchantNo: initialMerchantNo,
  storeNo: initialStoreNo,
  url: '',
  description: '',
  reason: '',
})

const formRef = ref<FormInstance>()
const submitting = ref(false)

// 一次性密钥弹窗状态。confirm 后立即清空内存中的明文。
const secretDialogVisible = ref(false)
const createdEndpointNo = ref('')
const createdSecret = ref('')
const createdSecretVersion = ref(0)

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
  url: [
    {
      required: true,
      validator: (_rule, value: string, callback) => {
        if (!isLikelyWebhookUrl((value ?? '').trim())) {
          callback(new Error('回调 URL 需为 https 域名地址（不支持 IP、用户信息、片段；端口仅可为 443）'))
          return
        }
        callback()
      },
      trigger: 'blur',
    },
  ],
  description: [
    {
      required: false,
      validator: (_rule, value: string, callback) => {
        if ((value ?? '').length > 256) {
          callback(new Error('描述最多 256 个字符'))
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

// 显式提交守卫（与查询页 scopeValid 一致）：作为提交闸门，不单独依赖 el-form.validate()
// 的异步校验，确保非法输入必不触达后端。轻量校验最终以后端 internal/tenant 为权威。
const formValid = computed(
  () =>
    isLikelyMerchantNo(form.merchantNo.trim()) &&
    isLikelyStoreNo(form.storeNo.trim()) &&
    isLikelyWebhookUrl(form.url.trim()) &&
    form.reason.trim().length >= 1 &&
    form.reason.trim().length <= 512 &&
    form.description.trim().length <= 256,
)

async function onSubmit(): Promise<void> {
  const instance = formRef.value
  if (!instance) {
    return
  }
  // 触发 el-form 内联校验以在浏览器中高亮错误字段（不作为唯一闸门）。
  void instance.validate().catch(() => undefined)
  if (!formValid.value) {
    ElMessage.warning('请检查：商户编号（m_…）、门店编号（s_…）、回调 URL（https）、原因（1-512 字）需合法')
    return
  }

  const merchantNo = form.merchantNo.trim()
  const storeNo = form.storeNo.trim()
  const input: CreateWebhookEndpointInput = {
    url: form.url.trim(),
    reason: form.reason.trim(),
  }
  // description 后端可选：仅在非空时携带，避免发送多余空串。
  const description = form.description.trim()
  if (description) {
    input.description = description
  }

  submitting.value = true
  try {
    const result = await createWebhookEndpoint(merchantNo, storeNo, input, promptForStepUpCode)

    if (result.secret_disclosed && result.webhook_secret) {
      // 全新创建：以一次性弹窗展示明文签名密钥。
      createdEndpointNo.value = result.endpoint.endpoint_no
      createdSecret.value = result.webhook_secret
      createdSecretVersion.value = result.endpoint.secret_version
      secretDialogVisible.value = true
      return
    }

    // 幂等重放：明文不再返回。提示补救路径并跳转到该端点详情。
    await ElMessageBox.alert(
      '检测到与既有请求完全相同的提交（幂等重放），后端未再次返回明文签名密钥。' +
        '若你没有保存过该端点的密钥明文，请对其执行“轮换密钥”以获取新值并更新消费方。',
      '端点已存在（未返回明文）',
      { type: 'warning', confirmButtonText: '知道了' },
    ).catch(() => undefined)
    await gotoDetail(merchantNo, storeNo, result.endpoint.endpoint_no)
  } catch (error) {
    if (error instanceof StepUpCancelledError) {
      ElMessage.info('已取消二次验证，未创建端点')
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
  const endpointNo = createdEndpointNo.value
  // 立即清空内存中的明文。
  secretDialogVisible.value = false
  createdSecret.value = ''
  ElMessage.success('Webhook 端点已创建（待验证）')
  await gotoDetail(merchantNo, storeNo, endpointNo)
}

async function gotoDetail(merchantNo: string, storeNo: string, endpointNo: string): Promise<void> {
  await router.push({
    name: 'webhook-endpoint',
    query: { merchant_no: merchantNo, store_no: storeNo, endpoint_no: endpointNo },
  })
}

function onCancel(): void {
  router.push({ name: 'webhook-endpoint' })
}
</script>

<template>
  <div class="webhook-create">
    <div class="webhook-create__head">
      <h2 class="webhook-create__title">创建 Webhook 端点</h2>
      <el-button text @click="onCancel">返回查询</el-button>
    </div>

    <el-alert
      class="webhook-create__note"
      type="warning"
      :closable="false"
      show-icon
      title="创建为高风险操作：提交时需完成二次验证（TOTP），且明文签名密钥仅在创建成功后显示一次。创建后端点为“待验证”，需再经“发起验证 → 激活”方可投递。"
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
          <el-input v-model="form.merchantNo" placeholder="如 m_acme（端点所属商户）" maxlength="32" />
        </el-form-item>

        <el-form-item label="门店编号" prop="storeNo">
          <el-input v-model="form.storeNo" placeholder="如 s_flagship（端点所属门店）" maxlength="32" />
        </el-form-item>

        <el-form-item label="回调 URL" prop="url">
          <el-input v-model="form.url" placeholder="https://hooks.example.com/pay（仅支持 https 域名）" maxlength="2048" />
        </el-form-item>

        <el-form-item label="描述" prop="description">
          <el-input
            v-model="form.description"
            type="textarea"
            :rows="2"
            maxlength="256"
            show-word-limit
            placeholder="可选：便于识别该端点的用途"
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

    <WebhookSecretDialog
      :visible="secretDialogVisible"
      title="Webhook 端点创建成功"
      :endpoint-no="createdEndpointNo"
      :secret="createdSecret"
      :secret-version="createdSecretVersion"
      @confirm="onSecretAcknowledged"
    />
  </div>
</template>

<style scoped>
.webhook-create__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.webhook-create__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.webhook-create__note {
  margin-bottom: 16px;
}
</style>
