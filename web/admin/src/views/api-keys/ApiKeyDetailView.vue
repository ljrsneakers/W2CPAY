<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, type FormInstance, type FormRules } from 'element-plus'

import {
  getApiKey,
  revokeApiKey,
  type ApiKeyMetadata,
  type RevokeApiKeyInput,
} from '@/api/apiKeys'
import { messageForApiError, toApiError } from '@/api/errors'
import { Permission } from '@/api/types'
import { promptForStepUpCode, StepUpCancelledError } from '@/components/stepUpController'
import { useAuthStore } from '@/stores/auth'
import {
  apiKeyPermissionLabel,
  apiKeyStatusMeta,
  formatDateTime,
  isApiKeyExpired,
} from './format'

// API 密钥详情：展示全部非敏感字段（含乐观锁 version）；提供“吊销”高风险操作
// （需 api_key.revoke，仅在 ACTIVE 时可用），走 Step-up 并回传 expected_version 做 CAS。
// 吊销不可逆，因此弹窗内二次确认并醒目提示。详情页绝不尝试拉取/展示任何明文密钥。
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const merchantNo = computed(() =>
  typeof route.query.merchant_no === 'string' ? route.query.merchant_no : '',
)
const storeNo = computed(() =>
  typeof route.query.store_no === 'string' ? route.query.store_no : '',
)
const keyId = computed(() =>
  typeof route.query.key_id === 'string' ? route.query.key_id : '',
)

const apiKey = ref<ApiKeyMetadata | null>(null)
const loading = ref(false)

const canRevoke = computed(() => auth.hasAllPermissions([Permission.ApiKeyRevoke]))
const canRevokeNow = computed(
  () => canRevoke.value && apiKey.value != null && apiKey.value.status === 'ACTIVE',
)

const statusMeta = computed(() => apiKeyStatusMeta(apiKey.value?.status ?? ''))
const expired = computed(
  () => apiKey.value?.status === 'ACTIVE' && isApiKeyExpired(apiKey.value?.expires_at),
)
const permissionsText = computed(() => {
  const list = apiKey.value?.permissions ?? []
  return list.length ? list.map(apiKeyPermissionLabel).join('、') : '—'
})

async function load(): Promise<void> {
  if (!merchantNo.value || !storeNo.value || !keyId.value) {
    return
  }
  loading.value = true
  try {
    apiKey.value = await getApiKey(merchantNo.value, storeNo.value, keyId.value)
  } catch (error) {
    const apiError = toApiError(error)
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    ElMessage.error(messageForApiError(apiError))
  } finally {
    loading.value = false
  }
}

// ---- 吊销 ----
const revokeVisible = ref(false)
const revokeSubmitting = ref(false)
const revokeFormRef = ref<FormInstance>()
const revokeForm = reactive<{ reason: string }>({ reason: '' })

const revokeRules: FormRules<{ reason: string }> = {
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

function openRevoke(): void {
  revokeForm.reason = ''
  revokeVisible.value = true
}

async function onRevokeSubmit(): Promise<void> {
  const current = apiKey.value
  const instance = revokeFormRef.value
  if (!current || !instance) {
    return
  }
  const valid = await instance.validate().catch(() => false)
  if (!valid) {
    return
  }

  const input: RevokeApiKeyInput = {
    expected_version: current.version,
    reason: revokeForm.reason.trim(),
  }

  revokeSubmitting.value = true
  try {
    const updated = await revokeApiKey(
      merchantNo.value,
      storeNo.value,
      keyId.value,
      input,
      promptForStepUpCode,
    )
    apiKey.value = updated
    revokeVisible.value = false
    ElMessage.success('API 密钥已吊销')
  } catch (error) {
    if (error instanceof StepUpCancelledError) {
      ElMessage.info('已取消二次验证，未吊销密钥')
      return
    }
    const apiError = toApiError(error)
    ElMessage.error(messageForApiError(apiError))
    // 版本冲突时刷新为最新数据，便于操作员基于新版本重试。
    if (apiError.isVersionConflict) {
      revokeVisible.value = false
      await load()
    }
  } finally {
    revokeSubmitting.value = false
  }
}

function goBack(): void {
  router.push({
    name: 'api-key-list',
    query: { merchant_no: merchantNo.value, store_no: storeNo.value },
  })
}

onMounted(() => {
  void load()
})
</script>

<template>
  <div v-loading="loading" class="api-key-detail">
    <div class="api-key-detail__head">
      <div class="api-key-detail__title-wrap">
        <el-button text @click="goBack">返回列表</el-button>
        <h2 class="api-key-detail__title">API 密钥详情</h2>
      </div>
      <div v-if="apiKey" class="api-key-detail__actions">
        <el-button v-if="canRevokeNow" type="danger" @click="openRevoke">吊销密钥</el-button>
      </div>
    </div>

    <el-alert
      class="api-key-detail__note"
      type="info"
      :closable="false"
      show-icon
      title="出于安全约定，明文密钥仅在创建时显示一次，本页仅展示非敏感标识，无法再次查看明文。"
    />

    <el-card v-if="apiKey" shadow="never">
      <el-descriptions :column="2" border>
        <el-descriptions-item label="密钥标识（key_id）" :span="2">
          <span class="api-key-detail__mono">{{ apiKey.key_id }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="商户编号">{{ apiKey.merchant_no }}</el-descriptions-item>
        <el-descriptions-item label="门店编号">{{ apiKey.store_no }}</el-descriptions-item>
        <el-descriptions-item label="状态">
          <el-tag :type="statusMeta.type" effect="plain">{{ statusMeta.label }}</el-tag>
          <el-tag v-if="expired" class="api-key-detail__expired" type="info" effect="plain" size="small">
            已过期
          </el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="版本">{{ apiKey.version }}</el-descriptions-item>
        <el-descriptions-item label="密钥指纹">
          <span class="api-key-detail__mono">{{ apiKey.secret_fingerprint }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="授予权限">{{ permissionsText }}</el-descriptions-item>
        <el-descriptions-item label="允许 IP" :span="2">
          <template v-if="apiKey.allowed_ips.length">
            <el-tag
              v-for="ip in apiKey.allowed_ips"
              :key="ip"
              class="api-key-detail__ip"
              type="info"
              effect="plain"
            >
              {{ ip }}
            </el-tag>
          </template>
          <span v-else class="api-key-detail__muted">不限制来源 IP</span>
        </el-descriptions-item>
        <el-descriptions-item label="过期时间">
          {{ apiKey.expires_at ? formatDateTime(apiKey.expires_at) : '永不过期' }}
        </el-descriptions-item>
        <el-descriptions-item label="最近使用">
          {{ formatDateTime(apiKey.last_used_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="创建时间">
          {{ formatDateTime(apiKey.created_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="更新时间">
          {{ formatDateTime(apiKey.updated_at) }}
        </el-descriptions-item>
        <el-descriptions-item v-if="apiKey.revoked_at" label="吊销时间" :span="2">
          {{ formatDateTime(apiKey.revoked_at) }}
        </el-descriptions-item>
      </el-descriptions>
    </el-card>

    <el-empty v-else-if="!loading" description="未找到该 API 密钥" />

    <!-- 吊销弹窗 -->
    <el-dialog
      v-model="revokeVisible"
      title="吊销 API 密钥"
      width="520px"
      :close-on-click-modal="false"
    >
      <el-alert
        class="api-key-detail__dialog-note"
        type="error"
        :closable="false"
        show-icon
        title="吊销不可逆：一旦吊销，该密钥将立即失效且无法恢复，使用它的集成会立刻中断。"
      />
      <p class="api-key-detail__confirm-key">
        即将吊销：<span class="api-key-detail__mono">{{ apiKey?.key_id }}</span>
      </p>
      <el-form
        ref="revokeFormRef"
        :model="revokeForm"
        :rules="revokeRules"
        label-width="90px"
        :disabled="revokeSubmitting"
        @submit.prevent
      >
        <el-form-item label="操作原因" prop="reason">
          <el-input
            v-model="revokeForm.reason"
            type="textarea"
            :rows="3"
            maxlength="512"
            show-word-limit
            placeholder="记录本次吊销的业务原因（将写入审计日志）"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button :disabled="revokeSubmitting" @click="revokeVisible = false">取消</el-button>
        <el-button type="danger" :loading="revokeSubmitting" @click="onRevokeSubmit">
          确认吊销（不可逆）
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.api-key-detail__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.api-key-detail__title-wrap {
  display: flex;
  align-items: center;
  gap: 12px;
}
.api-key-detail__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.api-key-detail__actions {
  display: flex;
  gap: 8px;
}
.api-key-detail__note {
  margin-bottom: 16px;
}
.api-key-detail__mono {
  font-family: var(--el-font-family-mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
  font-size: 13px;
  word-break: break-all;
}
.api-key-detail__muted {
  color: var(--el-text-color-secondary);
}
.api-key-detail__expired {
  margin-left: 6px;
}
.api-key-detail__ip {
  margin: 0 6px 6px 0;
}
.api-key-detail__dialog-note {
  margin-bottom: 12px;
}
.api-key-detail__confirm-key {
  margin: 0 0 12px;
  font-size: 13px;
  color: var(--el-text-color-regular);
}
</style>
