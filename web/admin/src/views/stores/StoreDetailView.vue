<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, type FormInstance } from 'element-plus'

import {
  activateStore,
  getStore,
  updateStore,
  type ActivateStoreInput,
  type Store,
  type UpdateStoreInput,
} from '@/api/stores'
import { getMerchant, type Merchant } from '@/api/merchants'
import { messageForApiError, toApiError } from '@/api/errors'
import { Permission } from '@/api/types'
import { promptForStepUpCode, StepUpCancelledError } from '@/components/stepUpController'
import { useAuthStore } from '@/stores/auth'
import StoreConfigFields, { type StoreConfigModel } from './StoreConfigFields.vue'
import { reasonOnlyRules, storeCreateEditRules } from './rules'
import {
  formatDateTime,
  formatMarkupBps,
  formatSeconds,
  matchingModeLabel,
  storeStatusMeta,
} from './format'

// 店铺详情：展示全部字段（含乐观锁 version 与只读 URL）；提供“编辑配置”与“激活”两个
// 高风险操作，均走 Step-up 并回传 expected_version 做 CAS。
// 激活要求父商户已 ACTIVE：这里尽力加载父商户状态做前端预校验，后端仍会强校验。
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const merchantNo = computed(() => String(route.params.merchantNo ?? ''))
const storeNo = computed(() => String(route.params.storeNo ?? ''))

const store = ref<Store | null>(null)
const parentMerchant = ref<Merchant | null>(null)
const loading = ref(false)

const canWrite = computed(() => auth.hasAllPermissions([Permission.StoreWrite]))
const canReadMerchant = computed(() => auth.hasAllPermissions([Permission.MerchantRead]))

const statusMeta = computed(() => storeStatusMeta(store.value?.status ?? ''))

// 父商户已加载且未激活 → 明确禁止激活（若父商户状态未知则放行，交后端强校验）。
const parentNotActive = computed(
  () => parentMerchant.value != null && parentMerchant.value.status !== 'ACTIVE',
)
const canActivate = computed(
  () => canWrite.value && store.value != null && store.value.status !== 'ACTIVE',
)

async function load(): Promise<void> {
  if (!merchantNo.value || !storeNo.value) {
    return
  }
  loading.value = true
  try {
    store.value = await getStore(merchantNo.value, storeNo.value)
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
  void loadParentMerchant()
}

async function loadParentMerchant(): Promise<void> {
  parentMerchant.value = null
  if (!canReadMerchant.value || !merchantNo.value) {
    return
  }
  try {
    parentMerchant.value = await getMerchant(merchantNo.value)
  } catch {
    // 父商户信息仅用于展示与激活前端预校验，失败时静默降级。
    parentMerchant.value = null
  }
}

// ---- 编辑配置 ----
interface EditForm extends StoreConfigModel {
  reason: string
}

const editVisible = ref(false)
const editSubmitting = ref(false)
const editFormRef = ref<FormInstance>()
const editForm = reactive<EditForm>({
  name: '',
  domain: '',
  default_pricing_currency: '',
  matching_mode: 'SHARED_EXACT',
  invoice_ttl_seconds: 900,
  late_payment_window_seconds: 0,
  markup_bps: 0,
  reason: '',
})

const editRules = storeCreateEditRules

function openEdit(): void {
  const current = store.value
  if (!current) {
    return
  }
  editForm.name = current.name
  editForm.domain = current.domain
  editForm.default_pricing_currency = current.default_pricing_currency.code
  editForm.matching_mode = current.matching_mode
  editForm.invoice_ttl_seconds = current.invoice_ttl_seconds
  editForm.late_payment_window_seconds = current.late_payment_window_seconds
  editForm.markup_bps = current.markup_bps
  editForm.reason = ''
  editVisible.value = true
}

async function onEditSubmit(): Promise<void> {
  const current = store.value
  const instance = editFormRef.value
  if (!current || !instance) {
    return
  }
  const valid = await instance.validate().catch(() => false)
  if (!valid) {
    return
  }

  const input: UpdateStoreInput = {
    expected_version: current.version,
    name: editForm.name.trim(),
    domain: editForm.domain.trim().toLowerCase(),
    default_pricing_currency: editForm.default_pricing_currency,
    matching_mode: editForm.matching_mode,
    invoice_ttl_seconds: editForm.invoice_ttl_seconds,
    late_payment_window_seconds: editForm.late_payment_window_seconds,
    markup_bps: editForm.markup_bps,
    reason: editForm.reason.trim(),
  }

  editSubmitting.value = true
  try {
    const updated = await updateStore(
      merchantNo.value,
      storeNo.value,
      input,
      promptForStepUpCode,
    )
    store.value = updated
    editVisible.value = false
    ElMessage.success('店铺配置已更新')
  } catch (error) {
    if (error instanceof StepUpCancelledError) {
      ElMessage.info('已取消二次验证，未修改配置')
      return
    }
    const apiError = toApiError(error)
    ElMessage.error(messageForApiError(apiError))
    // 版本冲突时刷新为最新数据，便于操作员基于新版本重试。
    if (apiError.isVersionConflict) {
      editVisible.value = false
      await load()
    }
  } finally {
    editSubmitting.value = false
  }
}

// ---- 激活 ----
const activateVisible = ref(false)
const activateSubmitting = ref(false)
const activateFormRef = ref<FormInstance>()
const activateForm = reactive<{ reason: string }>({ reason: '' })
const activateRules = reasonOnlyRules

function openActivate(): void {
  activateForm.reason = ''
  activateVisible.value = true
}

async function onActivateSubmit(): Promise<void> {
  const current = store.value
  const instance = activateFormRef.value
  if (!current || !instance) {
    return
  }
  const valid = await instance.validate().catch(() => false)
  if (!valid) {
    return
  }

  const input: ActivateStoreInput = {
    expected_version: current.version,
    reason: activateForm.reason.trim(),
  }

  activateSubmitting.value = true
  try {
    const updated = await activateStore(
      merchantNo.value,
      storeNo.value,
      input,
      promptForStepUpCode,
    )
    store.value = updated
    activateVisible.value = false
    ElMessage.success('店铺已激活')
  } catch (error) {
    if (error instanceof StepUpCancelledError) {
      ElMessage.info('已取消二次验证，未激活店铺')
      return
    }
    const apiError = toApiError(error)
    ElMessage.error(messageForApiError(apiError))
    if (apiError.isVersionConflict) {
      activateVisible.value = false
      await load()
    }
  } finally {
    activateSubmitting.value = false
  }
}

function goBack(): void {
  router.push({ name: 'store-list', query: { merchant: merchantNo.value } })
}

function goToMerchant(): void {
  router.push({ name: 'merchant-detail', params: { merchantNo: merchantNo.value } })
}

onMounted(() => {
  void load()
})
</script>

<template>
  <div v-loading="loading" class="store-detail">
    <div class="store-detail__head">
      <div class="store-detail__title-wrap">
        <el-button text @click="goBack">返回列表</el-button>
        <h2 class="store-detail__title">店铺详情</h2>
      </div>
      <div v-if="store" class="store-detail__actions">
        <el-button v-if="canWrite" type="primary" @click="openEdit">编辑配置</el-button>
        <template v-if="canActivate">
          <el-tooltip
            v-if="parentNotActive"
            content="父商户尚未激活，无法激活店铺"
            placement="top"
          >
            <span>
              <el-button type="success" disabled>激活</el-button>
            </span>
          </el-tooltip>
          <el-button v-else type="success" @click="openActivate">激活</el-button>
        </template>
      </div>
    </div>

    <el-card v-if="store" shadow="never">
      <el-descriptions :column="2" border>
        <el-descriptions-item label="店铺编号">{{ store.store_no }}</el-descriptions-item>
        <el-descriptions-item label="名称">{{ store.name }}</el-descriptions-item>
        <el-descriptions-item label="所属商户">
          <el-button
            v-if="canReadMerchant"
            text
            type="primary"
            @click="goToMerchant"
          >
            {{ parentMerchant ? `${parentMerchant.name}（${store.merchant_no}）` : store.merchant_no }}
          </el-button>
          <span v-else>{{ store.merchant_no }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="域名">{{ store.domain }}</el-descriptions-item>
        <el-descriptions-item label="状态">
          <el-tag :type="statusMeta.type" effect="plain">{{ statusMeta.label }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="版本">{{ store.version }}</el-descriptions-item>
        <el-descriptions-item label="匹配模式">
          {{ matchingModeLabel(store.matching_mode) }}
        </el-descriptions-item>
        <el-descriptions-item label="计价货币">
          {{ store.default_pricing_currency.code }}
          <span class="store-detail__muted">（{{ store.default_pricing_currency.kind }}）</span>
        </el-descriptions-item>
        <el-descriptions-item label="发票有效期">
          {{ formatSeconds(store.invoice_ttl_seconds) }}
        </el-descriptions-item>
        <el-descriptions-item label="迟付窗口">
          {{ formatSeconds(store.late_payment_window_seconds) }}
        </el-descriptions-item>
        <el-descriptions-item label="加价">
          {{ formatMarkupBps(store.markup_bps) }}
        </el-descriptions-item>
        <el-descriptions-item label="成功回跳 URL">
          {{ store.success_url || '—' }}
        </el-descriptions-item>
        <el-descriptions-item label="取消回跳 URL">
          {{ store.cancel_url || '—' }}
        </el-descriptions-item>
        <el-descriptions-item label="Logo URL">
          {{ store.logo_url || '—' }}
        </el-descriptions-item>
        <el-descriptions-item label="创建时间">
          {{ formatDateTime(store.created_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="更新时间">
          {{ formatDateTime(store.updated_at) }}
        </el-descriptions-item>
      </el-descriptions>
      <el-alert
        class="store-detail__readonly-note"
        title="成功/取消回跳 URL 与 Logo 为只读展示：后端写接口暂不开放这些字段（callback / origins / IP 规则 / 品牌）。"
        type="info"
        :closable="false"
        show-icon
      />
    </el-card>

    <el-empty v-else-if="!loading" description="未找到该店铺" />

    <!-- 编辑配置弹窗 -->
    <el-dialog
      v-model="editVisible"
      title="编辑店铺配置"
      width="640px"
      :close-on-click-modal="false"
    >
      <el-alert
        class="store-detail__dialog-note"
        title="修改为高风险操作，提交时需完成二次验证（TOTP），并基于当前版本做乐观锁校验。"
        type="info"
        :closable="false"
        show-icon
      />
      <el-form
        ref="editFormRef"
        :model="editForm"
        :rules="editRules"
        label-width="160px"
        :disabled="editSubmitting"
        @submit.prevent
      >
        <StoreConfigFields :form="editForm" />
        <el-form-item label="操作原因" prop="reason">
          <el-input
            v-model="editForm.reason"
            type="textarea"
            :rows="3"
            maxlength="512"
            show-word-limit
            placeholder="记录本次修改的业务原因（将写入审计日志）"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button :disabled="editSubmitting" @click="editVisible = false">取消</el-button>
        <el-button type="primary" :loading="editSubmitting" @click="onEditSubmit">
          提交并二次验证
        </el-button>
      </template>
    </el-dialog>

    <!-- 激活弹窗 -->
    <el-dialog
      v-model="activateVisible"
      title="激活店铺"
      width="480px"
      :close-on-click-modal="false"
    >
      <el-alert
        class="store-detail__dialog-note"
        title="激活为高风险操作，提交时需完成二次验证（TOTP）；后端要求父商户已激活。"
        type="warning"
        :closable="false"
        show-icon
      />
      <el-form
        ref="activateFormRef"
        :model="activateForm"
        :rules="activateRules"
        label-width="90px"
        :disabled="activateSubmitting"
        @submit.prevent
      >
        <el-form-item label="操作原因" prop="reason">
          <el-input
            v-model="activateForm.reason"
            type="textarea"
            :rows="3"
            maxlength="512"
            show-word-limit
            placeholder="记录本次激活的业务原因（将写入审计日志）"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button :disabled="activateSubmitting" @click="activateVisible = false">取消</el-button>
        <el-button type="success" :loading="activateSubmitting" @click="onActivateSubmit">
          确认激活
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.store-detail__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.store-detail__title-wrap {
  display: flex;
  align-items: center;
  gap: 12px;
}
.store-detail__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.store-detail__actions {
  display: flex;
  gap: 8px;
}
.store-detail__muted {
  color: var(--el-text-color-secondary);
}
.store-detail__readonly-note {
  margin-top: 16px;
}
.store-detail__dialog-note {
  margin-bottom: 16px;
}
</style>
