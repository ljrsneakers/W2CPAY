<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, type FormInstance, type FormRules } from 'element-plus'

import {
  activateMerchant,
  getMerchant,
  listStoreWallets,
  updateMerchant,
  type ActivateMerchantInput,
  type Merchant,
  type StoreWallet,
  type UpdateMerchantInput,
} from '@/api/merchants'
import { messageForApiError, toApiError } from '@/api/errors'
import { Permission } from '@/api/types'
import { promptForStepUpCode, StepUpCancelledError } from '@/components/stepUpController'
import { useAuthStore } from '@/stores/auth'
import MerchantConfigFields, { type MerchantConfigModel } from './MerchantConfigFields.vue'
import { formatDateTime, formatMarkupBps, merchantStatusMeta } from './format'

// 商户详情：展示全部字段（含乐观锁 version）；提供“编辑配置”（任一范围的 merchant.write）
// 与“激活”（后端要求 PLATFORM 范围的 merchant.write，且仅在未激活时可用）两个高风险操作，
// 均走 Step-up，并回传 expected_version 做 CAS。
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const merchantNo = computed(() => String(route.params.merchantNo ?? ''))

const merchant = ref<Merchant | null>(null)
const loading = ref(false)

const canWrite = computed(() => auth.hasAllPermissions([Permission.MerchantWrite]))
// 激活为平台级操作：需要 PLATFORM 范围的 merchant.write。
const canActivate = computed(() =>
  auth.hasPermissionAtScope(Permission.MerchantWrite, 'PLATFORM'),
)
const canActivateNow = computed(
  () => canActivate.value && merchant.value != null && merchant.value.status !== 'ACTIVE',
)

const statusMeta = computed(() => merchantStatusMeta(merchant.value?.status ?? ''))

async function load(): Promise<void> {
  if (!merchantNo.value) {
    return
  }
  loading.value = true
  try {
    merchant.value = await getMerchant(merchantNo.value)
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

// ---- 编辑配置 ----
interface EditForm extends MerchantConfigModel {
  reason: string
}

const editVisible = ref(false)
const editSubmitting = ref(false)
const editFormRef = ref<FormInstance>()
const editForm = reactive<EditForm>({
  name: '',
  timezone: '',
  default_pricing_currency: '',
  default_markup_bps: 0,
  reason: '',
})

const editRules: FormRules<EditForm> = {
  name: [
    {
      required: true,
      validator: (_rule, value: string, callback) => {
        const trimmed = (value ?? '').trim()
        if (trimmed.length < 1 || trimmed.length > 160) {
          callback(new Error('名称需为 1-160 个字符'))
          return
        }
        callback()
      },
      trigger: 'blur',
    },
  ],
  timezone: [
    {
      required: true,
      validator: (_rule, value: string, callback) => {
        if (!value || /\s/.test(value)) {
          callback(new Error('请填写不含空白字符的合法 IANA 时区'))
          return
        }
        callback()
      },
      trigger: 'change',
    },
  ],
  default_pricing_currency: [
    {
      required: true,
      pattern: /^[A-Z0-9]{1,20}$/,
      message: '货币代码需为 1-20 位大写字母或数字',
      trigger: 'blur',
    },
  ],
  default_markup_bps: [
    {
      required: true,
      type: 'number',
      min: 0,
      max: 10000,
      message: '默认加价需在 0 - 10000 之间',
      trigger: 'change',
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

function openEdit(): void {
  const current = merchant.value
  if (!current) {
    return
  }
  editForm.name = current.name
  editForm.timezone = current.timezone
  editForm.default_pricing_currency = current.default_pricing_currency.code
  editForm.default_markup_bps = current.default_markup_bps
  editForm.reason = ''
  editVisible.value = true
}

async function onEditSubmit(): Promise<void> {
  const current = merchant.value
  const instance = editFormRef.value
  if (!current || !instance) {
    return
  }
  const valid = await instance.validate().catch(() => false)
  if (!valid) {
    return
  }

  const input: UpdateMerchantInput = {
    expected_version: current.version,
    name: editForm.name.trim(),
    timezone: editForm.timezone.trim(),
    default_pricing_currency: editForm.default_pricing_currency,
    default_markup_bps: editForm.default_markup_bps,
    reason: editForm.reason.trim(),
  }

  editSubmitting.value = true
  try {
    const updated = await updateMerchant(merchantNo.value, input, promptForStepUpCode)
    merchant.value = updated
    editVisible.value = false
    ElMessage.success('商户配置已更新')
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

const activateRules: FormRules<{ reason: string }> = {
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

function openActivate(): void {
  activateForm.reason = ''
  activateVisible.value = true
}

async function onActivateSubmit(): Promise<void> {
  const current = merchant.value
  const instance = activateFormRef.value
  if (!current || !instance) {
    return
  }
  const valid = await instance.validate().catch(() => false)
  if (!valid) {
    return
  }

  const input: ActivateMerchantInput = {
    expected_version: current.version,
    reason: activateForm.reason.trim(),
  }

  activateSubmitting.value = true
  try {
    const updated = await activateMerchant(merchantNo.value, input, promptForStepUpCode)
    merchant.value = updated
    activateVisible.value = false
    ElMessage.success('商户已激活')
  } catch (error) {
    if (error instanceof StepUpCancelledError) {
      ElMessage.info('已取消二次验证，未激活商户')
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

// ---- 店铺钱包绑定（只读子资源）----
// 该端点要求 wallet.read 权限，而本页路由以 merchant.read 门控：持有 merchant.read
// 但无 wallet.read 的操作员访问会 403。故本区块以 wallet.read 门控显隐——仅在具备
// wallet.read 时才渲染并加载；并对子资源级 403 单独做优雅降级（清空 + 空态，不跳转
// 整页 forbidden、不毁掉整个详情页）。
const canReadStoreWallets = computed(() =>
  auth.hasAllPermissions([Permission.WalletRead]),
)

// store_wallets.status 的 CHECK 枚举（ACTIVE / DISABLED）。内联 meta，避免改动被多视图
// 共享依赖的 format.ts。
function storeWalletStatusMeta(value: string): { label: string; type: 'success' | 'info' } {
  switch (value) {
    case 'ACTIVE':
      return { label: '启用', type: 'success' }
    case 'DISABLED':
      return { label: '停用', type: 'info' }
    default:
      return { label: value || '—', type: 'info' }
  }
}

const storeWallets = ref<StoreWallet[]>([])
const storeWalletsLoading = ref(false)
// 子资源级 403：仅本附属区块降级为空态，不影响整页。
const storeWalletsForbidden = ref(false)
const storeWalletsLimit = ref(20)
// 游标栈：cursors[i] 为加载第 i 页所用游标（第 0 页为空串=从头开始）。
const storeWalletCursors = ref<string[]>([''])
const storeWalletPageIndex = ref(0)
const storeWalletNextCursor = ref('')

const storeWalletHasPrev = computed(() => storeWalletPageIndex.value > 0)
const storeWalletHasNext = computed(() => storeWalletNextCursor.value !== '')

async function loadStoreWallets(cursor: string): Promise<void> {
  if (!merchantNo.value || !canReadStoreWallets.value) {
    return
  }
  storeWalletsLoading.value = true
  try {
    const page = await listStoreWallets(merchantNo.value, {
      limit: storeWalletsLimit.value,
      cursor: cursor || undefined,
    })
    storeWallets.value = page.items
    storeWalletNextCursor.value = page.next_cursor ?? ''
    storeWalletsForbidden.value = false
  } catch (error) {
    const apiError = toApiError(error)
    // 403：子资源无权限——仅降级本附属区块（清空 + 空态），绝不跳转整页 forbidden。
    if (apiError.isForbidden) {
      storeWallets.value = []
      storeWalletNextCursor.value = ''
      storeWalletsForbidden.value = true
      return
    }
    ElMessage.error(messageForApiError(apiError))
  } finally {
    storeWalletsLoading.value = false
  }
}

function reloadStoreWalletsFromStart(): void {
  storeWalletCursors.value = ['']
  storeWalletPageIndex.value = 0
  storeWalletNextCursor.value = ''
  void loadStoreWallets('')
}

function onStoreWalletLimitChange(): void {
  reloadStoreWalletsFromStart()
}

function onStoreWalletNext(): void {
  if (!storeWalletHasNext.value) {
    return
  }
  if (storeWalletPageIndex.value === storeWalletCursors.value.length - 1) {
    storeWalletCursors.value.push(storeWalletNextCursor.value)
  }
  storeWalletPageIndex.value += 1
  void loadStoreWallets(storeWalletCursors.value[storeWalletPageIndex.value])
}

function onStoreWalletPrev(): void {
  if (!storeWalletHasPrev.value) {
    return
  }
  storeWalletPageIndex.value -= 1
  void loadStoreWallets(storeWalletCursors.value[storeWalletPageIndex.value])
}

function goBack(): void {
  router.push({ name: 'merchant-list' })
}

onMounted(() => {
  void load()
  // 仅当具备 wallet.read 时才加载店铺钱包绑定，避免对无该权限的操作员误发 403。
  if (canReadStoreWallets.value) {
    reloadStoreWalletsFromStart()
  }
})
</script>

<template>
  <div v-loading="loading" class="merchant-detail">
    <div class="merchant-detail__head">
      <div class="merchant-detail__title-wrap">
        <el-button text @click="goBack">返回列表</el-button>
        <h2 class="merchant-detail__title">商户详情</h2>
      </div>
      <div v-if="merchant" class="merchant-detail__actions">
        <el-button v-if="canWrite" type="primary" @click="openEdit">编辑配置</el-button>
        <el-button v-if="canActivateNow" type="success" @click="openActivate">激活</el-button>
      </div>
    </div>

    <el-card v-if="merchant" shadow="never">
      <el-descriptions :column="2" border>
        <el-descriptions-item label="商户编号">{{ merchant.merchant_no }}</el-descriptions-item>
        <el-descriptions-item label="名称">{{ merchant.name }}</el-descriptions-item>
        <el-descriptions-item label="状态">
          <el-tag :type="statusMeta.type" effect="plain">{{ statusMeta.label }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="版本">{{ merchant.version }}</el-descriptions-item>
        <el-descriptions-item label="时区">{{ merchant.timezone }}</el-descriptions-item>
        <el-descriptions-item label="默认计价货币">
          {{ merchant.default_pricing_currency.code }}
          <span class="merchant-detail__muted">（{{ merchant.default_pricing_currency.kind }}）</span>
        </el-descriptions-item>
        <el-descriptions-item label="默认加价">
          {{ formatMarkupBps(merchant.default_markup_bps) }}
        </el-descriptions-item>
        <el-descriptions-item label="创建时间">
          {{ formatDateTime(merchant.created_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="更新时间">
          {{ formatDateTime(merchant.updated_at) }}
        </el-descriptions-item>
      </el-descriptions>
    </el-card>

    <el-empty v-else-if="!loading" description="未找到该商户" />

    <!-- 店铺钱包绑定（只读子资源，需 wallet.read；无该权限则整块不渲染） -->
    <el-card
      v-if="canReadStoreWallets"
      shadow="never"
      class="merchant-detail__store-wallets"
    >
      <template #header>
        <div class="merchant-detail__section-head">
          <span class="merchant-detail__section-title">店铺钱包绑定</span>
          <div class="merchant-detail__section-tools">
            <span class="merchant-detail__muted">每页</span>
            <el-select
              v-model="storeWalletsLimit"
              style="width: 96px"
              :disabled="storeWalletsLoading"
              @change="onStoreWalletLimitChange"
            >
              <el-option :value="10" label="10 条" />
              <el-option :value="20" label="20 条" />
              <el-option :value="50" label="50 条" />
            </el-select>
            <el-button :loading="storeWalletsLoading" @click="reloadStoreWalletsFromStart">
              刷新
            </el-button>
          </div>
        </div>
      </template>

      <!-- 子资源级 403：仅本区块降级为空态，不影响整页详情。 -->
      <el-empty v-if="storeWalletsForbidden" description="无查看店铺钱包绑定的权限" />
      <template v-else>
        <el-table v-loading="storeWalletsLoading" :data="storeWallets" border stripe>
          <el-table-column prop="store_no" label="门店编号" min-width="160" show-overflow-tooltip />
          <el-table-column prop="network" label="网络" width="120" />
          <el-table-column prop="asset" label="资产" width="120" />
          <el-table-column prop="address" label="收款地址" min-width="240" show-overflow-tooltip />
          <el-table-column label="状态" width="110">
            <template #default="{ row }">
              <el-tag :type="storeWalletStatusMeta(row.status).type" effect="plain">
                {{ storeWalletStatusMeta(row.status).label }}
              </el-tag>
            </template>
          </el-table-column>
          <el-table-column label="创建时间" min-width="170">
            <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
          </el-table-column>
          <template #empty>
            <el-empty description="无店铺钱包绑定" />
          </template>
        </el-table>

        <div class="merchant-detail__pager">
          <span class="merchant-detail__pager-info">第 {{ storeWalletPageIndex + 1 }} 页</span>
          <el-button :disabled="!storeWalletHasPrev || storeWalletsLoading" @click="onStoreWalletPrev">
            上一页
          </el-button>
          <el-button :disabled="!storeWalletHasNext || storeWalletsLoading" @click="onStoreWalletNext">
            下一页
          </el-button>
        </div>
      </template>
    </el-card>

    <!-- 编辑配置弹窗 -->
    <el-dialog
      v-model="editVisible"
      title="编辑商户配置"
      width="560px"
      :close-on-click-modal="false"
    >
      <el-alert
        class="merchant-detail__dialog-note"
        title="修改为高风险操作，提交时需完成二次验证（TOTP），并基于当前版本做乐观锁校验。"
        type="info"
        :closable="false"
        show-icon
      />
      <el-form
        ref="editFormRef"
        :model="editForm"
        :rules="editRules"
        label-width="140px"
        :disabled="editSubmitting"
        @submit.prevent
      >
        <MerchantConfigFields :form="editForm" />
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
      title="激活商户"
      width="480px"
      :close-on-click-modal="false"
    >
      <el-alert
        class="merchant-detail__dialog-note"
        title="激活为平台级高风险操作，提交时需完成二次验证（TOTP）。"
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
.merchant-detail__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.merchant-detail__title-wrap {
  display: flex;
  align-items: center;
  gap: 12px;
}
.merchant-detail__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.merchant-detail__actions {
  display: flex;
  gap: 8px;
}
.merchant-detail__muted {
  color: var(--el-text-color-secondary);
}
.merchant-detail__dialog-note {
  margin-bottom: 16px;
}
.merchant-detail__store-wallets {
  margin-top: 16px;
}
.merchant-detail__section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.merchant-detail__section-title {
  font-size: 15px;
  font-weight: 600;
}
.merchant-detail__section-tools {
  display: flex;
  align-items: center;
  gap: 8px;
}
.merchant-detail__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.merchant-detail__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
