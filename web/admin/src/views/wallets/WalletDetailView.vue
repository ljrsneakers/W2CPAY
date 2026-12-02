<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import {
  getWallet,
  listWalletComplianceChecks,
  listWalletDailyCounters,
  type Wallet,
  type WalletComplianceCheck,
  type WalletDailyCounter,
} from '@/api/wallets'
import { messageForApiError, toApiError } from '@/api/errors'
import {
  complianceStatusMeta,
  formatAmount,
  formatDateTime,
  healthStatusMeta,
  ownershipStatusMeta,
  walletCheckTypeMeta,
  walletStatusMeta,
} from './format'

// 钱包详情：纯只读。以 el-descriptions 展示后端白名单的全部字段。
// 三金额（daily_limit / minimum_amount / maximum_amount）以 numeric::text 原样展示（保精度），
// 各时间戳格式化，缺省（omitempty / null）统一优雅回退占位符。
const route = useRoute()
const router = useRouter()

const merchantNo = computed(() => String(route.params.merchantNo ?? ''))
const address = computed(() => String(route.params.address ?? ''))

const wallet = ref<Wallet | null>(null)
const loading = ref(false)

const statusMeta = computed(() => walletStatusMeta(wallet.value?.status ?? ''))
const healthMeta = computed(() => healthStatusMeta(wallet.value?.health_status ?? ''))
const ownershipMeta = computed(() => ownershipStatusMeta(wallet.value?.ownership_status ?? ''))
const complianceMeta = computed(() => complianceStatusMeta(wallet.value?.compliance_status ?? ''))

async function load(): Promise<void> {
  if (!merchantNo.value || !address.value) {
    return
  }
  loading.value = true
  try {
    wallet.value = await getWallet(merchantNo.value, address.value)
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

function goBack(): void {
  router.push({ name: 'wallet-list', query: { merchant: merchantNo.value } })
}

// ---------------------------------------------------------------------------
// 子资源一：合规检查历史（GET .../compliance-checks，wallet.read）。
// 独立 loading + 独立游标栈分页（游标=后端不透明 next_cursor，按 check.id 升序）。
// ---------------------------------------------------------------------------
const complianceItems = ref<WalletComplianceCheck[]>([])
const complianceLoading = ref(false)
const complianceLimit = ref(10)
const complianceCursors = ref<string[]>([''])
const compliancePageIndex = ref(0)
const complianceNextCursor = ref('')

const complianceHasPrev = computed(() => compliancePageIndex.value > 0)
const complianceHasNext = computed(() => complianceNextCursor.value !== '')

async function loadCompliance(cursor: string): Promise<void> {
  if (!merchantNo.value || !address.value) {
    return
  }
  complianceLoading.value = true
  try {
    const page = await listWalletComplianceChecks(merchantNo.value, address.value, {
      limit: complianceLimit.value,
      cursor: cursor || undefined,
    })
    complianceItems.value = page.items
    complianceNextCursor.value = page.next_cursor ?? ''
  } catch (error) {
    const apiError = toApiError(error)
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    ElMessage.error(messageForApiError(apiError))
  } finally {
    complianceLoading.value = false
  }
}

function complianceReloadFromStart(): void {
  complianceCursors.value = ['']
  compliancePageIndex.value = 0
  complianceNextCursor.value = ''
  void loadCompliance('')
}

function onComplianceLimitChange(): void {
  complianceReloadFromStart()
}

function onComplianceNext(): void {
  if (!complianceHasNext.value) {
    return
  }
  if (compliancePageIndex.value === complianceCursors.value.length - 1) {
    complianceCursors.value.push(complianceNextCursor.value)
  }
  compliancePageIndex.value += 1
  void loadCompliance(complianceCursors.value[compliancePageIndex.value])
}

function onCompliancePrev(): void {
  if (!complianceHasPrev.value) {
    return
  }
  compliancePageIndex.value -= 1
  void loadCompliance(complianceCursors.value[compliancePageIndex.value])
}

// ---------------------------------------------------------------------------
// 子资源二：每日计数器（GET .../daily-counters，wallet.read）。
// 独立 loading + 独立游标栈分页（游标=后端不透明 next_cursor，按 business_date 降序）。
// 累计金额字段为 numeric::text，原样展示，绝不算术。
// ---------------------------------------------------------------------------
const counterItems = ref<WalletDailyCounter[]>([])
const counterLoading = ref(false)
const counterLimit = ref(10)
const counterCursors = ref<string[]>([''])
const counterPageIndex = ref(0)
const counterNextCursor = ref('')

const counterHasPrev = computed(() => counterPageIndex.value > 0)
const counterHasNext = computed(() => counterNextCursor.value !== '')

async function loadCounter(cursor: string): Promise<void> {
  if (!merchantNo.value || !address.value) {
    return
  }
  counterLoading.value = true
  try {
    const page = await listWalletDailyCounters(merchantNo.value, address.value, {
      limit: counterLimit.value,
      cursor: cursor || undefined,
    })
    counterItems.value = page.items
    counterNextCursor.value = page.next_cursor ?? ''
  } catch (error) {
    const apiError = toApiError(error)
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    ElMessage.error(messageForApiError(apiError))
  } finally {
    counterLoading.value = false
  }
}

function counterReloadFromStart(): void {
  counterCursors.value = ['']
  counterPageIndex.value = 0
  counterNextCursor.value = ''
  void loadCounter('')
}

function onCounterLimitChange(): void {
  counterReloadFromStart()
}

function onCounterNext(): void {
  if (!counterHasNext.value) {
    return
  }
  if (counterPageIndex.value === counterCursors.value.length - 1) {
    counterCursors.value.push(counterNextCursor.value)
  }
  counterPageIndex.value += 1
  void loadCounter(counterCursors.value[counterPageIndex.value])
}

function onCounterPrev(): void {
  if (!counterHasPrev.value) {
    return
  }
  counterPageIndex.value -= 1
  void loadCounter(counterCursors.value[counterPageIndex.value])
}

onMounted(() => {
  void load()
  if (merchantNo.value && address.value) {
    complianceReloadFromStart()
    counterReloadFromStart()
  }
})
</script>

<template>
  <div v-loading="loading" class="wallet-detail">
    <div class="wallet-detail__head">
      <div class="wallet-detail__title-wrap">
        <el-button text @click="goBack">返回列表</el-button>
        <h2 class="wallet-detail__title">收款钱包详情</h2>
      </div>
    </div>

    <el-card v-if="wallet" shadow="never">
      <el-descriptions :column="2" border>
        <el-descriptions-item label="所属商户">{{ wallet.merchant_no }}</el-descriptions-item>
        <el-descriptions-item label="收款地址">
          <span class="wallet-detail__mono">{{ wallet.address }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="网络">{{ wallet.network }}</el-descriptions-item>
        <el-descriptions-item label="资产">{{ wallet.asset }}</el-descriptions-item>
        <el-descriptions-item label="标签">{{ wallet.label || '—' }}</el-descriptions-item>
        <el-descriptions-item label="优先级">{{ wallet.priority }}</el-descriptions-item>
        <el-descriptions-item label="状态">
          <el-tag :type="statusMeta.type" effect="plain">{{ statusMeta.label }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="健康状态">
          <el-tag :type="healthMeta.type" effect="plain">{{ healthMeta.label }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="归属验证状态">
          <el-tag :type="ownershipMeta.type" effect="plain">{{ ownershipMeta.label }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="归属验证方法">
          {{ wallet.ownership_method || '—' }}
        </el-descriptions-item>
        <el-descriptions-item label="合规状态">
          <el-tag :type="complianceMeta.type" effect="plain">{{ complianceMeta.label }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="版本">{{ wallet.version }}</el-descriptions-item>
        <el-descriptions-item label="单日限额">
          {{ formatAmount(wallet.daily_limit, wallet.asset) }}
        </el-descriptions-item>
        <el-descriptions-item label="单笔最小金额">
          {{ formatAmount(wallet.minimum_amount, wallet.asset) }}
        </el-descriptions-item>
        <el-descriptions-item label="单笔最大金额">
          {{ formatAmount(wallet.maximum_amount, wallet.asset) }}
        </el-descriptions-item>
        <el-descriptions-item label="分配序号">{{ wallet.assignment_sequence }}</el-descriptions-item>
        <el-descriptions-item label="当前待处理笔数">
          {{ wallet.current_pending_count }}
        </el-descriptions-item>
        <el-descriptions-item label="最大待处理笔数">
          {{ wallet.max_pending_count }}
        </el-descriptions-item>
        <el-descriptions-item label="归属验证时间">
          {{ formatDateTime(wallet.ownership_verified_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="合规检查时间">
          {{ formatDateTime(wallet.compliance_checked_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="合规有效期至">
          {{ formatDateTime(wallet.compliance_valid_until) }}
        </el-descriptions-item>
        <el-descriptions-item label="隔离时间">
          {{ formatDateTime(wallet.quarantined_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="最近分配时间">
          {{ formatDateTime(wallet.last_assigned_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="健康检查时间">
          {{ formatDateTime(wallet.health_checked_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="创建时间">
          {{ formatDateTime(wallet.created_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="更新时间">
          {{ formatDateTime(wallet.updated_at) }}
        </el-descriptions-item>
      </el-descriptions>
      <el-alert
        class="wallet-detail__amount-note"
        title="金额精度说明：单日限额 / 单笔最小 / 单笔最大金额由后端以十进制文本（numeric::text）原样返回，前端不解析、不做算术，按原样展示以保精度。"
        type="info"
        :closable="false"
        show-icon
      />
    </el-card>

    <el-empty v-else-if="!loading" description="未找到该收款钱包" />

    <el-card class="wallet-detail__subcard" shadow="never">
      <template #header>
        <div class="wallet-detail__subcard-head">
          <span class="wallet-detail__subcard-title">合规检查历史</span>
          <div class="wallet-detail__subcard-tools">
            <span class="wallet-detail__limit-label">每页</span>
            <el-select
              v-model="complianceLimit"
              style="width: 96px"
              @change="onComplianceLimitChange"
            >
              <el-option :value="10" label="10 条" />
              <el-option :value="20" label="20 条" />
              <el-option :value="50" label="50 条" />
            </el-select>
            <el-button :loading="complianceLoading" @click="complianceReloadFromStart">
              刷新
            </el-button>
          </div>
        </div>
      </template>

      <el-table v-loading="complianceLoading" :data="complianceItems" border stripe>
        <el-table-column label="核验类型" width="150">
          <template #default="{ row }">
            <el-tag :type="walletCheckTypeMeta(row.check_type).type" effect="plain">
              {{ walletCheckTypeMeta(row.check_type).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="核验结果" width="110">
          <template #default="{ row }">
            <el-tag :type="complianceStatusMeta(row.result).type" effect="plain">
              {{ complianceStatusMeta(row.result).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="provider" label="服务方" min-width="140" show-overflow-tooltip />
        <el-table-column
          prop="trust_domain"
          label="信任域"
          min-width="160"
          show-overflow-tooltip
        />
        <el-table-column label="区块高度" min-width="130">
          <template #default="{ row }">{{ row.block_number ?? '—' }}</template>
        </el-table-column>
        <el-table-column label="区块哈希" min-width="180" show-overflow-tooltip>
          <template #default="{ row }">
            <span v-if="row.block_hash" class="wallet-detail__mono">{{ row.block_hash }}</span>
            <span v-else class="wallet-detail__muted">—</span>
          </template>
        </el-table-column>
        <el-table-column label="核验时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.checked_at) }}</template>
        </el-table-column>
        <el-table-column label="有效期至" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.valid_until) }}</template>
        </el-table-column>
        <el-table-column label="错误码" min-width="120" show-overflow-tooltip>
          <template #default="{ row }">
            <span v-if="row.error_code">{{ row.error_code }}</span>
            <span v-else class="wallet-detail__muted">—</span>
          </template>
        </el-table-column>
        <el-table-column label="创建时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
        </el-table-column>
        <template #empty>
          <el-empty description="无合规检查记录" />
        </template>
      </el-table>

      <div class="wallet-detail__pager">
        <span class="wallet-detail__pager-info">第 {{ compliancePageIndex + 1 }} 页</span>
        <el-button
          :disabled="!complianceHasPrev || complianceLoading"
          @click="onCompliancePrev"
        >
          上一页
        </el-button>
        <el-button
          :disabled="!complianceHasNext || complianceLoading"
          @click="onComplianceNext"
        >
          下一页
        </el-button>
      </div>
    </el-card>

    <el-card class="wallet-detail__subcard" shadow="never">
      <template #header>
        <div class="wallet-detail__subcard-head">
          <span class="wallet-detail__subcard-title">每日计数器</span>
          <div class="wallet-detail__subcard-tools">
            <span class="wallet-detail__limit-label">每页</span>
            <el-select
              v-model="counterLimit"
              style="width: 96px"
              @change="onCounterLimitChange"
            >
              <el-option :value="10" label="10 条" />
              <el-option :value="20" label="20 条" />
              <el-option :value="50" label="50 条" />
            </el-select>
            <el-button :loading="counterLoading" @click="counterReloadFromStart">刷新</el-button>
          </div>
        </div>
      </template>

      <el-table v-loading="counterLoading" :data="counterItems" border stripe>
        <el-table-column prop="business_date" label="业务日" min-width="130" />
        <el-table-column
          prop="timezone_snapshot"
          label="时区快照"
          min-width="150"
          show-overflow-tooltip
        />
        <el-table-column label="预留金额（原子）" min-width="180" show-overflow-tooltip>
          <template #default="{ row }">
            <span class="wallet-detail__mono">{{ row.reserved_amount_atomic }}</span>
          </template>
        </el-table-column>
        <el-table-column label="已确认到账（原子）" min-width="190" show-overflow-tooltip>
          <template #default="{ row }">
            <span class="wallet-detail__mono">{{ row.confirmed_received_amount_atomic }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="invoice_count" label="发票计数" min-width="110" />
        <el-table-column prop="version" label="版本" min-width="90" />
        <el-table-column label="更新时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.updated_at) }}</template>
        </el-table-column>
        <template #empty>
          <el-empty description="无每日计数器记录" />
        </template>
      </el-table>

      <el-alert
        class="wallet-detail__amount-note"
        title="金额精度说明：预留 / 已确认到账原子金额由后端以十进制文本（numeric::text）原样返回，前端不解析、不做算术，按原样展示以保精度。"
        type="info"
        :closable="false"
        show-icon
      />

      <div class="wallet-detail__pager">
        <span class="wallet-detail__pager-info">第 {{ counterPageIndex + 1 }} 页</span>
        <el-button :disabled="!counterHasPrev || counterLoading" @click="onCounterPrev">
          上一页
        </el-button>
        <el-button :disabled="!counterHasNext || counterLoading" @click="onCounterNext">
          下一页
        </el-button>
      </div>
    </el-card>
  </div>
</template>

<style scoped>
.wallet-detail__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.wallet-detail__title-wrap {
  display: flex;
  align-items: center;
  gap: 12px;
}
.wallet-detail__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.wallet-detail__mono {
  font-family: var(--el-font-family-mono, monospace);
  word-break: break-all;
}
.wallet-detail__amount-note {
  margin-top: 16px;
}
.wallet-detail__muted {
  color: var(--el-text-color-secondary);
}
.wallet-detail__subcard {
  margin-top: 16px;
}
.wallet-detail__subcard-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.wallet-detail__subcard-title {
  font-size: 15px;
  font-weight: 600;
}
.wallet-detail__subcard-tools {
  display: flex;
  align-items: center;
  gap: 8px;
}
.wallet-detail__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.wallet-detail__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.wallet-detail__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
