<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import {
  listPaymentIntents,
  type ListPaymentIntentsParams,
  type PaymentIntent,
} from '@/api/paymentIntents'
import { messageForApiError, toApiError } from '@/api/errors'
import { downloadNdjsonExport } from '@/api/download'
import {
  formatAmount,
  formatDateTime,
  fundingOutcomeMeta,
  invoiceStatusMeta,
} from '../invoices/format'

// 支付意图监控列表：纯只读，游标分页 + 服务端过滤。
// 后端列表端点为顶层 GET /payment-intents（limit + cursor，游标=payment_id，
// 无单对象详情端点），并支持服务端过滤（status / created_from / created_to /
// external_order_id / funding_outcome / review_required）。因此筛选是服务端行为：
// 修改筛选条件并点“查询”会重置分页到第 1 页，再带服务端参数从头加载。
const router = useRouter()

// 供筛选下拉复用的枚举取值（中文标签经 invoiceStatusMeta / fundingOutcomeMeta 派生）。
const STATUS_OPTIONS = [
  'PENDING',
  'DETECTED',
  'PARTIAL',
  'CONFIRMING',
  'PAID',
  'OVERPAID',
  'EXPIRED',
  'CANCELLED',
  'MANUAL_REVIEW',
  'REFUNDED',
] as const
const FUNDING_OUTCOME_OPTIONS = ['NONE', 'PARTIAL', 'EXACT', 'OVERPAID'] as const

const items = ref<PaymentIntent[]>([])
const loading = ref(false)
const limit = ref(20)
const exporting = ref(false)

// 筛选表单（草稿态）：仅在点击“查询”/“重置”时快照进 appliedFilter 并生效。
const statusFilter = ref('')
const fundingOutcomeFilter = ref('')
const reviewRequiredFilter = ref<'' | 'true' | 'false'>('')
const externalOrderIdFilter = ref('')
const createdRange = ref<[Date, Date] | null>(null)

// 已生效的服务端筛选快照；翻页（上一页/下一页/刷新）沿用它，不受草稿态影响。
const appliedFilter = ref<ListPaymentIntentsParams>({})

// 游标栈：cursors[i] 是加载第 i 页所用的游标（第 0 页为空串表示从头开始）。
const cursors = ref<string[]>([''])
const pageIndex = ref(0)
const nextCursor = ref('')

const hasPrev = computed(() => pageIndex.value > 0)
const hasNext = computed(() => nextCursor.value !== '')

// 从当前筛选表单构造服务端查询参数：仅在设置时拼接，空值一律省略。
function currentFilterParams(): ListPaymentIntentsParams {
  const params: ListPaymentIntentsParams = {}
  if (statusFilter.value) {
    params.status = statusFilter.value
  }
  if (fundingOutcomeFilter.value) {
    params.funding_outcome = fundingOutcomeFilter.value
  }
  if (reviewRequiredFilter.value === 'true') {
    params.review_required = true
  } else if (reviewRequiredFilter.value === 'false') {
    params.review_required = false
  }
  const externalOrderId = externalOrderIdFilter.value.trim()
  if (externalOrderId) {
    params.external_order_id = externalOrderId
  }
  if (createdRange.value) {
    // 半开区间 [from, to)；严格 RFC3339 由 Date.toISOString() 产出。
    params.created_from = createdRange.value[0].toISOString()
    params.created_to = createdRange.value[1].toISOString()
  }
  return params
}

async function load(cursor: string): Promise<void> {
  loading.value = true
  try {
    const page = await listPaymentIntents({
      ...appliedFilter.value,
      limit: limit.value,
      cursor: cursor || undefined,
    })
    items.value = page.items
    nextCursor.value = page.next_cursor ?? ''
  } catch (error) {
    const apiError = toApiError(error)
    // 403：无权访问，跳转统一的 ForbiddenView。
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    ElMessage.error(messageForApiError(apiError))
  } finally {
    loading.value = false
  }
}

// 快照当前筛选并从第 1 页重新加载（“查询”/换页大小均走此路径）。
function reloadFromStart(): void {
  appliedFilter.value = currentFilterParams()
  cursors.value = ['']
  pageIndex.value = 0
  nextCursor.value = ''
  void load('')
}

function onReset(): void {
  statusFilter.value = ''
  fundingOutcomeFilter.value = ''
  reviewRequiredFilter.value = ''
  externalOrderIdFilter.value = ''
  createdRange.value = null
  reloadFromStart()
}

function onLimitChange(): void {
  reloadFromStart()
}

// 导出 NDJSON：只透传“已应用”的服务端过滤快照（appliedFilter），显式挑出各过滤维度，
// 绝不包含 limit / cursor，保证导出结果与当前可见列表口径一致。空值由助手自动剔除。
async function onExport(): Promise<void> {
  exporting.value = true
  try {
    await downloadNdjsonExport('/payment-intents/export', 'payment-intents', {
      status: appliedFilter.value.status,
      funding_outcome: appliedFilter.value.funding_outcome,
      review_required: appliedFilter.value.review_required,
      external_order_id: appliedFilter.value.external_order_id,
      created_from: appliedFilter.value.created_from,
      created_to: appliedFilter.value.created_to,
    })
    ElMessage.success('导出已开始下载')
  } catch (error) {
    const apiError = toApiError(error)
    if (apiError.isForbidden) {
      ElMessage.error('无权导出')
    } else {
      ElMessage.error('导出失败，请稍后重试')
    }
  } finally {
    exporting.value = false
  }
}

// 刷新：在已生效筛选与当前页位置上原地重载，不改变筛选或页码。
function onRefresh(): void {
  void load(cursors.value[pageIndex.value])
}

function onNext(): void {
  if (!hasNext.value) {
    return
  }
  if (pageIndex.value === cursors.value.length - 1) {
    cursors.value.push(nextCursor.value)
  }
  pageIndex.value += 1
  void load(cursors.value[pageIndex.value])
}

function onPrev(): void {
  if (!hasPrev.value) {
    return
  }
  pageIndex.value -= 1
  void load(cursors.value[pageIndex.value])
}

function openInvoice(invoiceNo: string): void {
  void router.push({
    name: 'invoice-detail',
    params: { invoiceNo },
  })
}

onMounted(() => {
  reloadFromStart()
})
</script>

<template>
  <div class="payment-intent-list">
    <div class="payment-intent-list__head">
      <h2 class="payment-intent-list__title">支付意图</h2>
    </div>

    <div class="payment-intent-list__filters">
      <el-select
        v-model="statusFilter"
        class="payment-intent-list__filter-item"
        placeholder="状态"
      >
        <el-option label="全部状态" value="" />
        <el-option
          v-for="status in STATUS_OPTIONS"
          :key="status"
          :label="invoiceStatusMeta(status).label"
          :value="status"
        />
      </el-select>

      <el-select
        v-model="fundingOutcomeFilter"
        class="payment-intent-list__filter-item"
        placeholder="资金结果"
      >
        <el-option label="全部资金结果" value="" />
        <el-option
          v-for="outcome in FUNDING_OUTCOME_OPTIONS"
          :key="outcome"
          :label="fundingOutcomeMeta(outcome).label"
          :value="outcome"
        />
      </el-select>

      <el-select
        v-model="reviewRequiredFilter"
        class="payment-intent-list__filter-item"
        placeholder="复核"
      >
        <el-option label="全部" value="" />
        <el-option label="需复核" value="true" />
        <el-option label="无需复核" value="false" />
      </el-select>

      <el-input
        v-model="externalOrderIdFilter"
        class="payment-intent-list__filter-item"
        placeholder="外部订单号"
        clearable
      />

      <el-date-picker
        v-model="createdRange"
        type="datetimerange"
        range-separator="至"
        start-placeholder="创建起始时间"
        end-placeholder="创建结束时间"
      />

      <el-button type="primary" :loading="loading" @click="reloadFromStart">查询</el-button>
      <el-button @click="onReset">重置</el-button>
    </div>

    <div class="payment-intent-list__toolbar">
      <div class="payment-intent-list__toolbar-right">
        <span class="payment-intent-list__limit-label">每页</span>
        <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
          <el-option :value="10" label="10 条" />
          <el-option :value="20" label="20 条" />
          <el-option :value="50" label="50 条" />
        </el-select>
        <el-button :loading="exporting" :disabled="exporting" @click="onExport">导出 NDJSON</el-button>
        <el-button :loading="loading" @click="onRefresh">刷新</el-button>
      </div>
    </div>

    <el-table v-loading="loading" :data="items" border stripe row-key="payment_id">
      <el-table-column prop="payment_id" label="支付ID" min-width="180" show-overflow-tooltip />
      <el-table-column prop="merchant_no" label="商户号" min-width="140" show-overflow-tooltip />
      <el-table-column prop="external_order_id" label="外部订单号" min-width="160" show-overflow-tooltip />
      <el-table-column label="计价" min-width="150">
        <template #default="{ row }">{{ formatAmount(row.pricing_amount, row.pricing_currency_code) }}</template>
      </el-table-column>
      <el-table-column prop="invoice_attempt_count" label="尝试次数" width="100" align="right" />
      <el-table-column label="当前状态" width="110">
        <template #default="{ row }">
          <el-tag v-if="row.current_status" :type="invoiceStatusMeta(row.current_status).type" effect="plain">
            {{ invoiceStatusMeta(row.current_status).label }}
          </el-tag>
          <span v-else class="payment-intent-list__muted">—</span>
        </template>
      </el-table-column>
      <el-table-column label="资金结果" width="120">
        <template #default="{ row }">
          <el-tag v-if="row.current_funding_outcome" :type="fundingOutcomeMeta(row.current_funding_outcome).type" effect="plain">
            {{ fundingOutcomeMeta(row.current_funding_outcome).label }}
          </el-tag>
          <span v-else class="payment-intent-list__muted">—</span>
        </template>
      </el-table-column>
      <el-table-column label="应收" min-width="150">
        <template #default="{ row }">{{ formatAmount(row.expected_payment_amount) }}</template>
      </el-table-column>
      <el-table-column label="实收" min-width="150">
        <template #default="{ row }">{{ formatAmount(row.received_payment_amount) }}</template>
      </el-table-column>
      <el-table-column label="当前发票" min-width="180">
        <template #default="{ row }">
          <el-link
            v-if="row.current_invoice_no"
            type="primary"
            :underline="false"
            @click="openInvoice(row.current_invoice_no)"
          >
            {{ row.current_invoice_no }}
          </el-link>
          <span v-else class="payment-intent-list__muted">—</span>
        </template>
      </el-table-column>
      <el-table-column label="创建时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
      </el-table-column>
      <template #empty>
        <el-empty description="暂无数据" />
      </template>
    </el-table>

    <div class="payment-intent-list__pager">
      <span class="payment-intent-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.payment-intent-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.payment-intent-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.payment-intent-list__filters {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 12px;
}
.payment-intent-list__filter-item {
  width: 180px;
}
.payment-intent-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.payment-intent-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.payment-intent-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.payment-intent-list__muted {
  color: var(--el-text-color-secondary);
}
.payment-intent-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.payment-intent-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
