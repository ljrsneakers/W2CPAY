<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import {
  listRateQuotes,
  type ListRateQuotesParams,
  type RateQuote,
} from '@/api/rateQuotes'
import { messageForApiError, toApiError } from '@/api/errors'
import { downloadNdjsonExport } from '@/api/download'
import { consumedMeta, dash, formatDateTime, roundingModeMeta } from './format'

// 汇率报价台账：纯只读，游标分页（DESC 最新优先，游标不透明）+ 服务端过滤。
// 后端列表端点为顶层 GET /rate-quotes（limit + cursor，无单对象详情端点），并支持
// 服务端过滤（pricing_currency_code / payment_network / payment_asset_code /
// source_name 字符串等值，created_from / created_to 半开区间 [from, to)，
// consumed 三态）。因此筛选是服务端行为：修改筛选条件并点“查询”会重置分页到
// 第 1 页，再带服务端参数从头加载。
const router = useRouter()

const items = ref<RateQuote[]>([])
const loading = ref(false)
const limit = ref(20)
const exporting = ref(false)

// 筛选表单（草稿态）：仅在点击“查询”/“重置”时快照进 appliedFilter 并生效。
const pricingCurrencyFilter = ref('')
const paymentNetworkFilter = ref('')
const paymentAssetFilter = ref('')
const sourceNameFilter = ref('')
const consumedFilter = ref<'' | 'true' | 'false'>('')
const createdRange = ref<[Date, Date] | null>(null)

// 已生效的服务端筛选快照；翻页（上一页/下一页/刷新）沿用它，不受草稿态影响。
const appliedFilter = ref<ListRateQuotesParams>({})

// 游标栈：cursors[i] 是加载第 i 页所用的游标（第 0 页为空串表示从头开始）。
const cursors = ref<string[]>([''])
const pageIndex = ref(0)
const nextCursor = ref('')

const hasPrev = computed(() => pageIndex.value > 0)
const hasNext = computed(() => nextCursor.value !== '')

// 从当前筛选表单构造服务端查询参数：仅在设置时拼接，空值一律省略。
function currentFilterParams(): ListRateQuotesParams {
  const params: ListRateQuotesParams = {}
  const pricingCurrency = pricingCurrencyFilter.value.trim()
  if (pricingCurrency) {
    params.pricing_currency_code = pricingCurrency
  }
  const paymentNetwork = paymentNetworkFilter.value.trim()
  if (paymentNetwork) {
    params.payment_network = paymentNetwork
  }
  const paymentAsset = paymentAssetFilter.value.trim()
  if (paymentAsset) {
    params.payment_asset_code = paymentAsset
  }
  const sourceName = sourceNameFilter.value.trim()
  if (sourceName) {
    params.source_name = sourceName
  }
  if (consumedFilter.value === 'true') {
    params.consumed = true
  } else if (consumedFilter.value === 'false') {
    params.consumed = false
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
    const page = await listRateQuotes({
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
  pricingCurrencyFilter.value = ''
  paymentNetworkFilter.value = ''
  paymentAssetFilter.value = ''
  sourceNameFilter.value = ''
  consumedFilter.value = ''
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
    await downloadNdjsonExport('/rate-quotes/export', 'rate-quotes', {
      pricing_currency_code: appliedFilter.value.pricing_currency_code,
      payment_network: appliedFilter.value.payment_network,
      payment_asset_code: appliedFilter.value.payment_asset_code,
      source_name: appliedFilter.value.source_name,
      consumed: appliedFilter.value.consumed,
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

onMounted(() => {
  reloadFromStart()
})
</script>

<template>
  <div class="rate-quote-list">
    <div class="rate-quote-list__head">
      <h2 class="rate-quote-list__title">汇率报价台账</h2>
    </div>

    <div class="rate-quote-list__filters">
      <el-input
        v-model="pricingCurrencyFilter"
        class="rate-quote-list__filter-item"
        placeholder="计价币种"
        clearable
      />

      <el-input
        v-model="paymentNetworkFilter"
        class="rate-quote-list__filter-item"
        placeholder="支付网络"
        clearable
      />

      <el-input
        v-model="paymentAssetFilter"
        class="rate-quote-list__filter-item"
        placeholder="支付资产"
        clearable
      />

      <el-input
        v-model="sourceNameFilter"
        class="rate-quote-list__filter-item"
        placeholder="来源"
        clearable
      />

      <el-select
        v-model="consumedFilter"
        class="rate-quote-list__filter-item"
        placeholder="是否已消费"
      >
        <el-option label="全部" value="" />
        <el-option label="已消费" value="true" />
        <el-option label="未消费" value="false" />
      </el-select>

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

    <div class="rate-quote-list__toolbar">
      <div class="rate-quote-list__toolbar-right">
        <span class="rate-quote-list__limit-label">每页</span>
        <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
          <el-option :value="10" label="10 条" />
          <el-option :value="20" label="20 条" />
          <el-option :value="50" label="50 条" />
        </el-select>
        <el-button :loading="exporting" :disabled="exporting" @click="onExport">导出 NDJSON</el-button>
        <el-button :loading="loading" @click="onRefresh">刷新</el-button>
      </div>
    </div>

    <el-table v-loading="loading" :data="items" border stripe row-key="quote_no">
      <el-table-column prop="quote_no" label="报价号" min-width="180" show-overflow-tooltip />
      <el-table-column prop="pricing_currency_code" label="计价币种" width="100" />
      <el-table-column prop="payment_network" label="支付网络" width="110" />
      <el-table-column prop="payment_chain_id" label="链ID" width="100" show-overflow-tooltip />
      <el-table-column prop="payment_asset_code" label="支付资产" width="100" />
      <el-table-column prop="source_name" label="来源" min-width="140" show-overflow-tooltip />
      <el-table-column label="汇率" min-width="140">
        <template #default="{ row }">{{ dash(row.rate) }}</template>
      </el-table-column>
      <el-table-column label="快照下界" min-width="140">
        <template #default="{ row }">{{ dash(row.min_rate_snapshot) }}</template>
      </el-table-column>
      <el-table-column label="快照上界" min-width="140">
        <template #default="{ row }">{{ dash(row.max_rate_snapshot) }}</template>
      </el-table-column>
      <el-table-column label="计价额" min-width="140">
        <template #default="{ row }">{{ dash(row.quoted_pricing_amount) }}</template>
      </el-table-column>
      <el-table-column label="支付额" min-width="140">
        <template #default="{ row }">{{ dash(row.calculated_payment_amount) }}</template>
      </el-table-column>
      <el-table-column prop="platform_markup_bps" label="平台加价bps" width="120" align="right" />
      <el-table-column prop="merchant_markup_bps" label="商户加价bps" width="120" align="right" />
      <el-table-column prop="store_markup_bps" label="店铺加价bps" width="120" align="right" />
      <el-table-column label="舍入" width="120">
        <template #default="{ row }">
          <el-tag :type="roundingModeMeta(row.rounding_mode).type" effect="plain">
            {{ roundingModeMeta(row.rounding_mode).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="来源观测时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.source_observed_at) }}</template>
      </el-table-column>
      <el-table-column label="来源有效期" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.source_valid_until) }}</template>
      </el-table-column>
      <el-table-column label="过期时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.expires_at) }}</template>
      </el-table-column>
      <el-table-column label="消费" width="100">
        <template #default="{ row }">
          <el-tag :type="consumedMeta(row.consumed_at).type" effect="plain">
            {{ consumedMeta(row.consumed_at).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="消费时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.consumed_at) }}</template>
      </el-table-column>
      <el-table-column label="创建时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
      </el-table-column>
      <template #empty>
        <el-empty description="暂无数据" />
      </template>
    </el-table>

    <div class="rate-quote-list__pager">
      <span class="rate-quote-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.rate-quote-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.rate-quote-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.rate-quote-list__filters {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin-bottom: 12px;
}
.rate-quote-list__filter-item {
  width: 180px;
}
.rate-quote-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.rate-quote-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.rate-quote-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.rate-quote-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.rate-quote-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
