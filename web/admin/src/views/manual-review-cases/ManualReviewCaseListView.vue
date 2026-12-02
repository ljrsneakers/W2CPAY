<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import {
  listManualReviewCases,
  type ListManualReviewCasesParams,
  type ManualReviewCase,
} from '@/api/manualReviewCases'
import { messageForApiError, toApiError } from '@/api/errors'
import { downloadNdjsonExport } from '@/api/download'
import { formatDateTime, manualReviewStatusMeta, yesNoLabel } from './format'

// 人工复核案件列表：纯只读，游标分页（游标=case_no）+ 服务端过滤。
// 过滤维度全部由后端处理：status / reason_code / pending_chain_work（三态）/
// created_from、created_to（半开区间 [from, to)）。点击案件号或“查看”进入详情。
const router = useRouter()

const items = ref<ManualReviewCase[]>([])
const loading = ref(false)
const limit = ref(20)
const exporting = ref(false)

// 服务端过滤条件。
const statusFilter = ref('')
const reasonCodeFilter = ref('')
// pending_chain_work 三态：'' = 全部，'true' = 待链上处理，'false' = 无需链上处理。
const pendingChainWorkFilter = ref('')
// 创建时间范围（本地 Date 对象数组），提交时转为严格 RFC3339。
const createdRange = ref<[Date, Date] | null>(null)

// 游标栈：cursors[i] 是加载第 i 页所用的游标（第 0 页为空串表示从头开始）。
const cursors = ref<string[]>([''])
const pageIndex = ref(0)
const nextCursor = ref('')

const hasPrev = computed(() => pageIndex.value > 0)
const hasNext = computed(() => nextCursor.value !== '')

// 由当前过滤条件构造服务端查询参数（limit / cursor 由调用方补充）。
function buildFilterParams(): ListManualReviewCasesParams {
  const params: ListManualReviewCasesParams = {}
  if (statusFilter.value) {
    params.status = statusFilter.value
  }
  const reasonCode = reasonCodeFilter.value.trim()
  if (reasonCode) {
    params.reason_code = reasonCode
  }
  if (pendingChainWorkFilter.value) {
    params.pending_chain_work = pendingChainWorkFilter.value === 'true'
  }
  const range = createdRange.value
  if (range && range[0] && range[1]) {
    params.created_from = range[0].toISOString()
    params.created_to = range[1].toISOString()
  }
  return params
}

async function load(cursor: string): Promise<void> {
  loading.value = true
  try {
    const page = await listManualReviewCases({
      ...buildFilterParams(),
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

function reloadFromStart(): void {
  cursors.value = ['']
  pageIndex.value = 0
  nextCursor.value = ''
  void load('')
}

function onLimitChange(): void {
  reloadFromStart()
}

// 查询：应用当前过滤条件并回到第 1 页。
function onSearch(): void {
  reloadFromStart()
}

// 导出 NDJSON：复用与列表同源的 buildFilterParams()（仅服务端过滤维度，本就不含
// limit / cursor），显式挑出各维度透传，保证导出结果与当前列表口径一致。空值由助手剔除。
async function onExport(): Promise<void> {
  exporting.value = true
  try {
    const filter = buildFilterParams()
    await downloadNdjsonExport('/manual-review-cases/export', 'manual-review-cases', {
      status: filter.status,
      reason_code: filter.reason_code,
      pending_chain_work: filter.pending_chain_work,
      created_from: filter.created_from,
      created_to: filter.created_to,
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

// 重置：清空所有过滤条件并回到第 1 页。
function onReset(): void {
  statusFilter.value = ''
  reasonCodeFilter.value = ''
  pendingChainWorkFilter.value = ''
  createdRange.value = null
  reloadFromStart()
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

function openDetail(item: ManualReviewCase): void {
  void router.push({
    name: 'manual-review-case-detail',
    params: { caseNo: item.case_no },
  })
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
  <div class="mrc-list">
    <div class="mrc-list__head">
      <h2 class="mrc-list__title">人工复核案件</h2>
    </div>

    <div class="mrc-list__filters">
      <el-select
        v-model="statusFilter"
        class="mrc-list__filter-status"
        placeholder="状态（全部）"
        clearable
      >
        <el-option label="全部" value="" />
        <el-option label="待处理" value="OPEN" />
        <el-option label="处理中" value="IN_PROGRESS" />
        <el-option label="已解决" value="RESOLVED" />
        <el-option label="已取消" value="CANCELLED" />
      </el-select>
      <el-input
        v-model="reasonCodeFilter"
        class="mrc-list__filter-reason"
        placeholder="按原因码筛选"
        clearable
      />
      <el-select
        v-model="pendingChainWorkFilter"
        class="mrc-list__filter-pending"
        placeholder="待链上处理（全部）"
        clearable
      >
        <el-option label="全部" value="" />
        <el-option label="待链上处理" value="true" />
        <el-option label="无需链上处理" value="false" />
      </el-select>
      <el-date-picker
        v-model="createdRange"
        type="datetimerange"
        class="mrc-list__filter-range"
        range-separator="至"
        start-placeholder="创建时间起"
        end-placeholder="创建时间止（不含）"
      />
      <el-button type="primary" :loading="loading" @click="onSearch">查询</el-button>
      <el-button :disabled="loading" @click="onReset">重置</el-button>
    </div>

    <div class="mrc-list__toolbar">
      <div class="mrc-list__toolbar-right">
        <span class="mrc-list__limit-label">每页</span>
        <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
          <el-option :value="10" label="10 条" />
          <el-option :value="20" label="20 条" />
          <el-option :value="50" label="50 条" />
        </el-select>
        <el-button :loading="exporting" :disabled="exporting" @click="onExport">导出 NDJSON</el-button>
        <el-button :loading="loading" @click="reloadFromStart">刷新</el-button>
      </div>
    </div>

    <el-table
      v-loading="loading"
      :data="items"
      border
      stripe
      row-key="case_no"
      @row-click="(row: ManualReviewCase) => openDetail(row)"
    >
      <el-table-column prop="case_no" label="案件号" min-width="200" show-overflow-tooltip>
        <template #default="{ row }">
          <el-button text type="primary" @click.stop="openDetail(row as ManualReviewCase)">
            {{ row.case_no }}
          </el-button>
        </template>
      </el-table-column>
      <el-table-column prop="merchant_no" label="商户号" min-width="160" show-overflow-tooltip />
      <el-table-column label="发票号" min-width="180" show-overflow-tooltip>
        <template #default="{ row }">
          <el-button
            v-if="row.invoice_no"
            text
            type="primary"
            @click.stop="openInvoice(row.invoice_no)"
          >
            {{ row.invoice_no }}
          </el-button>
          <span v-else class="mrc-list__muted">—</span>
        </template>
      </el-table-column>
      <el-table-column prop="reason_code" label="原因码" min-width="150" show-overflow-tooltip />
      <el-table-column label="状态" width="110">
        <template #default="{ row }">
          <el-tag :type="manualReviewStatusMeta(row.status).type" effect="plain">
            {{ manualReviewStatusMeta(row.status).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="待链上处理" width="120">
        <template #default="{ row }">
          <el-tag v-if="row.pending_chain_work" type="warning" effect="plain">是</el-tag>
          <el-tag v-else type="info" effect="plain">否</el-tag>
        </template>
      </el-table-column>
      <el-table-column label="原取消有效" width="110">
        <template #default="{ row }">{{ yesNoLabel(row.original_cancellation_valid) }}</template>
      </el-table-column>
      <el-table-column label="创建时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
      </el-table-column>
      <el-table-column label="解决时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.resolved_at) }}</template>
      </el-table-column>
      <el-table-column label="操作" width="100" fixed="right">
        <template #default="{ row }">
          <el-button text type="primary" @click.stop="openDetail(row as ManualReviewCase)">查看</el-button>
        </template>
      </el-table-column>
      <template #empty>
        <span>暂无人工复核案件数据</span>
      </template>
    </el-table>

    <div class="mrc-list__pager">
      <span class="mrc-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.mrc-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.mrc-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.mrc-list__filters {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 12px;
  margin-bottom: 12px;
}
.mrc-list__filter-status {
  width: 160px;
}
.mrc-list__filter-reason {
  width: 200px;
}
.mrc-list__filter-pending {
  width: 180px;
}
.mrc-list__filter-range {
  width: 360px;
}
.mrc-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.mrc-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.mrc-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.mrc-list__muted {
  color: var(--el-text-color-secondary);
}
.mrc-list :deep(.el-table__row) {
  cursor: pointer;
}
.mrc-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.mrc-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
