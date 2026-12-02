<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import { listInvoices, type Invoice } from '@/api/invoices'
import { messageForApiError, toApiError } from '@/api/errors'
import { downloadNdjsonExport } from '@/api/download'
import {
  formatAmount,
  formatDateTime,
  fundingOutcomeMeta,
  invoiceStatusMeta,
} from './format'

// 发票列表：纯只读，游标分页 + 当前页客户端筛选。
// 后端列表端点为顶层 GET /invoices（limit + cursor，游标=invoice_no，无服务端搜索），
// 因此筛选框只在“当前页”内过滤，并在 UI 上明确标注。行点击进入详情。
const router = useRouter()

const items = ref<Invoice[]>([])
const loading = ref(false)
const limit = ref(20)
const filterText = ref('')
const exporting = ref(false)

// 游标栈：cursors[i] 是加载第 i 页所用的游标（第 0 页为空串表示从头开始）。
const cursors = ref<string[]>([''])
const pageIndex = ref(0)
const nextCursor = ref('')

const hasPrev = computed(() => pageIndex.value > 0)
const hasNext = computed(() => nextCursor.value !== '')

const filteredItems = computed(() => {
  const keyword = filterText.value.trim().toLowerCase()
  if (!keyword) {
    return items.value
  }
  return items.value.filter(
    (item) =>
      item.invoice_no.toLowerCase().includes(keyword) ||
      item.payment_id.toLowerCase().includes(keyword) ||
      item.payment_address.toLowerCase().includes(keyword),
  )
})

async function load(cursor: string): Promise<void> {
  loading.value = true
  try {
    const page = await listInvoices({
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

// 导出 NDJSON：本列表无服务端过滤（筛选框仅当前页客户端过滤），因此不透传任何过滤
// 参数（更不含 limit / cursor），导出授权范围内的全部发票，与列表口径一致。
async function onExport(): Promise<void> {
  exporting.value = true
  try {
    await downloadNdjsonExport('/invoices/export', 'invoices', {})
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

function openDetail(invoice: Invoice): void {
  void router.push({
    name: 'invoice-detail',
    params: { invoiceNo: invoice.invoice_no },
  })
}

onMounted(() => {
  reloadFromStart()
})
</script>

<template>
  <div class="invoice-list">
    <div class="invoice-list__head">
      <h2 class="invoice-list__title">发票</h2>
    </div>

    <div class="invoice-list__toolbar">
      <el-input
        v-model="filterText"
        class="invoice-list__filter"
        placeholder="按发票编号 / 支付编号 / 收款地址筛选（仅当前页）"
        clearable
      />
      <div class="invoice-list__toolbar-right">
        <span class="invoice-list__limit-label">每页</span>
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
      :data="filteredItems"
      border
      stripe
      row-key="invoice_no"
      @row-click="(row: Invoice) => openDetail(row)"
    >
      <el-table-column prop="invoice_no" label="发票编号" min-width="180" show-overflow-tooltip />
      <el-table-column label="状态" width="110">
        <template #default="{ row }">
          <el-tag :type="invoiceStatusMeta(row.status).type" effect="plain">
            {{ invoiceStatusMeta(row.status).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="资产 / 网络" min-width="140">
        <template #default="{ row }">{{ row.asset }} / {{ row.network }}</template>
      </el-table-column>
      <el-table-column label="期望金额" min-width="170">
        <template #default="{ row }">{{ formatAmount(row.expected_payment_amount, row.asset) }}</template>
      </el-table-column>
      <el-table-column label="资金结果" width="120">
        <template #default="{ row }">
          <el-tag :type="fundingOutcomeMeta(row.funding_outcome).type" effect="plain">
            {{ fundingOutcomeMeta(row.funding_outcome).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="复核" width="80">
        <template #default="{ row }">
          <el-tag v-if="row.review_required" type="danger" effect="plain">需复核</el-tag>
          <span v-else class="invoice-list__muted">—</span>
        </template>
      </el-table-column>
      <el-table-column label="创建时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
      </el-table-column>
      <el-table-column label="操作" width="100" fixed="right">
        <template #default="{ row }">
          <el-button text type="primary" @click.stop="openDetail(row as Invoice)">查看</el-button>
        </template>
      </el-table-column>
      <template #empty>
        <span>暂无发票数据</span>
      </template>
    </el-table>

    <div class="invoice-list__pager">
      <span class="invoice-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.invoice-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.invoice-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.invoice-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
}
.invoice-list__filter {
  max-width: 360px;
}
.invoice-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.invoice-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.invoice-list__muted {
  color: var(--el-text-color-secondary);
}
.invoice-list :deep(.el-table__row) {
  cursor: pointer;
}
.invoice-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.invoice-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
