<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import {
  listReconciliationFindings,
  type ReconciliationFinding,
} from '@/api/reconciliationFindings'
import { messageForApiError, toApiError } from '@/api/errors'
import {
  dash,
  findingTypeMeta,
  formatDateTime,
  fundingOutcomeMeta,
  mayHaveEscapedMeta,
  paidOutboxStateMeta,
  priorStatusMeta,
  reasonCodeMeta,
} from './format'

// 支付对账取证发现台账：纯只读，游标分页（DESC 最新优先，游标不透明）。后端列表端点为
// 顶层 GET /reconciliation-findings（仅 limit + cursor，无服务端过滤维度、无单对象详情、
// 无导出端点）。
//
// STAGED 感知：该端点由迁移 000061（schema>54，须在不可逆 55-57 cutover 之后 apply）与
// 默认关闭的 flag W2CPAY_RECONCILIATION_FINDING_READ_ENABLED 双重门控。在 cutover 完成并
// 开启 flag 之前，路由未挂载，请求返回 404。此时不视为错误，而是优雅降级为「尚未启用」
// 空态提示，避免误导运营。
const router = useRouter()

const items = ref<ReconciliationFinding[]>([])
const loading = ref(false)
const limit = ref(20)

// STAGED 未启用标志：命中 404（迁移未 apply / flag 关闭）时置真，展示平静空态。
const notEnabled = ref(false)

// 游标栈：cursors[i] 是加载第 i 页所用的游标（第 0 页为空串表示从头开始）。
const cursors = ref<string[]>([''])
const pageIndex = ref(0)
const nextCursor = ref('')

const hasPrev = computed(() => pageIndex.value > 0)
const hasNext = computed(() => nextCursor.value !== '')

async function load(cursor: string): Promise<void> {
  loading.value = true
  try {
    const page = await listReconciliationFindings({
      limit: limit.value,
      cursor: cursor || undefined,
    })
    items.value = page.items
    nextCursor.value = page.next_cursor ?? ''
    notEnabled.value = false
  } catch (error) {
    const apiError = toApiError(error)
    // 403：无权访问，跳转统一的 ForbiddenView。
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    // 404：STAGED 端点尚未启用（迁移 000061 未 apply 或 flag 关闭）。优雅降级：
    // 清空列表并展示平静空态提示，不弹错误。
    if (apiError.status === 404) {
      items.value = []
      nextCursor.value = ''
      notEnabled.value = true
      return
    }
    ElMessage.error(messageForApiError(apiError))
  } finally {
    loading.value = false
  }
}

// 从第 1 页重新加载（换页大小 / 刷新到首页均走此路径）。
function reloadFromStart(): void {
  cursors.value = ['']
  pageIndex.value = 0
  nextCursor.value = ''
  void load('')
}

function onLimitChange(): void {
  reloadFromStart()
}

// 刷新：在当前页位置上原地重载，不改变页码。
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
  <div class="reconciliation-finding-list">
    <div class="reconciliation-finding-list__head">
      <h2 class="reconciliation-finding-list__title">支付对账取证发现台账</h2>
    </div>

    <el-alert
      v-if="notEnabled"
      type="info"
      show-icon
      :closable="false"
      class="reconciliation-finding-list__notice"
      title="此功能尚未启用（需后端开启只读开关后可用）"
      description="对账取证发现台账为分阶段发布能力，需在数据库迁移生效并开启后端只读开关后方可访问。"
    />

    <template v-else>
      <div class="reconciliation-finding-list__toolbar">
        <div class="reconciliation-finding-list__toolbar-right">
          <span class="reconciliation-finding-list__limit-label">每页</span>
          <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
            <el-option :value="10" label="10 条" />
            <el-option :value="20" label="20 条" />
            <el-option :value="50" label="50 条" />
          </el-select>
          <el-button :loading="loading" @click="onRefresh">刷新</el-button>
        </div>
      </div>

      <el-table v-loading="loading" :data="items" border stripe row-key="finding_no">
        <el-table-column prop="finding_no" label="发现号" min-width="180" show-overflow-tooltip fixed />
        <el-table-column prop="invoice_no" label="发票号" min-width="160" show-overflow-tooltip />
        <el-table-column prop="case_no" label="审查案号" min-width="160" show-overflow-tooltip />
        <el-table-column label="发现类型" width="140">
          <template #default="{ row }">
            <el-tag :type="findingTypeMeta(row.finding_type).type" effect="plain">
              {{ findingTypeMeta(row.finding_type).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="原因码" width="150">
          <template #default="{ row }">
            <el-tag :type="reasonCodeMeta(row.reason_code).type" effect="plain">
              {{ reasonCodeMeta(row.reason_code).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="逃逸风险" width="110">
          <template #default="{ row }">
            <el-tag :type="mayHaveEscapedMeta(row.paid_outbox_may_have_escaped).type" effect="plain">
              {{ mayHaveEscapedMeta(row.paid_outbox_may_have_escaped).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="前 outbox 状态" width="130">
          <template #default="{ row }">
            <el-tag :type="paidOutboxStateMeta(row.prior_paid_outbox_state).type" effect="plain">
              {{ paidOutboxStateMeta(row.prior_paid_outbox_state).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column
          prop="prior_paid_outbox_aggregate_version"
          label="outbox 聚合版本"
          width="130"
          align="right"
        />
        <el-table-column
          prop="prior_paid_outbox_attempt_count"
          label="outbox 尝试数"
          width="120"
          align="right"
        />
        <el-table-column label="outbox 可用时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.prior_paid_outbox_available_at) }}</template>
        </el-table-column>
        <el-table-column label="outbox 错误码" min-width="150">
          <template #default="{ row }">{{ dash(row.prior_paid_outbox_last_error_code) }}</template>
        </el-table-column>
        <el-table-column label="outbox 发布时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.prior_paid_outbox_published_at) }}</template>
        </el-table-column>
        <el-table-column label="outbox 取代时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.paid_outbox_superseded_at) }}</template>
        </el-table-column>
        <el-table-column label="前状态" width="110">
          <template #default="{ row }">
            <el-tag :type="priorStatusMeta(row.prior_status).type" effect="plain">
              {{ priorStatusMeta(row.prior_status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="prior_invoice_version" label="前发票版本" width="110" align="right" />
        <el-table-column prop="review_invoice_version" label="复核版本" width="100" align="right" />
        <el-table-column label="进入终态时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.terminal_status_at) }}</template>
        </el-table-column>
        <el-table-column label="资金结果" width="100">
          <template #default="{ row }">
            <el-tag :type="fundingOutcomeMeta(row.prior_funding_outcome).type" effect="plain">
              {{ fundingOutcomeMeta(row.prior_funding_outcome).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="前已收款额" min-width="150">
          <template #default="{ row }">{{ dash(row.prior_received_payment_amount) }}</template>
        </el-table-column>
        <el-table-column label="前已确认款额" min-width="150">
          <template #default="{ row }">{{ dash(row.prior_confirmed_payment_amount) }}</template>
        </el-table-column>
        <el-table-column label="前已收原子额" min-width="160">
          <template #default="{ row }">{{ dash(row.prior_received_amount_atomic) }}</template>
        </el-table-column>
        <el-table-column label="前已确认原子额" min-width="160">
          <template #default="{ row }">{{ dash(row.prior_confirmed_amount_atomic) }}</template>
        </el-table-column>
        <el-table-column label="前检测时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.prior_detected_at) }}</template>
        </el-table-column>
        <el-table-column label="前支付时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.prior_paid_at) }}</template>
        </el-table-column>
        <el-table-column label="发现时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.found_at) }}</template>
        </el-table-column>
        <el-table-column label="创建时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
        </el-table-column>
        <template #empty>
          <el-empty description="暂无数据" />
        </template>
      </el-table>

      <div class="reconciliation-finding-list__pager">
        <span class="reconciliation-finding-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
        <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
        <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
      </div>
    </template>
  </div>
</template>

<style scoped>
.reconciliation-finding-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.reconciliation-finding-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.reconciliation-finding-list__notice {
  margin-bottom: 12px;
}
.reconciliation-finding-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.reconciliation-finding-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.reconciliation-finding-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.reconciliation-finding-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.reconciliation-finding-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
