<script setup lang="ts">
import { onMounted, computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import {
  listOrphanTransactions,
  type OrphanTransaction,
} from '@/api/orphanTransactions'
import { messageForApiError, toApiError } from '@/api/errors'
import {
  confirmationStatusMeta,
  finalityStatusMeta,
  formatDateTime,
  transactionStatusMeta,
  truncateMiddle,
} from './format'

// 孤儿 / UNMATCHED 链上交易取证台账：纯只读，游标分页（按内部 id DESC、最新优先，游标不透明）。
// 后端固定按 match_status='UNMATCHED' 过滤，仅接受 limit / cursor，无其它服务端过滤维度；
// 无单对象详情端点，故不做行内跳转。
//
// **全局范围**：一笔 UNMATCHED 交易没有发票 → 没有商户，无法按租户收窄。这是仅限平台管理员的、
// 跨租户的原始链上到账取证面（“钱到了链上、却没有入账”）。页首以 el-alert 明示此语义。
//
// STAGED（未活）感知：本端点由默认关闭的 W2CPAY_ORPHAN_TRANSACTION_READ_ENABLED flag 门控,
// 且依赖迁移 000067(schema>54,需 000055-057 cutover 后才 apply)。在开关关闭或迁移未落地前,
// 路由未挂载,请求返回 404。此时以平静的空状态 el-alert 提示“尚未启用”,不当作错误弹窗打扰运营;
// 其余错误照常走统一错误映射。
const router = useRouter()

const items = ref<OrphanTransaction[]>([])
const loading = ref(false)
const limit = ref(20)

// STAGED 降级标记:命中 404 / 未启用时置真,渲染空状态提示、隐藏表格与翻页。
const notEnabled = ref(false)

// 游标栈:cursors[i] 是加载第 i 页所用的游标(第 0 页为空串表示从头开始)。
const cursors = ref<string[]>([''])
const pageIndex = ref(0)
const nextCursor = ref('')

const hasPrev = computed(() => pageIndex.value > 0)
const hasNext = computed(() => nextCursor.value !== '')

async function load(cursor: string): Promise<void> {
  loading.value = true
  try {
    const page = await listOrphanTransactions({
      limit: limit.value,
      cursor: cursor || undefined,
    })
    items.value = page.items
    nextCursor.value = page.next_cursor ?? ''
    notEnabled.value = false
  } catch (error) {
    const apiError = toApiError(error)
    // 403:无权访问,跳转统一的 ForbiddenView。
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    // 404 / 未找到:STAGED 端点尚未启用(flag 关或迁移 000067 未落地),优雅降级为空状态。
    if (apiError.status === 404 || apiError.code === 'RESOURCE_NOT_FOUND') {
      notEnabled.value = true
      items.value = []
      nextCursor.value = ''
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
  <div class="orphan-list">
    <div class="orphan-list__head">
      <h2 class="orphan-list__title">孤儿链上交易</h2>
    </div>

    <el-alert
      v-if="notEnabled"
      class="orphan-list__notice"
      type="info"
      :closable="false"
      show-icon
      title="此功能尚未启用（需后端开启只读开关后可用）"
      description="孤儿链上交易取证只读接口尚未上线：需在数据库完成迁移升级并开启只读开关后方可查看。"
    />

    <template v-else>
      <el-alert
        class="orphan-list__scope"
        type="warning"
        :closable="false"
        show-icon
        title="平台级取证数据（全局、跨租户）"
        description="孤儿交易指链上已到账、却从未分配给任何发票的支付（match_status = UNMATCHED），因而没有对应商户/店铺，无法按租户收窄。此处为“钱到了链上、却没有入账”的排查视图。"
      />

      <div class="orphan-list__toolbar">
        <div class="orphan-list__toolbar-right">
          <span class="orphan-list__limit-label">每页</span>
          <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
            <el-option :value="10" label="10 条" />
            <el-option :value="20" label="20 条" />
            <el-option :value="50" label="50 条" />
          </el-select>
          <el-button :loading="loading" @click="reloadFromStart">刷新</el-button>
        </div>
      </div>

      <el-table v-loading="loading" :data="items" border stripe row-key="txid">
        <el-table-column prop="network" label="链" width="90" />
        <el-table-column label="交易哈希" min-width="200">
          <template #default="{ row }">
            <el-tooltip :content="row.txid" placement="top" :show-after="300">
              <span class="orphan-list__mono">{{ truncateMiddle(row.txid) }}</span>
            </el-tooltip>
          </template>
        </el-table-column>
        <el-table-column prop="event_index" label="事件序号" width="100" align="right" />
        <el-table-column label="转出地址" min-width="180">
          <template #default="{ row }">
            <el-tooltip :content="row.from_address" placement="top" :show-after="300">
              <span class="orphan-list__mono">{{ truncateMiddle(row.from_address) }}</span>
            </el-tooltip>
          </template>
        </el-table-column>
        <el-table-column label="收款地址" min-width="180">
          <template #default="{ row }">
            <el-tooltip :content="row.to_address" placement="top" :show-after="300">
              <span class="orphan-list__mono">{{ truncateMiddle(row.to_address) }}</span>
            </el-tooltip>
          </template>
        </el-table-column>
        <el-table-column label="代币合约" min-width="180">
          <template #default="{ row }">
            <el-tooltip :content="row.token_contract" placement="top" :show-after="300">
              <span class="orphan-list__mono">{{ truncateMiddle(row.token_contract) }}</span>
            </el-tooltip>
          </template>
        </el-table-column>
        <el-table-column label="金额" min-width="180" align="right">
          <template #default="{ row }">
            <span class="orphan-list__mono">{{ row.amount }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="block_number" label="区块高度" width="120" align="right" />
        <el-table-column label="交易状态" width="100">
          <template #default="{ row }">
            <el-tag :type="transactionStatusMeta(row.transaction_status).type" effect="plain">
              {{ transactionStatusMeta(row.transaction_status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="确认状态" width="100">
          <template #default="{ row }">
            <el-tag :type="confirmationStatusMeta(row.confirmation_status).type" effect="plain">
              {{ confirmationStatusMeta(row.confirmation_status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="终局状态" width="100">
          <template #default="{ row }">
            <el-tag :type="finalityStatusMeta(row.finality_status).type" effect="plain">
              {{ finalityStatusMeta(row.finality_status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="区块时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.block_timestamp) }}</template>
        </el-table-column>
        <el-table-column label="首次观测时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.first_seen_at) }}</template>
        </el-table-column>
        <el-table-column label="确认时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.confirmed_at) }}</template>
        </el-table-column>
        <template #empty>
          <el-empty description="暂无数据" />
        </template>
      </el-table>

      <div class="orphan-list__pager">
        <span class="orphan-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
        <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
        <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
      </div>
    </template>
  </div>
</template>

<style scoped>
.orphan-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.orphan-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.orphan-list__notice {
  margin-bottom: 12px;
}
.orphan-list__scope {
  margin-bottom: 12px;
}
.orphan-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.orphan-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.orphan-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.orphan-list__mono {
  font-family: var(--el-font-family-monospace, monospace);
  font-size: 12px;
}
.orphan-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.orphan-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
