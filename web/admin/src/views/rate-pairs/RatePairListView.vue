<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import { listRatePairs, type RatePair } from '@/api/ratePairs'
import { messageForApiError, toApiError } from '@/api/errors'
import { dash, formatDateTime, ratePairStatusMeta } from './format'

// 汇率对配置列表：纯只读，游标分页（游标=不透明 base64url，原样回传）。
// 后端仅接受 limit / cursor，无任何过滤维度；无详情端点，故不做行内跳转。
const router = useRouter()

const items = ref<RatePair[]>([])
const loading = ref(false)
const limit = ref(20)

// 游标栈：cursors[i] 是加载第 i 页所用的游标（第 0 页为空串表示从头开始）。
const cursors = ref<string[]>([''])
const pageIndex = ref(0)
const nextCursor = ref('')

const hasPrev = computed(() => pageIndex.value > 0)
const hasNext = computed(() => nextCursor.value !== '')

async function load(cursor: string): Promise<void> {
  loading.value = true
  try {
    const page = await listRatePairs({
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
  <div class="rp-list">
    <div class="rp-list__head">
      <h2 class="rp-list__title">汇率对配置</h2>
    </div>

    <div class="rp-list__toolbar">
      <div class="rp-list__toolbar-right">
        <span class="rp-list__limit-label">每页</span>
        <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
          <el-option :value="10" label="10 条" />
          <el-option :value="20" label="20 条" />
          <el-option :value="50" label="50 条" />
        </el-select>
        <el-button :loading="loading" @click="reloadFromStart">刷新</el-button>
      </div>
    </div>

    <el-table v-loading="loading" :data="items" border stripe>
      <el-table-column prop="pricing_currency_code" label="计价币种" min-width="110" show-overflow-tooltip />
      <el-table-column prop="payment_network" label="支付网络" min-width="120" show-overflow-tooltip />
      <el-table-column prop="payment_chain_id" label="链ID" min-width="110" show-overflow-tooltip />
      <el-table-column prop="payment_asset_code" label="支付资产" min-width="110" show-overflow-tooltip />
      <el-table-column prop="direction" label="方向" min-width="240" show-overflow-tooltip />
      <el-table-column label="最小汇率" min-width="140" align="right">
        <template #default="{ row }">{{ dash(row.min_rate) }}</template>
      </el-table-column>
      <el-table-column label="最大汇率" min-width="140" align="right">
        <template #default="{ row }">{{ dash(row.max_rate) }}</template>
      </el-table-column>
      <el-table-column prop="max_quote_age_seconds" label="最大报价时效(秒)" min-width="140" align="right" />
      <el-table-column prop="min_source_count" label="最小来源数" min-width="120" align="right" />
      <el-table-column prop="max_source_deviation_bps" label="最大来源偏差(bps)" min-width="150" align="right" />
      <el-table-column prop="max_total_markup_bps" label="最大总加价(bps)" min-width="140" align="right" />
      <el-table-column prop="quote_commit_margin_seconds" label="报价提交余量(秒)" min-width="140" align="right" />
      <el-table-column label="状态" width="100">
        <template #default="{ row }">
          <el-tag :type="ratePairStatusMeta(row.status).type" effect="plain">
            {{ ratePairStatusMeta(row.status).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="config_version" label="配置版本" min-width="100" align="right" />
      <el-table-column label="创建时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
      </el-table-column>
      <el-table-column label="更新时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.updated_at) }}</template>
      </el-table-column>
      <template #empty>
        <span>暂无汇率对配置数据</span>
      </template>
    </el-table>

    <div class="rp-list__pager">
      <span class="rp-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.rp-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.rp-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.rp-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.rp-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.rp-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.rp-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.rp-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
