<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import {
  listRateProviderPairConfigs,
  type RateProviderPairConfig,
} from '@/api/rateProviderPairConfigs'
import { messageForApiError, toApiError } from '@/api/errors'
import { dash, formatDateTime, pairConfigStatusMeta } from './format'

// 采集器配对配置列表：纯只读，游标分页（游标为后端不透明游标，原样回传）。
// 后端仅接受 limit + cursor，无其他过滤维度；无详情端点，故行不可点击、无跳转。
const router = useRouter()

const items = ref<RateProviderPairConfig[]>([])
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
    const page = await listRateProviderPairConfigs({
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
  <div class="rppc-list">
    <div class="rppc-list__head">
      <h2 class="rppc-list__title">采集器配对配置</h2>
    </div>

    <div class="rppc-list__toolbar">
      <div class="rppc-list__toolbar-right">
        <span class="rppc-list__limit-label">每页</span>
        <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
          <el-option :value="10" label="10 条" />
          <el-option :value="20" label="20 条" />
          <el-option :value="50" label="50 条" />
        </el-select>
        <el-button :loading="loading" @click="reloadFromStart">刷新</el-button>
      </div>
    </div>

    <el-table v-loading="loading" :data="items" border stripe>
      <el-table-column prop="provider_code" label="提供方" min-width="140" show-overflow-tooltip />
      <el-table-column prop="pricing_currency_code" label="计价币种" width="100" />
      <el-table-column prop="payment_network" label="支付网络" width="110" />
      <el-table-column prop="payment_chain_id" label="链ID" min-width="120" show-overflow-tooltip />
      <el-table-column prop="payment_asset_code" label="支付资产" width="100" />
      <el-table-column prop="source_name" label="来源" min-width="140" show-overflow-tooltip />
      <el-table-column label="固定汇率" min-width="130" align="right" show-overflow-tooltip>
        <template #default="{ row }">{{ dash(row.fixed_rate) }}</template>
      </el-table-column>
      <el-table-column prop="poll_interval_seconds" label="轮询间隔(秒)" width="120" align="right" />
      <el-table-column
        prop="max_observation_age_seconds"
        label="最大观测时效(秒)"
        width="140"
        align="right"
      />
      <el-table-column
        prop="max_future_skew_seconds"
        label="最大未来偏移(秒)"
        width="140"
        align="right"
      />
      <el-table-column prop="max_validity_seconds" label="最大有效期(秒)" width="130" align="right" />
      <el-table-column prop="failure_threshold" label="失败阈值" width="100" align="right" />
      <el-table-column prop="base_backoff_seconds" label="基础退避(秒)" width="120" align="right" />
      <el-table-column prop="max_backoff_seconds" label="最大退避(秒)" width="120" align="right" />
      <el-table-column label="状态" width="100">
        <template #default="{ row }">
          <el-tag :type="pairConfigStatusMeta(row.status).type" effect="plain">
            {{ pairConfigStatusMeta(row.status).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="状态原因码" min-width="150" show-overflow-tooltip>
        <template #default="{ row }">{{ dash(row.status_reason_code) }}</template>
      </el-table-column>
      <el-table-column prop="config_version" label="配置版本" width="100" align="right" />
      <el-table-column label="状态变更时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.status_changed_at) }}</template>
      </el-table-column>
      <el-table-column label="创建时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
      </el-table-column>
      <template #empty>
        <span>暂无采集器配对配置数据</span>
      </template>
    </el-table>

    <div class="rppc-list__pager">
      <span class="rppc-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.rppc-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.rppc-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.rppc-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.rppc-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.rppc-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.rppc-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.rppc-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
