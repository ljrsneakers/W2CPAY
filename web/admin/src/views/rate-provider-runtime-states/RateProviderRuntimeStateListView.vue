<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import {
  listRateProviderRuntimeStates,
  type RateProviderRuntimeState,
} from '@/api/rateProviderRuntimeStates'
import { messageForApiError, toApiError } from '@/api/errors'
import { dash, formatDateTime, formatHttpStatus, sourceStatusMeta } from './format'

// 采集器运行时状态列表：纯只读，游标分页（游标为后端不透明游标，原样回传）。
// 后端仅接受 limit + cursor，无其他过滤维度；无详情端点，故行不可点击、无跳转。
const router = useRouter()

const items = ref<RateProviderRuntimeState[]>([])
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
    const page = await listRateProviderRuntimeStates({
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
  <div class="rprs-list">
    <div class="rprs-list__head">
      <h2 class="rprs-list__title">采集器运行时状态</h2>
    </div>

    <div class="rprs-list__toolbar">
      <div class="rprs-list__toolbar-right">
        <span class="rprs-list__limit-label">每页</span>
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
      <el-table-column prop="display_name" label="显示名" min-width="160" show-overflow-tooltip />
      <el-table-column prop="source_name" label="来源" min-width="140" show-overflow-tooltip />
      <el-table-column label="来源状态" width="110">
        <template #default="{ row }">
          <el-tag :type="sourceStatusMeta(row.source_status).type" effect="plain">
            {{ sourceStatusMeta(row.source_status).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="consecutive_failures" label="连续失败" width="100" align="right" />
      <el-table-column
        prop="provider_pair_config_version"
        label="配对配置版本"
        width="130"
        align="right"
      />
      <el-table-column label="下次轮询" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.next_poll_at) }}</template>
      </el-table-column>
      <el-table-column label="上次领取" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.last_claimed_at) }}</template>
      </el-table-column>
      <el-table-column label="上次成功" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.last_success_at) }}</template>
      </el-table-column>
      <el-table-column label="上次失败" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.last_failure_at) }}</template>
      </el-table-column>
      <el-table-column label="上次观测" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.last_observation_at) }}</template>
      </el-table-column>
      <el-table-column label="上次错误码" min-width="150" show-overflow-tooltip>
        <template #default="{ row }">{{ dash(row.last_error_code) }}</template>
      </el-table-column>
      <el-table-column label="上次HTTP状态" width="120" align="right">
        <template #default="{ row }">{{ formatHttpStatus(row.last_http_status) }}</template>
      </el-table-column>
      <el-table-column prop="last_latency_ms" label="上次时延(ms)" width="120" align="right" />
      <el-table-column label="更新时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.updated_at) }}</template>
      </el-table-column>
      <template #empty>
        <span>暂无采集器运行时状态数据</span>
      </template>
    </el-table>

    <div class="rprs-list__pager">
      <span class="rprs-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.rprs-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.rprs-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.rprs-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.rprs-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.rprs-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.rprs-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.rprs-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
