<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import {
  listRateProviderEndpoints,
  type RateProviderEndpoint,
} from '@/api/rateProviderEndpoints'
import { messageForApiError, toApiError } from '@/api/errors'
import {
  authSchemeMeta,
  dash,
  endpointKindMeta,
  endpointStatusMeta,
  formatDateTime,
} from './format'

// 采集器端点列表：纯只读，游标分页（游标为后端不透明游标，原样回传）。
// 后端仅接受 limit + cursor，无其他过滤维度；无详情端点，故行不可点击、无跳转。
const router = useRouter()

const items = ref<RateProviderEndpoint[]>([])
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
    const page = await listRateProviderEndpoints({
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
  <div class="rpe-list">
    <div class="rpe-list__head">
      <h2 class="rpe-list__title">采集器端点</h2>
    </div>

    <div class="rpe-list__toolbar">
      <div class="rpe-list__toolbar-right">
        <span class="rpe-list__limit-label">每页</span>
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
      <el-table-column prop="endpoint_code" label="端点码" min-width="140" show-overflow-tooltip />
      <el-table-column label="类型" width="130">
        <template #default="{ row }">
          <el-tag :type="endpointKindMeta(row.endpoint_kind).type" effect="plain">
            {{ endpointKindMeta(row.endpoint_kind).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="主机" min-width="180" show-overflow-tooltip>
        <template #default="{ row }">{{ dash(row.host) }}</template>
      </el-table-column>
      <el-table-column prop="port" label="端口" width="90" align="right" />
      <el-table-column label="基础路径" min-width="160" show-overflow-tooltip>
        <template #default="{ row }">{{ dash(row.base_path) }}</template>
      </el-table-column>
      <el-table-column label="鉴权方案" width="130">
        <template #default="{ row }">
          <el-tag :type="authSchemeMeta(row.auth_scheme).type" effect="plain">
            {{ authSchemeMeta(row.auth_scheme).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="connect_timeout_ms" label="连接超时(ms)" width="120" align="right" />
      <el-table-column prop="request_timeout_ms" label="请求超时(ms)" width="120" align="right" />
      <el-table-column prop="max_response_bytes" label="最大响应字节" width="130" align="right" />
      <el-table-column prop="max_redirects" label="最大重定向" width="110" align="right" />
      <el-table-column label="状态" width="100">
        <template #default="{ row }">
          <el-tag :type="endpointStatusMeta(row.status).type" effect="plain">
            {{ endpointStatusMeta(row.status).label }}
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
        <span>暂无采集器端点数据</span>
      </template>
    </el-table>

    <div class="rpe-list__pager">
      <span class="rpe-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.rpe-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.rpe-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.rpe-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.rpe-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.rpe-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.rpe-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.rpe-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
