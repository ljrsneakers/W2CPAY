<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import { listRateSources, type RateSource } from '@/api/rateSources'
import { messageForApiError, toApiError } from '@/api/errors'
import { dash, formatDateTime, providerTypeMeta, rateSourceStatusMeta } from './format'

// 汇率来源列表：纯只读，游标分页（游标=provider_code）。
// 后端仅接受 limit / cursor，无任何过滤维度；无详情端点，故不做行内跳转。
const router = useRouter()

const items = ref<RateSource[]>([])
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
    const page = await listRateSources({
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
  <div class="rs-list">
    <div class="rs-list__head">
      <h2 class="rs-list__title">汇率来源</h2>
    </div>

    <div class="rs-list__toolbar">
      <div class="rs-list__toolbar-right">
        <span class="rs-list__limit-label">每页</span>
        <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
          <el-option :value="10" label="10 条" />
          <el-option :value="20" label="20 条" />
          <el-option :value="50" label="50 条" />
        </el-select>
        <el-button :loading="loading" @click="reloadFromStart">刷新</el-button>
      </div>
    </div>

    <el-table v-loading="loading" :data="items" border stripe row-key="provider_code">
      <el-table-column prop="provider_code" label="提供方代码" min-width="160" show-overflow-tooltip />
      <el-table-column prop="display_name" label="显示名" min-width="180" show-overflow-tooltip />
      <el-table-column prop="trust_domain" label="信任域" min-width="160" show-overflow-tooltip />
      <el-table-column label="类型" width="120">
        <template #default="{ row }">
          <el-tag :type="providerTypeMeta(row.provider_type).type" effect="plain">
            {{ providerTypeMeta(row.provider_type).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="状态" width="100">
        <template #default="{ row }">
          <el-tag :type="rateSourceStatusMeta(row.status).type" effect="plain">
            {{ rateSourceStatusMeta(row.status).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="状态原因码" min-width="160" show-overflow-tooltip>
        <template #default="{ row }">{{ dash(row.status_reason_code) }}</template>
      </el-table-column>
      <el-table-column prop="config_version" label="配置版本" min-width="100" align="right" />
      <el-table-column label="创建时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
      </el-table-column>
      <el-table-column label="更新时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.updated_at) }}</template>
      </el-table-column>
      <el-table-column label="状态变更时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.status_changed_at) }}</template>
      </el-table-column>
      <template #empty>
        <span>暂无汇率来源数据</span>
      </template>
    </el-table>

    <div class="rs-list__pager">
      <span class="rs-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.rs-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.rs-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.rs-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.rs-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.rs-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.rs-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.rs-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
