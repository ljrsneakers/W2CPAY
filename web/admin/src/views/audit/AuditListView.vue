<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import { listAuditLogs, type AuditLog } from '@/api/audit'
import { messageForApiError, toApiError } from '@/api/errors'
import { downloadNdjsonExport } from '@/api/download'
import { actorTypeMeta, formatDateTime } from './format'

// 审计日志列表：纯只读，顶层端点 GET /audit-logs（limit + cursor，最新在前，无服务端搜索）。
// **后端无详情端点**，故本页仅列表、不做行点击进详情。
// 游标 next_cursor 为**不透明 base64url 令牌**：前端当黑盒字符串，仅翻页时原样回传，绝不解析。
// 筛选框只在“当前页”内过滤（action / resource_type / reason），并在 UI 上明确标注。
const router = useRouter()

const items = ref<AuditLog[]>([])
const loading = ref(false)
const limit = ref(20)
const filterText = ref('')
const exporting = ref(false)

// 游标栈：cursors[i] 是加载第 i 页所用的不透明游标（第 0 页为空串表示从最新一条开始）。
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
      item.action.toLowerCase().includes(keyword) ||
      item.resource_type.toLowerCase().includes(keyword) ||
      (item.reason ?? '').toLowerCase().includes(keyword),
  )
})

async function load(cursor: string): Promise<void> {
  loading.value = true
  try {
    const page = await listAuditLogs({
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

// 导出 NDJSON：本页仅有客户端“当前页”文本过滤（无服务端过滤维度），因此不透传任何
// 过滤参数（更不含 limit / cursor），导出授权范围内的全部审计日志。
async function onExport(): Promise<void> {
  exporting.value = true
  try {
    await downloadNdjsonExport('/audit-logs/export', 'audit-logs', {})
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

onMounted(() => {
  reloadFromStart()
})
</script>

<template>
  <div class="audit-list">
    <div class="audit-list__head">
      <h2 class="audit-list__title">审计日志</h2>
    </div>

    <div class="audit-list__toolbar">
      <el-input
        v-model="filterText"
        class="audit-list__filter"
        placeholder="按动作 / 资源类型 / 原因筛选（仅当前页）"
        clearable
      />
      <div class="audit-list__toolbar-right">
        <span class="audit-list__limit-label">每页</span>
        <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
          <el-option :value="10" label="10 条" />
          <el-option :value="20" label="20 条" />
          <el-option :value="50" label="50 条" />
        </el-select>
        <el-button :loading="exporting" :disabled="exporting" @click="onExport">导出 NDJSON</el-button>
        <el-button :loading="loading" @click="reloadFromStart">刷新</el-button>
      </div>
    </div>

    <el-table v-loading="loading" :data="filteredItems" border stripe>
      <el-table-column label="时间" min-width="180">
        <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
      </el-table-column>
      <el-table-column prop="action" label="动作" min-width="200" show-overflow-tooltip />
      <el-table-column prop="resource_type" label="资源类型" min-width="150" show-overflow-tooltip />
      <el-table-column label="执行者" width="110">
        <template #default="{ row }">
          <el-tag :type="actorTypeMeta(row.actor_type).type" effect="plain">
            {{ actorTypeMeta(row.actor_type).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="原因" min-width="240">
        <template #default="{ row }">
          <span v-if="row.reason">{{ row.reason }}</span>
          <span v-else class="audit-list__muted">—</span>
        </template>
      </el-table-column>
      <template #empty>
        <span>暂无审计日志</span>
      </template>
    </el-table>

    <div class="audit-list__pager">
      <span class="audit-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.audit-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.audit-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.audit-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
}
.audit-list__filter {
  max-width: 360px;
}
.audit-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.audit-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.audit-list__muted {
  color: var(--el-text-color-secondary);
}
.audit-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.audit-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
