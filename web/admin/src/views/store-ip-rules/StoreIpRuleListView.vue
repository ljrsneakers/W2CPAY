<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import { listStoreIpRules, type StoreIpRule } from '@/api/storeIpRules'
import { messageForApiError, toApiError } from '@/api/errors'
import { dash, formatDateTime, ipRuleActionMeta } from './format'

// 店铺 IP 规则列表：纯只读，游标分页（不透明游标）。后端仅接受 limit / cursor，
// 无任何过滤维度；行不可点击，无详情页。
const router = useRouter()

const items = ref<StoreIpRule[]>([])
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
    const page = await listStoreIpRules({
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
  <div class="sir-list">
    <div class="sir-list__head">
      <h2 class="sir-list__title">店铺 IP 规则</h2>
    </div>

    <div class="sir-list__toolbar">
      <div class="sir-list__toolbar-right">
        <span class="sir-list__limit-label">每页</span>
        <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
          <el-option :value="10" label="10 条" />
          <el-option :value="20" label="20 条" />
          <el-option :value="50" label="50 条" />
        </el-select>
        <el-button :loading="loading" @click="reloadFromStart">刷新</el-button>
      </div>
    </div>

    <el-table v-loading="loading" :data="items" border stripe>
      <el-table-column prop="store_no" label="店铺号" min-width="180" show-overflow-tooltip />
      <el-table-column prop="cidr" label="CIDR" min-width="180" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="sir-list__mono">{{ row.cidr }}</span>
        </template>
      </el-table-column>
      <el-table-column label="动作" width="110">
        <template #default="{ row }">
          <el-tag :type="ipRuleActionMeta(row.action).type" effect="plain">
            {{ ipRuleActionMeta(row.action).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="描述" min-width="220" show-overflow-tooltip>
        <template #default="{ row }">{{ dash(row.description) }}</template>
      </el-table-column>
      <el-table-column label="创建时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
      </el-table-column>
      <template #empty>
        <span>暂无店铺 IP 规则数据</span>
      </template>
    </el-table>

    <div class="sir-list__pager">
      <span class="sir-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.sir-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.sir-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.sir-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.sir-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.sir-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.sir-list__mono {
  font-family: var(--el-font-family-mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
}
.sir-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.sir-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
