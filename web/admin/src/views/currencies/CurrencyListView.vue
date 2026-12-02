<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import { listCurrencies, type PricingCurrency } from '@/api/currencies'
import { messageForApiError, toApiError } from '@/api/errors'
import { currencyKindMeta, currencyStatusMeta, dash, formatDateTime } from './format'

// 币种列表：纯只读，游标分页（游标=自然键 code）。后端仅接受 limit + cursor，
// 无其他过滤维度；无详情端点，故行不可点击、无跳转。
const router = useRouter()

const items = ref<PricingCurrency[]>([])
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
    const page = await listCurrencies({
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
  <div class="currency-list">
    <div class="currency-list__head">
      <h2 class="currency-list__title">币种</h2>
    </div>

    <div class="currency-list__toolbar">
      <div class="currency-list__toolbar-right">
        <span class="currency-list__limit-label">每页</span>
        <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
          <el-option :value="10" label="10 条" />
          <el-option :value="20" label="20 条" />
          <el-option :value="50" label="50 条" />
        </el-select>
        <el-button :loading="loading" @click="reloadFromStart">刷新</el-button>
      </div>
    </div>

    <el-table v-loading="loading" :data="items" border stripe row-key="code">
      <el-table-column prop="code" label="代码" min-width="120" show-overflow-tooltip />
      <el-table-column label="类型" width="120">
        <template #default="{ row }">
          <el-tag :type="currencyKindMeta(row.kind).type" effect="plain">
            {{ currencyKindMeta(row.kind).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="name" label="名称" min-width="160" show-overflow-tooltip />
      <el-table-column label="符号" width="100">
        <template #default="{ row }">{{ dash(row.symbol) }}</template>
      </el-table-column>
      <el-table-column prop="display_decimals" label="展示小数位" width="120" />
      <el-table-column prop="calculation_decimals" label="计算小数位" width="120" />
      <el-table-column label="状态" width="100">
        <template #default="{ row }">
          <el-tag :type="currencyStatusMeta(row.status).type" effect="plain">
            {{ currencyStatusMeta(row.status).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="创建时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
      </el-table-column>
      <el-table-column label="更新时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.updated_at) }}</template>
      </el-table-column>
      <template #empty>
        <span>暂无币种数据</span>
      </template>
    </el-table>

    <div class="currency-list__pager">
      <span class="currency-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.currency-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.currency-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.currency-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.currency-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.currency-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.currency-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.currency-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
