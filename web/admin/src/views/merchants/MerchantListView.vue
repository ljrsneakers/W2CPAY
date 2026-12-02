<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import { listMerchants, type Merchant } from '@/api/merchants'
import { messageForApiError, toApiError } from '@/api/errors'
import { Permission } from '@/api/types'
import { useAuthStore } from '@/stores/auth'
import { formatDateTime, formatMarkupBps, merchantStatusMeta } from './format'

// 商户列表：游标分页 + 当前页客户端筛选。后端仅支持 limit + cursor（无服务端搜索），
// 因此筛选框只在“当前页”内过滤，并在 UI 上明确标注。
const router = useRouter()
const auth = useAuthStore()

const canWrite = computed(() => auth.hasAllPermissions([Permission.MerchantWrite]))

const items = ref<Merchant[]>([])
const loading = ref(false)
const limit = ref(20)
const filterText = ref('')

// 游标栈：cursors[i] 是加载第 i 页所用的游标（第 0 页为空串表示从头开始）。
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
      item.merchant_no.toLowerCase().includes(keyword) ||
      item.name.toLowerCase().includes(keyword),
  )
})

async function load(cursor: string): Promise<void> {
  loading.value = true
  try {
    const page = await listMerchants({
      limit: limit.value,
      cursor: cursor || undefined,
    })
    items.value = page.items
    nextCursor.value = page.next_cursor ?? ''
  } catch (error) {
    const apiError = toApiError(error)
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

function openDetail(merchant: Merchant): void {
  void router.push({
    name: 'merchant-detail',
    params: { merchantNo: merchant.merchant_no },
  })
}

function openCreate(): void {
  void router.push({ name: 'merchant-create' })
}

onMounted(() => {
  reloadFromStart()
})
</script>

<template>
  <div class="merchant-list">
    <div class="merchant-list__head">
      <h2 class="merchant-list__title">商户</h2>
      <el-button v-if="canWrite" type="primary" @click="openCreate">创建商户</el-button>
    </div>

    <div class="merchant-list__toolbar">
      <el-input
        v-model="filterText"
        class="merchant-list__filter"
        placeholder="按编号 / 名称筛选（仅当前页）"
        clearable
      />
      <div class="merchant-list__toolbar-right">
        <span class="merchant-list__limit-label">每页</span>
        <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
          <el-option :value="10" label="10 条" />
          <el-option :value="20" label="20 条" />
          <el-option :value="50" label="50 条" />
        </el-select>
        <el-button :loading="loading" @click="reloadFromStart">刷新</el-button>
      </div>
    </div>

    <el-table
      v-loading="loading"
      :data="filteredItems"
      border
      stripe
      row-key="merchant_no"
      @row-click="(row: Merchant) => openDetail(row)"
    >
      <el-table-column prop="merchant_no" label="商户编号" min-width="160" />
      <el-table-column prop="name" label="名称" min-width="180" show-overflow-tooltip />
      <el-table-column label="状态" width="110">
        <template #default="{ row }">
          <el-tag :type="merchantStatusMeta(row.status).type" effect="plain">
            {{ merchantStatusMeta(row.status).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column label="计价货币" width="120">
        <template #default="{ row }">{{ row.default_pricing_currency.code }}</template>
      </el-table-column>
      <el-table-column label="默认加价" min-width="160">
        <template #default="{ row }">{{ formatMarkupBps(row.default_markup_bps) }}</template>
      </el-table-column>
      <el-table-column prop="timezone" label="时区" min-width="150" />
      <el-table-column label="更新时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.updated_at) }}</template>
      </el-table-column>
      <el-table-column label="操作" width="100" fixed="right">
        <template #default="{ row }">
          <el-button text type="primary" @click.stop="openDetail(row as Merchant)">查看</el-button>
        </template>
      </el-table-column>
      <template #empty>
        <span>暂无商户数据</span>
      </template>
    </el-table>

    <div class="merchant-list__pager">
      <span class="merchant-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.merchant-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.merchant-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.merchant-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
}
.merchant-list__filter {
  max-width: 320px;
}
.merchant-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.merchant-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.merchant-list :deep(.el-table__row) {
  cursor: pointer;
}
.merchant-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.merchant-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
