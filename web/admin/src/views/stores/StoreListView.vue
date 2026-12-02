<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import { listStores, type Store } from '@/api/stores'
import { listMerchants, type Merchant } from '@/api/merchants'
import { messageForApiError, toApiError } from '@/api/errors'
import { Permission } from '@/api/types'
import { useAuthStore } from '@/stores/auth'
import {
  formatDateTime,
  formatMarkupBps,
  matchingModeLabel,
  storeStatusMeta,
} from './format'

// 店铺列表：店铺从属于商户，后端列表端点为
// GET /merchants/{merchant_no}/stores（limit + cursor，无服务端搜索）。
// 因此本页顶部提供“商户选择器”：优先加载商户列表（需 merchant.read），
// 同时允许直接输入商户编号（allow-create），以兼容仅有 store.read 的操作员；
// 选定商户后再游标分页加载其店铺，并以当前页客户端筛选。
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()

const canWrite = computed(() => auth.hasAllPermissions([Permission.StoreWrite]))

// ---- 商户选择器 ----
interface MerchantOption {
  value: string
  label: string
}
const merchantOptions = ref<MerchantOption[]>([])
const merchantLoadForbidden = ref(false)
const selectedMerchantNo = ref('')

// ---- 店铺列表（游标分页） ----
const items = ref<Store[]>([])
const loading = ref(false)
const limit = ref(20)
const filterText = ref('')

// 游标栈：cursors[i] 是加载第 i 页所用的游标（第 0 页为空串表示从头开始）。
const cursors = ref<string[]>([''])
const pageIndex = ref(0)
const nextCursor = ref('')

const hasPrev = computed(() => pageIndex.value > 0)
const hasNext = computed(() => nextCursor.value !== '')
const hasMerchant = computed(() => selectedMerchantNo.value.trim() !== '')

const filteredItems = computed(() => {
  const keyword = filterText.value.trim().toLowerCase()
  if (!keyword) {
    return items.value
  }
  return items.value.filter(
    (item) =>
      item.store_no.toLowerCase().includes(keyword) ||
      item.name.toLowerCase().includes(keyword) ||
      item.domain.toLowerCase().includes(keyword),
  )
})

function ensureMerchantOption(merchantNo: string): void {
  if (!merchantNo) {
    return
  }
  if (!merchantOptions.value.some((option) => option.value === merchantNo)) {
    merchantOptions.value.unshift({ value: merchantNo, label: merchantNo })
  }
}

async function loadMerchantOptions(): Promise<void> {
  try {
    // 尽力加载首页（至多 100 个）商户作为下拉候选；更多商户可直接输入编号。
    const page = await listMerchants({ limit: 100 })
    merchantOptions.value = page.items.map((merchant: Merchant) => ({
      value: merchant.merchant_no,
      label: `${merchant.name}（${merchant.merchant_no}）`,
    }))
  } catch (error) {
    const apiError = toApiError(error)
    // 仅有 store.read 而无 merchant.read 时会 403：降级为纯手工输入商户编号。
    if (apiError.isForbidden) {
      merchantLoadForbidden.value = true
      return
    }
    ElMessage.error(messageForApiError(apiError))
  } finally {
    // 保证 URL 预选或已选商户始终能在选择器中回显。
    ensureMerchantOption(selectedMerchantNo.value)
  }
}

async function load(cursor: string): Promise<void> {
  const merchantNo = selectedMerchantNo.value.trim()
  if (!merchantNo) {
    return
  }
  loading.value = true
  try {
    const page = await listStores(merchantNo, {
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
  items.value = []
  if (hasMerchant.value) {
    void load('')
  }
}

function onMerchantChange(value: string): void {
  selectedMerchantNo.value = (value ?? '').trim()
  ensureMerchantOption(selectedMerchantNo.value)
  filterText.value = ''
  // 把当前商户同步到查询参数，便于分享/刷新保持上下文。
  void router.replace({
    name: 'store-list',
    query: selectedMerchantNo.value
      ? { merchant: selectedMerchantNo.value }
      : {},
  })
  reloadFromStart()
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

function openDetail(store: Store): void {
  void router.push({
    name: 'store-detail',
    params: { merchantNo: store.merchant_no, storeNo: store.store_no },
  })
}

function openCreate(): void {
  if (!hasMerchant.value) {
    return
  }
  void router.push({
    name: 'store-create',
    params: { merchantNo: selectedMerchantNo.value.trim() },
  })
}

onMounted(async () => {
  const queryMerchant = route.query.merchant
  if (typeof queryMerchant === 'string' && queryMerchant.trim()) {
    selectedMerchantNo.value = queryMerchant.trim()
  }
  await loadMerchantOptions()
  reloadFromStart()
})
</script>

<template>
  <div class="store-list">
    <div class="store-list__head">
      <h2 class="store-list__title">店铺</h2>
      <el-button
        v-if="canWrite"
        type="primary"
        :disabled="!hasMerchant"
        @click="openCreate"
      >
        创建店铺
      </el-button>
    </div>

    <div class="store-list__merchant">
      <span class="store-list__merchant-label">所属商户</span>
      <el-select
        :model-value="selectedMerchantNo"
        class="store-list__merchant-select"
        filterable
        allow-create
        clearable
        default-first-option
        placeholder="选择或输入商户编号（如 m_xxx）"
        @update:model-value="onMerchantChange"
      >
        <el-option
          v-for="option in merchantOptions"
          :key="option.value"
          :label="option.label"
          :value="option.value"
        />
      </el-select>
      <span v-if="merchantLoadForbidden" class="store-list__merchant-hint">
        无商户读取权限，请直接输入商户编号
      </span>
    </div>

    <template v-if="hasMerchant">
      <div class="store-list__toolbar">
        <el-input
          v-model="filterText"
          class="store-list__filter"
          placeholder="按编号 / 名称 / 域名筛选（仅当前页）"
          clearable
        />
        <div class="store-list__toolbar-right">
          <span class="store-list__limit-label">每页</span>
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
        row-key="store_no"
        @row-click="(row: Store) => openDetail(row)"
      >
        <el-table-column prop="store_no" label="店铺编号" min-width="150" />
        <el-table-column prop="name" label="名称" min-width="160" show-overflow-tooltip />
        <el-table-column prop="domain" label="域名" min-width="180" show-overflow-tooltip />
        <el-table-column label="状态" width="110">
          <template #default="{ row }">
            <el-tag :type="storeStatusMeta(row.status).type" effect="plain">
              {{ storeStatusMeta(row.status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="匹配模式" min-width="180">
          <template #default="{ row }">{{ matchingModeLabel(row.matching_mode) }}</template>
        </el-table-column>
        <el-table-column label="计价货币" width="110">
          <template #default="{ row }">{{ row.default_pricing_currency.code }}</template>
        </el-table-column>
        <el-table-column label="加价" min-width="150">
          <template #default="{ row }">{{ formatMarkupBps(row.markup_bps) }}</template>
        </el-table-column>
        <el-table-column label="更新时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.updated_at) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="100" fixed="right">
          <template #default="{ row }">
            <el-button text type="primary" @click.stop="openDetail(row as Store)">查看</el-button>
          </template>
        </el-table-column>
        <template #empty>
          <span>该商户下暂无店铺</span>
        </template>
      </el-table>

      <div class="store-list__pager">
        <span class="store-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
        <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
        <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
      </div>
    </template>

    <el-empty v-else description="请先选择或输入一个商户以查看其店铺" />
  </div>
</template>

<style scoped>
.store-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.store-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.store-list__merchant {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 16px;
}
.store-list__merchant-label {
  font-size: 13px;
  color: var(--el-text-color-regular);
}
.store-list__merchant-select {
  width: 360px;
}
.store-list__merchant-hint {
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
.store-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
}
.store-list__filter {
  max-width: 320px;
}
.store-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.store-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.store-list :deep(.el-table__row) {
  cursor: pointer;
}
.store-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.store-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
