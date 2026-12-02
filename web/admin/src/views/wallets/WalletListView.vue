<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import { listWallets, type Wallet } from '@/api/wallets'
import { listMerchants, type Merchant } from '@/api/merchants'
import { messageForApiError, toApiError } from '@/api/errors'
import {
  complianceStatusMeta,
  formatDateTime,
  healthStatusMeta,
  ownershipStatusMeta,
  walletStatusMeta,
} from './format'

// 钱包列表：纯只读。钱包从属于商户，后端列表端点为
// GET /merchants/{merchant_no}/wallets（limit + cursor，cursor 为后端返回的不透明分页令牌，无服务端搜索）。
// 因此本页顶部提供“商户选择器”（与店铺列表一致）：优先加载商户列表（需 merchant.read），
// 同时允许直接输入商户编号（allow-create），以兼容仅有 wallet.read 的操作员；
// 选定商户后再游标分页加载其钱包，并以当前页客户端筛选（address / label）。
const route = useRoute()
const router = useRouter()

// ---- 商户选择器 ----
interface MerchantOption {
  value: string
  label: string
}
const merchantOptions = ref<MerchantOption[]>([])
const merchantLoadForbidden = ref(false)
const selectedMerchantNo = ref('')

// ---- 钱包列表（游标分页） ----
const items = ref<Wallet[]>([])
const loading = ref(false)
const limit = ref(20)
const filterText = ref('')

// 游标栈：cursors[i] 是加载第 i 页所用的游标（第 0 页为空串表示从头开始）。
// 游标为后端返回的不透明分页令牌（base64url，内部为 (address, id) keyset），前端只原样存取、不解析。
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
      item.address.toLowerCase().includes(keyword) ||
      (item.label ?? '').toLowerCase().includes(keyword),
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
    // 仅有 wallet.read 而无 merchant.read 时会 403：降级为纯手工输入商户编号。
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
    const page = await listWallets(merchantNo, {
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
    name: 'wallet-list',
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

function openDetail(wallet: Wallet): void {
  void router.push({
    name: 'wallet-detail',
    params: { merchantNo: wallet.merchant_no, address: wallet.address },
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
  <div class="wallet-list">
    <div class="wallet-list__head">
      <h2 class="wallet-list__title">收款钱包</h2>
    </div>

    <div class="wallet-list__merchant">
      <span class="wallet-list__merchant-label">所属商户</span>
      <el-select
        :model-value="selectedMerchantNo"
        class="wallet-list__merchant-select"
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
      <span v-if="merchantLoadForbidden" class="wallet-list__merchant-hint">
        无商户读取权限，请直接输入商户编号
      </span>
    </div>

    <template v-if="hasMerchant">
      <div class="wallet-list__toolbar">
        <el-input
          v-model="filterText"
          class="wallet-list__filter"
          placeholder="按地址 / 标签筛选（仅当前页）"
          clearable
        />
        <div class="wallet-list__toolbar-right">
          <span class="wallet-list__limit-label">每页</span>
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
        row-key="address"
        @row-click="(row: Wallet) => openDetail(row)"
      >
        <el-table-column prop="address" label="收款地址" min-width="220" show-overflow-tooltip />
        <el-table-column prop="label" label="标签" min-width="120" show-overflow-tooltip>
          <template #default="{ row }">{{ row.label || '—' }}</template>
        </el-table-column>
        <el-table-column label="资产 / 网络" min-width="130">
          <template #default="{ row }">{{ row.asset }} / {{ row.network }}</template>
        </el-table-column>
        <el-table-column label="状态" width="100">
          <template #default="{ row }">
            <el-tag :type="walletStatusMeta(row.status).type" effect="plain">
              {{ walletStatusMeta(row.status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="健康" width="100">
          <template #default="{ row }">
            <el-tag :type="healthStatusMeta(row.health_status).type" effect="plain">
              {{ healthStatusMeta(row.health_status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="归属" width="110">
          <template #default="{ row }">
            <el-tag :type="ownershipStatusMeta(row.ownership_status).type" effect="plain">
              {{ ownershipStatusMeta(row.ownership_status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="合规" width="100">
          <template #default="{ row }">
            <el-tag :type="complianceStatusMeta(row.compliance_status).type" effect="plain">
              {{ complianceStatusMeta(row.compliance_status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="待处理" width="100">
          <template #default="{ row }">
            {{ row.current_pending_count }} / {{ row.max_pending_count }}
          </template>
        </el-table-column>
        <el-table-column label="更新时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.updated_at) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="100" fixed="right">
          <template #default="{ row }">
            <el-button text type="primary" @click.stop="openDetail(row as Wallet)">查看</el-button>
          </template>
        </el-table-column>
        <template #empty>
          <span>该商户下暂无收款钱包</span>
        </template>
      </el-table>

      <div class="wallet-list__pager">
        <span class="wallet-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
        <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
        <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
      </div>
    </template>

    <el-empty v-else description="请先选择或输入一个商户以查看其收款钱包" />
  </div>
</template>

<style scoped>
.wallet-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.wallet-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.wallet-list__merchant {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 16px;
}
.wallet-list__merchant-label {
  font-size: 13px;
  color: var(--el-text-color-regular);
}
.wallet-list__merchant-select {
  width: 360px;
}
.wallet-list__merchant-hint {
  font-size: 12px;
  color: var(--el-text-color-secondary);
}
.wallet-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  margin-bottom: 12px;
}
.wallet-list__filter {
  max-width: 320px;
}
.wallet-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.wallet-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.wallet-list :deep(.el-table__row) {
  cursor: pointer;
}
.wallet-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.wallet-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
