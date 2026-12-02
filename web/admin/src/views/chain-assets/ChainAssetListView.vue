<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import { listChainAssets, type ChainAsset } from '@/api/chainAssets'
import { messageForApiError, toApiError } from '@/api/errors'
import { chainAssetStatusMeta, dash, formatDateTime } from './format'

// 链上资产列表：纯只读，游标分页（游标为后端不透明 base64url，原样回传）。
// 后端仅接受 limit + cursor，无其他过滤维度；无详情端点，故行不可点击、无跳转。
const router = useRouter()

const items = ref<ChainAsset[]>([])
const loading = ref(false)
const limit = ref(20)

// 游标栈：cursors[i] 是加载第 i 页所用的游标（第 0 页为空串表示从头开始）。
// 每个非首页游标均来自上一页返回的 next_cursor（不透明，原样透传）。
const cursors = ref<string[]>([''])
const pageIndex = ref(0)
const nextCursor = ref('')

const hasPrev = computed(() => pageIndex.value > 0)
const hasNext = computed(() => nextCursor.value !== '')

async function load(cursor: string): Promise<void> {
  loading.value = true
  try {
    const page = await listChainAssets({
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
  <div class="chain-asset-list">
    <div class="chain-asset-list__head">
      <h2 class="chain-asset-list__title">链上资产</h2>
    </div>

    <div class="chain-asset-list__toolbar">
      <div class="chain-asset-list__toolbar-right">
        <span class="chain-asset-list__limit-label">每页</span>
        <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
          <el-option :value="10" label="10 条" />
          <el-option :value="20" label="20 条" />
          <el-option :value="50" label="50 条" />
        </el-select>
        <el-button :loading="loading" @click="reloadFromStart">刷新</el-button>
      </div>
    </div>

    <el-table v-loading="loading" :data="items" border stripe>
      <el-table-column prop="currency_code" label="币种" min-width="110" show-overflow-tooltip />
      <el-table-column prop="network" label="网络" min-width="110" show-overflow-tooltip />
      <el-table-column prop="chain_id" label="链ID" min-width="120" show-overflow-tooltip />
      <el-table-column prop="asset_code" label="资产代码" min-width="120" show-overflow-tooltip />
      <el-table-column prop="token_standard" label="代币标准" min-width="120" show-overflow-tooltip />
      <el-table-column label="合约地址" min-width="220" show-overflow-tooltip>
        <template #default="{ row }">{{ dash(row.contract_address) }}</template>
      </el-table-column>
      <el-table-column prop="decimals" label="精度" width="90" />
      <el-table-column prop="finality_policy" label="终局性策略" min-width="140" show-overflow-tooltip />
      <el-table-column label="状态" width="100">
        <template #default="{ row }">
          <el-tag :type="chainAssetStatusMeta(row.status).type" effect="plain">
            {{ chainAssetStatusMeta(row.status).label }}
          </el-tag>
        </template>
      </el-table-column>
      <el-table-column prop="config_version" label="配置版本" width="100" />
      <el-table-column label="创建时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
      </el-table-column>
      <template #empty>
        <span>暂无链上资产数据</span>
      </template>
    </el-table>

    <div class="chain-asset-list__pager">
      <span class="chain-asset-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.chain-asset-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.chain-asset-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.chain-asset-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.chain-asset-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.chain-asset-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.chain-asset-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.chain-asset-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
