<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import {
  listAmountAllocationBuckets,
  type AmountAllocationBucket,
} from '@/api/amountAllocationBuckets'
import { messageForApiError, toApiError } from '@/api/errors'
import { dash, formatCount, formatDateTime } from './format'

// 金额分配桶列表：纯只读，游标分页（游标为后端不透明 base64url，原样回传）。
// 后端仅接受 limit + cursor，无其他过滤维度；无详情端点，故行不可点击、无跳转。
//
// ⚠️ 分页游标取自 page.next_cursor（string，不透明）；表格中展示的“分配游标”列是
// 条目自身的 next_cursor（number，业务分配进度计数器），二者互不相干，切勿混用。
const router = useRouter()

const items = ref<AmountAllocationBucket[]>([])
const loading = ref(false)
const limit = ref(20)

// 游标栈：cursors[i] 是加载第 i 页所用的分页游标（第 0 页为空串表示从头开始）。
// 每个非首页游标均来自上一页返回的 page.next_cursor（不透明，原样透传）。
const cursors = ref<string[]>([''])
const pageIndex = ref(0)
const nextCursor = ref('')

const hasPrev = computed(() => pageIndex.value > 0)
const hasNext = computed(() => nextCursor.value !== '')

async function load(cursor: string): Promise<void> {
  loading.value = true
  try {
    const page = await listAmountAllocationBuckets({
      limit: limit.value,
      cursor: cursor || undefined,
    })
    items.value = page.items
    // 分页令牌仅取自页对象的 next_cursor（string），绝不使用条目内的数值 next_cursor。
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
  <div class="bucket-list">
    <div class="bucket-list__head">
      <h2 class="bucket-list__title">金额分配桶</h2>
    </div>

    <div class="bucket-list__toolbar">
      <div class="bucket-list__toolbar-right">
        <span class="bucket-list__limit-label">每页</span>
        <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
          <el-option :value="10" label="10 条" />
          <el-option :value="20" label="20 条" />
          <el-option :value="50" label="50 条" />
        </el-select>
        <el-button :loading="loading" @click="reloadFromStart">刷新</el-button>
      </div>
    </div>

    <el-table v-loading="loading" :data="items" border stripe>
      <el-table-column prop="store_no" label="店铺号" min-width="160" show-overflow-tooltip />
      <el-table-column prop="wallet_address" label="钱包地址" min-width="220" show-overflow-tooltip>
        <template #default="{ row }">
          <span class="bucket-list__mono">{{ row.wallet_address }}</span>
        </template>
      </el-table-column>
      <el-table-column prop="network" label="网络" min-width="110" show-overflow-tooltip />
      <el-table-column prop="asset_code" label="资产" min-width="110" show-overflow-tooltip />
      <el-table-column label="基础金额" min-width="150" align="right">
        <template #default="{ row }">{{ dash(row.base_amount_atomic) }}</template>
      </el-table-column>
      <el-table-column prop="suffix_config_version" label="后缀配置版本" width="120" />
      <el-table-column label="后缀下界" min-width="150" align="right">
        <template #default="{ row }">{{ dash(row.suffix_min_atomic) }}</template>
      </el-table-column>
      <el-table-column label="后缀上界" min-width="150" align="right">
        <template #default="{ row }">{{ dash(row.suffix_max_atomic) }}</template>
      </el-table-column>
      <el-table-column label="后缀步长" min-width="150" align="right">
        <template #default="{ row }">{{ dash(row.suffix_step_atomic) }}</template>
      </el-table-column>
      <el-table-column label="理论容量" min-width="120" align="right">
        <template #default="{ row }">{{ formatCount(row.theoretical_capacity) }}</template>
      </el-table-column>
      <el-table-column prop="soft_limit" label="软上限" width="100" />
      <el-table-column prop="hard_limit" label="硬上限" width="100" />
      <el-table-column label="活跃预留数" min-width="120" align="right">
        <template #default="{ row }">{{ formatCount(row.active_reservation_count) }}</template>
      </el-table-column>
      <el-table-column label="分配游标" min-width="120" align="right">
        <template #default="{ row }">{{ formatCount(row.next_cursor) }}</template>
      </el-table-column>
      <el-table-column prop="version" label="版本" width="90" />
      <el-table-column label="创建时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
      </el-table-column>
      <el-table-column label="更新时间" min-width="170">
        <template #default="{ row }">{{ formatDateTime(row.updated_at) }}</template>
      </el-table-column>
      <template #empty>
        <span>暂无金额分配桶数据</span>
      </template>
    </el-table>

    <div class="bucket-list__pager">
      <span class="bucket-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
      <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
      <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
    </div>
  </div>
</template>

<style scoped>
.bucket-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.bucket-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.bucket-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.bucket-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.bucket-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.bucket-list__mono {
  font-family: var(--el-font-family-mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
}
.bucket-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.bucket-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
