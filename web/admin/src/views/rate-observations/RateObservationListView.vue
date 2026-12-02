<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import {
  listRateObservations,
  type RateObservation,
} from '@/api/rateObservations'
import { messageForApiError, toApiError } from '@/api/errors'
import {
  dash,
  formatDateTime,
  ingestionOriginMeta,
  sourceKindMeta,
  statusMeta,
} from './format'

// 原始汇率观测台账：纯只读，游标分页（DESC 最新优先，游标不透明）。
// 后端列表端点为顶层 GET /rate-observations（仅 limit + cursor，无单对象详情端点、
// 无任何服务端业务过滤维度），故本视图不提供筛选表单。
//
// 预发布（STAGED）能力：整条路由由默认关闭的 flag W2CPAY_RATE_OBSERVATION_READ_ENABLED
// 门控，且其迁移（000058，schema>54）在活动 schema 上尚未 apply，故在管理员完成
// cutover 并开启只读开关前，请求会返回 404。此时以平静的空态提示（el-alert）替代
// 红色错误；其它错误仍走统一的 messageForApiError 路径。
const router = useRouter()

const items = ref<RateObservation[]>([])
const loading = ref(false)
const limit = ref(20)
// 端点尚未启用（cutover 前 / flag 关 → 404）时为 true，用于渲染平静空态。
const notEnabled = ref(false)

// 游标栈：cursors[i] 是加载第 i 页所用的游标（第 0 页为空串表示从头开始）。
const cursors = ref<string[]>([''])
const pageIndex = ref(0)
const nextCursor = ref('')

const hasPrev = computed(() => pageIndex.value > 0)
const hasNext = computed(() => nextCursor.value !== '')

async function load(cursor: string): Promise<void> {
  loading.value = true
  try {
    const page = await listRateObservations({
      limit: limit.value,
      cursor: cursor || undefined,
    })
    notEnabled.value = false
    items.value = page.items
    nextCursor.value = page.next_cursor ?? ''
  } catch (error) {
    const apiError = toApiError(error)
    // 403：无权访问，跳转统一的 ForbiddenView。
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    // 404：端点尚未启用（cutover 前或 flag 关）→ 平静空态，而非红色错误。
    if (apiError.status === 404) {
      notEnabled.value = true
      items.value = []
      nextCursor.value = ''
      return
    }
    ElMessage.error(messageForApiError(apiError))
  } finally {
    loading.value = false
  }
}

// 从第 1 页重新加载（首次挂载 / 换页大小均走此路径）。
function reloadFromStart(): void {
  cursors.value = ['']
  pageIndex.value = 0
  nextCursor.value = ''
  void load('')
}

function onLimitChange(): void {
  reloadFromStart()
}

// 刷新：在当前页位置上原地重载，不改变页码。
function onRefresh(): void {
  void load(cursors.value[pageIndex.value])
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
  <div class="rate-observation-list">
    <div class="rate-observation-list__head">
      <h2 class="rate-observation-list__title">原始汇率观测台账</h2>
    </div>

    <el-alert
      v-if="notEnabled"
      class="rate-observation-list__notice"
      type="info"
      :closable="false"
      show-icon
      title="此功能尚未启用（需后端开启只读开关后可用）"
      description="原始汇率观测台账为预发布（STAGED）只读能力，需管理员完成 schema 切换并开启只读开关（W2CPAY_RATE_OBSERVATION_READ_ENABLED）后方可查看。"
    />

    <template v-else>
      <div class="rate-observation-list__toolbar">
        <div class="rate-observation-list__toolbar-right">
          <span class="rate-observation-list__limit-label">每页</span>
          <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
            <el-option :value="10" label="10 条" />
            <el-option :value="20" label="20 条" />
            <el-option :value="50" label="50 条" />
          </el-select>
          <el-button :loading="loading" @click="onRefresh">刷新</el-button>
        </div>
      </div>

      <el-table v-loading="loading" :data="items" border stripe>
        <el-table-column prop="pricing_currency_code" label="计价币种" width="100" />
        <el-table-column prop="payment_network" label="支付网络" width="110" />
        <el-table-column prop="payment_chain_id" label="链ID" width="100" show-overflow-tooltip />
        <el-table-column prop="payment_asset_code" label="支付资产" width="100" />
        <el-table-column prop="pair_config_version" label="配置版本" width="100" align="right" />
        <el-table-column prop="source_name" label="来源名称" min-width="140" show-overflow-tooltip />
        <el-table-column prop="trust_domain" label="信任域" min-width="140" show-overflow-tooltip />
        <el-table-column label="来源种类" width="110">
          <template #default="{ row }">
            <el-tag :type="sourceKindMeta(row.source_kind).type" effect="plain">
              {{ sourceKindMeta(row.source_kind).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="汇率" min-width="160">
          <template #default="{ row }">{{ dash(row.rate) }}</template>
        </el-table-column>
        <el-table-column label="状态" width="100">
          <template #default="{ row }">
            <el-tag :type="statusMeta(row.status).type" effect="plain">
              {{ statusMeta(row.status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="采集来源" width="120">
          <template #default="{ row }">
            <el-tag :type="ingestionOriginMeta(row.ingestion_origin).type" effect="plain">
              {{ ingestionOriginMeta(row.ingestion_origin).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="观测时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.observed_at) }}</template>
        </el-table-column>
        <el-table-column label="有效期至" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.valid_until) }}</template>
        </el-table-column>
        <el-table-column label="采集时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.received_at) }}</template>
        </el-table-column>
        <el-table-column label="创建时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="撤销时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.revoked_at) }}</template>
        </el-table-column>
        <template #empty>
          <el-empty description="暂无数据" />
        </template>
      </el-table>

      <div class="rate-observation-list__pager">
        <span class="rate-observation-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
        <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
        <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
      </div>
    </template>
  </div>
</template>

<style scoped>
.rate-observation-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.rate-observation-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.rate-observation-list__notice {
  margin-bottom: 12px;
}
.rate-observation-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.rate-observation-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.rate-observation-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.rate-observation-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.rate-observation-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
