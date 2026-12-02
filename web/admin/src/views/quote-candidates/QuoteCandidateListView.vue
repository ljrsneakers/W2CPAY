<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import {
  listQuoteCandidates,
  type QuoteCandidate,
} from '@/api/quoteCandidates'
import { messageForApiError, toApiError } from '@/api/errors'
import { dash, formatDateTime, roundingModeMeta, statusMeta } from './format'

// 定价快照 / 报价候选取证台账：纯只读，游标分页（DESC 最新优先，游标不透明）。
// 后端列表端点为顶层 GET /quote-candidates（仅 limit + cursor，无单对象详情端点，
// 无任何服务端过滤维度 —— 任何其它查询参数都会被后端拒绝为 400），因此本视图不提供
// 筛选表单，仅按页大小 + 游标翻页。
//
// STAGED（未启用）：本 reader 由 migration 000060（编号 >54）提供，且端点挂在默认关闭的
// flag W2CPAY_QUOTE_CANDIDATE_READ_ENABLED 之后。在 55-57 cutover 完成并开启该 flag
// 之前，路由不存在、请求返回 404。此时优雅降级为一条平静的空状态提示，而非报错。
const router = useRouter()

const items = ref<QuoteCandidate[]>([])
const loading = ref(false)
const limit = ref(20)

// STAGED 未启用标记：命中 404（功能尚未开启）时置真，改为渲染空状态提示。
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
    const page = await listQuoteCandidates({
      limit: limit.value,
      cursor: cursor || undefined,
    })
    notEnabled.value = false
    items.value = page.items
    nextCursor.value = page.next_cursor ?? ''
  } catch (error) {
    const apiError = toApiError(error)
    // 404：功能尚未启用（STAGED，flag 关闭 / 迁移未 apply）。优雅降级为空状态，不报错。
    if (apiError.status === 404) {
      notEnabled.value = true
      items.value = []
      nextCursor.value = ''
      return
    }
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

// 从第 1 页重新加载（“换页大小”走此路径）。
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
  <div class="quote-candidate-list">
    <div class="quote-candidate-list__head">
      <h2 class="quote-candidate-list__title">定价快照台账</h2>
    </div>

    <el-alert
      v-if="notEnabled"
      class="quote-candidate-list__notice"
      type="info"
      :closable="false"
      show-icon
      title="此功能尚未启用（需后端开启只读开关后可用）"
      description="定价快照 / 报价候选取证台账为分阶段发布的只读能力，需在后端完成数据库变更并开启只读开关后方可查询。"
    />

    <template v-else>
      <div class="quote-candidate-list__toolbar">
        <div class="quote-candidate-list__toolbar-right">
          <span class="quote-candidate-list__limit-label">每页</span>
          <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
            <el-option :value="10" label="10 条" />
            <el-option :value="20" label="20 条" />
            <el-option :value="50" label="50 条" />
          </el-select>
          <el-button :loading="loading" @click="onRefresh">刷新</el-button>
        </div>
      </div>

      <el-table v-loading="loading" :data="items" border stripe>
        <el-table-column prop="pricing_currency_code" label="计价币种" width="100" fixed />
        <el-table-column prop="payment_network" label="支付网络" width="110" />
        <el-table-column prop="payment_asset_code" label="支付资产" width="100" />
        <el-table-column label="计价额" min-width="150">
          <template #default="{ row }">{{ dash(row.pricing_amount) }}</template>
        </el-table-column>
        <el-table-column label="汇率" min-width="150">
          <template #default="{ row }">{{ dash(row.rate) }}</template>
        </el-table-column>
        <el-table-column label="支付额" min-width="150">
          <template #default="{ row }">{{ dash(row.calculated_payment_amount) }}</template>
        </el-table-column>
        <el-table-column label="快照下界" min-width="150">
          <template #default="{ row }">{{ dash(row.min_rate_snapshot) }}</template>
        </el-table-column>
        <el-table-column label="快照上界" min-width="150">
          <template #default="{ row }">{{ dash(row.max_rate_snapshot) }}</template>
        </el-table-column>
        <el-table-column label="来源" prop="source_name" min-width="140" show-overflow-tooltip />
        <el-table-column label="舍入" width="120">
          <template #default="{ row }">
            <el-tag :type="roundingModeMeta(row.rounding_mode).type" effect="plain">
              {{ roundingModeMeta(row.rounding_mode).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column prop="platform_markup_bps" label="平台加价bps" width="120" align="right" />
        <el-table-column prop="merchant_markup_bps" label="商户加价bps" width="120" align="right" />
        <el-table-column prop="store_markup_bps" label="店铺加价bps" width="120" align="right" />
        <el-table-column prop="max_total_markup_bps" label="最大总加价bps" width="130" align="right" />
        <el-table-column prop="max_source_deviation_bps" label="最大来源偏离bps" width="140" align="right" />
        <el-table-column prop="min_source_count" label="最少来源数" width="110" align="right" />
        <el-table-column prop="max_quote_age_seconds" label="最大龄(秒)" width="110" align="right" />
        <el-table-column prop="quote_commit_margin_seconds" label="提交余量(秒)" width="120" align="right" />
        <el-table-column prop="merchant_version" label="商户版本" width="100" align="right" />
        <el-table-column prop="store_version" label="店铺版本" width="100" align="right" />
        <el-table-column prop="pair_config_version" label="汇率对配置版本" width="130" align="right" />
        <el-table-column label="来源观测时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.source_observed_at) }}</template>
        </el-table-column>
        <el-table-column label="来源有效期" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.source_valid_until) }}</template>
        </el-table-column>
        <el-table-column label="报价过期时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.quote_expires_at) }}</template>
        </el-table-column>
        <el-table-column label="状态" width="100">
          <template #default="{ row }">
            <el-tag :type="statusMeta(row.status).type" effect="plain">
              {{ statusMeta(row.status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="消费截止时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.consume_before) }}</template>
        </el-table-column>
        <el-table-column label="消费时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.consumed_at) }}</template>
        </el-table-column>
        <el-table-column label="创建时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
        </el-table-column>
        <template #empty>
          <el-empty description="暂无数据" />
        </template>
      </el-table>

      <div class="quote-candidate-list__pager">
        <span class="quote-candidate-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
        <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
        <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
      </div>
    </template>
  </div>
</template>

<style scoped>
.quote-candidate-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.quote-candidate-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.quote-candidate-list__notice {
  margin-bottom: 12px;
}
.quote-candidate-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.quote-candidate-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.quote-candidate-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.quote-candidate-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.quote-candidate-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
