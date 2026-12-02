<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import {
  listWebhookVerificationAttempts,
  type WebhookVerificationAttempt,
} from '@/api/webhookVerificationAttempts'
import { messageForApiError, toApiError } from '@/api/errors'
import { dash, formatDateTime, verificationStatusMeta } from './format'

// webhook 验证尝试台账：纯只读，游标分页（DESC 最新优先，游标不透明）。
// 后端列表端点为顶层 GET /webhook-verification-attempts（仅 limit + cursor，无单对象详情、
// 无导出、无服务端过滤维度）。它记录 webhook 端点所有权 / 挑战验证作业的时间线，是 SSRF 与
// 端点验证的取证轨迹：该次验证尝试实际解析到 / 连接自哪个 IP、证据摘要、失败原因码，以及
// 下发 / 验证 / 消费 / 失败时刻。它回答“端点 X 是否曾验证通过、从哪个 IP、若失败因何失败”。
//
// STAGED（未活）：该端点由默认关闭的 W2CPAY_WEBHOOK_VERIFICATION_ATTEMPT_READ_ENABLED flag
// 门控，且依赖迁移 000064（schema>54，需 000055-057 cutover 后才 apply）。在开关关闭 /
// 迁移未落地前，路由未挂载，请求返回 404。此时优雅降级为“尚未启用”空态提示，其余错误
// 走统一错误映射。
const router = useRouter()

const items = ref<WebhookVerificationAttempt[]>([])
const loading = ref(false)
const limit = ref(20)
// STAGED 空态：后端返回 404（路由未挂载 / flag 未开）时置真，展示“尚未启用”提示。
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
    const page = await listWebhookVerificationAttempts({
      limit: limit.value,
      cursor: cursor || undefined,
    })
    items.value = page.items
    nextCursor.value = page.next_cursor ?? ''
    notEnabled.value = false
  } catch (error) {
    const apiError = toApiError(error)
    // 403：无权访问，跳转统一的 ForbiddenView。
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    // 404 / 未找到：STAGED 端点尚未启用（迁移 000064 未落地或 flag 未开），优雅降级为空态。
    if (apiError.status === 404 || apiError.code === 'RESOURCE_NOT_FOUND') {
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

// 从第 1 页重新加载（初次加载 / 换页大小 / 刷新到首页均走此路径）。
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
  <div class="wva-list">
    <div class="wva-list__head">
      <h2 class="wva-list__title">Webhook 验证尝试台账</h2>
    </div>

    <el-alert
      v-if="notEnabled"
      class="wva-list__notice"
      type="info"
      :closable="false"
      show-icon
      title="此功能尚未启用（需后端开启只读开关后可用）"
      description="Webhook 端点验证尝试（SSRF / 端点验证取证）只读接口尚未上线：需在数据库完成迁移升级并开启只读开关后方可查看。"
    />

    <template v-else>
      <div class="wva-list__toolbar">
        <div class="wva-list__toolbar-right">
          <span class="wva-list__limit-label">每页</span>
          <el-select v-model="limit" style="width: 96px" @change="onLimitChange">
            <el-option :value="10" label="10 条" />
            <el-option :value="20" label="20 条" />
            <el-option :value="50" label="50 条" />
          </el-select>
          <el-button :loading="loading" @click="reloadFromStart">刷新</el-button>
        </div>
      </div>

      <el-table v-loading="loading" :data="items" border stripe>
        <el-table-column prop="endpoint_no" label="端点号" min-width="200" show-overflow-tooltip />
        <el-table-column prop="endpoint_host" label="端点主机" min-width="170" show-overflow-tooltip />
        <el-table-column prop="endpoint_url" label="回调 URL" min-width="240" show-overflow-tooltip />
        <el-table-column prop="endpoint_config_version" label="配置版本" width="100" align="right" />
        <el-table-column label="状态" width="110">
          <template #default="{ row }">
            <el-tag :type="verificationStatusMeta(row.status).type" effect="plain">
              {{ verificationStatusMeta(row.status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="解析IP" min-width="150" show-overflow-tooltip>
          <template #default="{ row }">{{ dash(row.resolved_ip) }}</template>
        </el-table-column>
        <el-table-column label="远端IP" min-width="150" show-overflow-tooltip>
          <template #default="{ row }">{{ dash(row.remote_ip) }}</template>
        </el-table-column>
        <el-table-column label="证据摘要(sha256)" min-width="200" show-overflow-tooltip>
          <template #default="{ row }">{{ dash(row.evidence_sha256) }}</template>
        </el-table-column>
        <el-table-column label="失败码" min-width="160" show-overflow-tooltip>
          <template #default="{ row }">{{ dash(row.failure_code) }}</template>
        </el-table-column>
        <el-table-column label="下发时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
        </el-table-column>
        <el-table-column label="过期时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.expires_at) }}</template>
        </el-table-column>
        <el-table-column label="验证时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.verified_at) }}</template>
        </el-table-column>
        <el-table-column label="消费时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.consumed_at) }}</template>
        </el-table-column>
        <el-table-column label="失败时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.failed_at) }}</template>
        </el-table-column>
        <template #empty>
          <el-empty description="暂无数据" />
        </template>
      </el-table>

      <div class="wva-list__pager">
        <span class="wva-list__pager-info">第 {{ pageIndex + 1 }} 页</span>
        <el-button :disabled="!hasPrev || loading" @click="onPrev">上一页</el-button>
        <el-button :disabled="!hasNext || loading" @click="onNext">下一页</el-button>
      </div>
    </template>
  </div>
</template>

<style scoped>
.wva-list__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.wva-list__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.wva-list__notice {
  margin-bottom: 12px;
}
.wva-list__toolbar {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-bottom: 12px;
}
.wva-list__toolbar-right {
  display: flex;
  align-items: center;
  gap: 8px;
}
.wva-list__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.wva-list__pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.wva-list__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
