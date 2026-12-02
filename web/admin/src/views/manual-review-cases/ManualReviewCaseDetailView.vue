<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage } from 'element-plus'

import { getManualReviewCase, type ManualReviewCase } from '@/api/manualReviewCases'
import { messageForApiError, toApiError } from '@/api/errors'
import { formatDateTime, isLikelyCaseNo, manualReviewStatusMeta, yesNoLabel } from './format'

// 人工复核案件详情：纯只读。用 el-descriptions 展示后端白名单全字段。
// 无任何写 / 解决 / 取消操作；仅提供返回列表与（存在时）跳转关联发票。
const route = useRoute()
const router = useRouter()

const caseNo = computed(() => String(route.params.caseNo ?? ''))

const caseData = ref<ManualReviewCase | null>(null)
const loading = ref(false)
const loaded = ref(false)
// 空态原因：'invalid' = 编号格式不合法（未触网）；其余 = 未找到 / 错误。
const emptyReason = ref<'invalid' | 'not-found'>('not-found')

const statusMeta = computed(() => manualReviewStatusMeta(caseData.value?.status ?? ''))

const emptyDescription = computed(() =>
  emptyReason.value === 'invalid' ? '案件编号格式不正确' : '案件不存在',
)

async function loadCase(): Promise<void> {
  const no = caseNo.value.trim()
  // 深链兜底：明显非法的编号直接置空，不触网（后端亦会 400，但此处提前反馈）。
  if (!isLikelyCaseNo(no)) {
    caseData.value = null
    emptyReason.value = 'invalid'
    loaded.value = true
    return
  }
  loading.value = true
  try {
    caseData.value = await getManualReviewCase(no)
    loaded.value = true
  } catch (error) {
    const apiError = toApiError(error)
    // 403：无权访问，跳转统一的 ForbiddenView。
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    // 404（RESOURCE_NOT_FOUND）：清空上次结果并以空态展示；
    // 其余错误统一走中文文案提示。
    caseData.value = null
    emptyReason.value = 'not-found'
    loaded.value = true
    if (apiError.code !== 'RESOURCE_NOT_FOUND' && apiError.status !== 404) {
      ElMessage.error(messageForApiError(apiError))
    }
  } finally {
    loading.value = false
  }
}

function goBack(): void {
  router.push({ name: 'manual-review-case-list' })
}

function openInvoice(invoiceNo: string): void {
  void router.push({
    name: 'invoice-detail',
    params: { invoiceNo },
  })
}

onMounted(() => {
  void loadCase()
})
</script>

<template>
  <div class="mrc-detail">
    <div class="mrc-detail__head">
      <div class="mrc-detail__title-wrap">
        <el-button text @click="goBack">返回列表</el-button>
        <h2 class="mrc-detail__title">人工复核案件详情</h2>
      </div>
    </div>

    <el-card v-loading="loading" v-if="loaded && caseData" shadow="never">
      <el-descriptions :column="2" border>
        <el-descriptions-item label="案件号（case_no）" :span="2">
          <span class="mrc-detail__mono">{{ caseData.case_no }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="商户号（merchant_no）">
          <span class="mrc-detail__mono">{{ caseData.merchant_no }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="发票号（invoice_no）">
          <el-button
            v-if="caseData.invoice_no"
            text
            type="primary"
            @click="openInvoice(caseData.invoice_no)"
          >
            {{ caseData.invoice_no }}
          </el-button>
          <span v-else class="mrc-detail__muted">—</span>
        </el-descriptions-item>
        <el-descriptions-item label="原因码（reason_code）">
          {{ caseData.reason_code || '—' }}
        </el-descriptions-item>
        <el-descriptions-item label="状态">
          <el-tag :type="statusMeta.type" effect="plain">{{ statusMeta.label }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="来源状态（opened_from_status）">
          {{ caseData.opened_from_status || '—' }}
        </el-descriptions-item>
        <el-descriptions-item label="原取消是否有效">
          {{ yesNoLabel(caseData.original_cancellation_valid) }}
        </el-descriptions-item>
        <el-descriptions-item label="待链上处理">
          {{ yesNoLabel(caseData.pending_chain_work) }}
        </el-descriptions-item>
        <el-descriptions-item label="watcher 安全时刻（watcher_safe_at）">
          {{ formatDateTime(caseData.watcher_safe_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="解决类型（resolution_type）">
          {{ caseData.resolution_type || '—' }}
        </el-descriptions-item>
        <el-descriptions-item label="解决码（resolution_code）">
          {{ caseData.resolution_code || '—' }}
        </el-descriptions-item>
        <el-descriptions-item label="解决原因（resolution_reason）" :span="2">
          {{ caseData.resolution_reason || '—' }}
        </el-descriptions-item>
        <el-descriptions-item label="创建时间（created_at）">
          {{ formatDateTime(caseData.created_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="解决时间（resolved_at）">
          {{ formatDateTime(caseData.resolved_at) }}
        </el-descriptions-item>
      </el-descriptions>

      <el-alert
        class="mrc-detail__note"
        type="info"
        :closable="false"
        show-icon
        title="本页面为只读视图，仅用于查看人工复核案件的当前状态与取证信息；案件的解决 / 取消等操作不在此处提供。"
      />
    </el-card>

    <el-empty
      v-else-if="loaded && !loading"
      :description="emptyDescription"
    />
  </div>
</template>

<style scoped>
.mrc-detail__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.mrc-detail__title-wrap {
  display: flex;
  align-items: center;
  gap: 12px;
}
.mrc-detail__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.mrc-detail__mono {
  font-family: var(--el-font-family-mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
  font-size: 13px;
  word-break: break-all;
}
.mrc-detail__muted {
  color: var(--el-text-color-secondary);
}
.mrc-detail__note {
  margin-top: 16px;
}
</style>
