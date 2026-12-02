<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { ElMessage, type FormInstance, type FormRules } from 'element-plus'

import {
  cancelInvoice,
  getInvoice,
  getInvoiceExchangeRateQuote,
  getInvoiceReservation,
  listInvoiceAllocations,
  listInvoiceStatusHistory,
  type Allocation,
  type CancelInvoiceInput,
  type Invoice,
  type InvoiceExchangeRateQuote,
  type InvoiceReservation,
  type InvoiceStatusHistoryEntry,
} from '@/api/invoices'
import { messageForApiError, toApiError, type ApiError } from '@/api/errors'
import { Permission } from '@/api/types'
import { useAuthStore } from '@/stores/auth'
import {
  actorTypeLabel,
  allocationStatusMeta,
  causeTypeLabel,
  confirmationStatusMeta,
  finalityStatusMeta,
  formatAmount,
  formatDateTime,
  fundingOutcomeMeta,
  invoiceStatusMeta,
  isLikelyInvoiceNo,
  matchMethodLabel,
  roundingModeLabel,
} from './format'

// 发票详情：纯只读。上半部用 el-descriptions 展示后端白名单全字段
// （金额原样展示 + 资产单位/精度说明），下半部用表格展示状态历史并游标分页加载。
const route = useRoute()
const router = useRouter()

const invoiceNo = computed(() => String(route.params.invoiceNo ?? ''))

const invoice = ref<Invoice | null>(null)
const loading = ref(false)
const loaded = ref(false)

const statusMeta = computed(() => invoiceStatusMeta(invoice.value?.status ?? ''))
const outcomeMeta = computed(() => fundingOutcomeMeta(invoice.value?.funding_outcome ?? ''))
const asset = computed(() => invoice.value?.asset ?? '')

// ---- 取消发票（唯一写操作，invoice.cancel；step-up-free + 乐观锁 CAS） ----
// 门控：拥有 invoice.cancel 权限才显示入口；仅当发票处于「待支付(PENDING)」时可点。
// 后端更强的前置（零入账证据、无支付分配、版本 CAS）由服务端强制，前端仅做乐观显隐
// 与友好报错。取消端点是否挂载还取决于后端 W2CPAY_INVOICE_CANCEL_ENABLED（默认关），
// 关时调用返回 404，由 cancelErrorMessage 归入「不存在 / 功能未启用」。
const auth = useAuthStore()
const canCancel = computed(() => auth.hasAllPermissions([Permission.InvoiceCancel]))
const canCancelNow = computed(
  () => canCancel.value && invoice.value != null && invoice.value.status === 'PENDING',
)

const cancelVisible = ref(false)
const cancelSubmitting = ref(false)
const cancelFormRef = ref<FormInstance>()
const cancelForm = reactive({ reason: '' })
const cancelRules: FormRules<typeof cancelForm> = {
  reason: [
    {
      required: true,
      trigger: 'blur',
      validator: (_rule, value: unknown, callback: (error?: Error) => void) => {
        const text = typeof value === 'string' ? value.trim() : ''
        if (text.length === 0) {
          callback(new Error('请填写取消原因'))
          return
        }
        // 后端要求 reason 去除首尾空白后长度为 8..1000 个字符（rune）。用展开运算符
        // 按 Unicode 码位计数，尽量贴近后端 rune 计数（后端为最终权威）。
        const runes = [...text].length
        if (runes < 8 || runes > 1000) {
          callback(new Error('取消原因需为 8 至 1000 个字符（不含首尾空白）'))
          return
        }
        callback()
      },
    },
  ],
}

function openCancelDialog(): void {
  cancelForm.reason = ''
  cancelFormRef.value?.clearValidate()
  cancelVisible.value = true
}

// 取消端点的错误码与租户写端点不同：NOT_FOUND / INVALID_STATE 不在通用
// messageForApiError 映射内（通用映射用的是 RESOURCE_NOT_FOUND / INVALID_STATE_TRANSITION），
// 这里按取消语义补两码；VERSION_CONFLICT / INVALID_REQUEST / 403 / 503 均回退通用映射。
function cancelErrorMessage(apiError: ApiError): string {
  switch (apiError.code) {
    case 'INVALID_STATE':
      return '该发票当前状态不可取消：仅未入账的「待支付」发票可取消，且不能已收到任何款项或存在支付分配。'
    case 'NOT_FOUND':
      return '未找到该发票（可能不在您的可见范围，或取消功能未启用）。'
    default:
      return messageForApiError(apiError)
  }
}

async function onCancelSubmit(): Promise<void> {
  const current = invoice.value
  const instance = cancelFormRef.value
  if (!current || !instance) {
    return
  }
  const valid = await instance.validate().catch(() => false)
  if (!valid) {
    return
  }

  const input: CancelInvoiceInput = {
    expected_invoice_version: current.version,
    reason: cancelForm.reason.trim(),
  }

  cancelSubmitting.value = true
  try {
    const result = await cancelInvoice(current.invoice_no, input)
    cancelVisible.value = false
    ElMessage.success(
      `发票已取消（${invoiceStatusMeta(result.previous_status).label} → ${invoiceStatusMeta(result.status).label}，版本 ${result.invoice_version}）。`,
    )
    // 成功后刷新发票主体与状态历史，让操作员看到最新状态与新增的迁移记录。
    await loadInvoice()
    reloadHistoryFromStart()
  } catch (error) {
    const apiError = toApiError(error)
    ElMessage.error(cancelErrorMessage(apiError))
    // 版本冲突：他人已改动该发票，关闭对话框并刷新为最新数据，便于基于新版本重试。
    if (apiError.isVersionConflict) {
      cancelVisible.value = false
      await loadInvoice()
    }
  } finally {
    cancelSubmitting.value = false
  }
}

// ---- 发票详情加载 ----
async function loadInvoice(): Promise<void> {
  const no = invoiceNo.value.trim()
  // 深链兜底：明显非法的编号直接置空，不触网（后端亦会 400，但此处提前反馈）。
  if (!isLikelyInvoiceNo(no)) {
    invoice.value = null
    loaded.value = true
    return
  }
  loading.value = true
  try {
    invoice.value = await getInvoice(no)
    loaded.value = true
  } catch (error) {
    const apiError = toApiError(error)
    // 403：无权访问，跳转统一的 ForbiddenView。
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    // 404（RESOURCE_NOT_FOUND）与 400（INVALID_REQUEST）等，统一走中文文案提示；
    // 清空上次结果，避免展示过期数据。
    invoice.value = null
    loaded.value = true
    ElMessage.error(messageForApiError(apiError))
  } finally {
    loading.value = false
  }
}

// ---- 状态历史（独立游标分页，游标=invoice_version 文本） ----
const history = ref<InvoiceStatusHistoryEntry[]>([])
const historyLoading = ref(false)
const historyLimit = ref(20)
const historyCursors = ref<string[]>([''])
const historyPageIndex = ref(0)
const historyNextCursor = ref('')

const historyHasPrev = computed(() => historyPageIndex.value > 0)
const historyHasNext = computed(() => historyNextCursor.value !== '')

async function loadHistory(cursor: string): Promise<void> {
  const no = invoiceNo.value.trim()
  if (!isLikelyInvoiceNo(no)) {
    return
  }
  historyLoading.value = true
  try {
    const page = await listInvoiceStatusHistory(no, {
      limit: historyLimit.value,
      cursor: cursor || undefined,
    })
    history.value = page.items
    historyNextCursor.value = page.next_cursor ?? ''
  } catch (error) {
    const apiError = toApiError(error)
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    ElMessage.error(messageForApiError(apiError))
  } finally {
    historyLoading.value = false
  }
}

function reloadHistoryFromStart(): void {
  historyCursors.value = ['']
  historyPageIndex.value = 0
  historyNextCursor.value = ''
  void loadHistory('')
}

function onHistoryLimitChange(): void {
  reloadHistoryFromStart()
}

function onHistoryNext(): void {
  if (!historyHasNext.value) {
    return
  }
  if (historyPageIndex.value === historyCursors.value.length - 1) {
    historyCursors.value.push(historyNextCursor.value)
  }
  historyPageIndex.value += 1
  void loadHistory(historyCursors.value[historyPageIndex.value])
}

function onHistoryPrev(): void {
  if (!historyHasPrev.value) {
    return
  }
  historyPageIndex.value -= 1
  void loadHistory(historyCursors.value[historyPageIndex.value])
}

// ---- 金额预留（与发票 1:1，invoice.read）；无预留时后端 404 → 空态，不弹错 ----
const reservation = ref<InvoiceReservation | null>(null)
const reservationLoading = ref(false)
const reservationLoaded = ref(false)

async function loadReservation(): Promise<void> {
  const no = invoiceNo.value.trim()
  if (!isLikelyInvoiceNo(no)) {
    return
  }
  reservationLoading.value = true
  try {
    reservation.value = await getInvoiceReservation(no)
    reservationLoaded.value = true
  } catch (error) {
    const apiError = toApiError(error)
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    // 无金额预留：后端返回 404（RESOURCE_NOT_FOUND）→ 置空并展示空态，不弹错。
    if (apiError.code === 'RESOURCE_NOT_FOUND' || apiError.status === 404) {
      reservation.value = null
      reservationLoaded.value = true
      return
    }
    ElMessage.error(messageForApiError(apiError))
  } finally {
    reservationLoading.value = false
  }
}

// ---- 汇率报价（与发票 1:1，invoice.read）；无报价时后端 404 → 空态，不弹错 ----
const quote = ref<InvoiceExchangeRateQuote | null>(null)
const quoteLoading = ref(false)
const quoteLoaded = ref(false)

async function loadQuote(): Promise<void> {
  const no = invoiceNo.value.trim()
  if (!isLikelyInvoiceNo(no)) {
    return
  }
  quoteLoading.value = true
  try {
    quote.value = await getInvoiceExchangeRateQuote(no)
    quoteLoaded.value = true
  } catch (error) {
    const apiError = toApiError(error)
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    // 无汇率报价：后端返回 404 → 置空并展示空态，不弹错。
    if (apiError.code === 'RESOURCE_NOT_FOUND' || apiError.status === 404) {
      quote.value = null
      quoteLoaded.value = true
      return
    }
    ElMessage.error(messageForApiError(apiError))
  } finally {
    quoteLoading.value = false
  }
}

// ---- 金额分配（列表，invoice.read）；独立游标栈分页，游标=不透明 base64url 令牌 ----
const allocations = ref<Allocation[]>([])
const allocationsLoading = ref(false)
const allocationLimit = ref(20)
const allocationCursors = ref<string[]>([''])
const allocationPageIndex = ref(0)
const allocationNextCursor = ref('')

const allocationHasPrev = computed(() => allocationPageIndex.value > 0)
const allocationHasNext = computed(() => allocationNextCursor.value !== '')

async function loadAllocations(cursor: string): Promise<void> {
  const no = invoiceNo.value.trim()
  if (!isLikelyInvoiceNo(no)) {
    return
  }
  allocationsLoading.value = true
  try {
    const page = await listInvoiceAllocations(no, {
      limit: allocationLimit.value,
      cursor: cursor || undefined,
    })
    allocations.value = page.items
    allocationNextCursor.value = page.next_cursor ?? ''
  } catch (error) {
    const apiError = toApiError(error)
    if (apiError.isForbidden) {
      await router.replace({ name: 'forbidden' })
      return
    }
    ElMessage.error(messageForApiError(apiError))
  } finally {
    allocationsLoading.value = false
  }
}

function reloadAllocationsFromStart(): void {
  allocationCursors.value = ['']
  allocationPageIndex.value = 0
  allocationNextCursor.value = ''
  void loadAllocations('')
}

function onAllocationLimitChange(): void {
  reloadAllocationsFromStart()
}

function onAllocationNext(): void {
  if (!allocationHasNext.value) {
    return
  }
  if (allocationPageIndex.value === allocationCursors.value.length - 1) {
    allocationCursors.value.push(allocationNextCursor.value)
  }
  allocationPageIndex.value += 1
  void loadAllocations(allocationCursors.value[allocationPageIndex.value])
}

function onAllocationPrev(): void {
  if (!allocationHasPrev.value) {
    return
  }
  allocationPageIndex.value -= 1
  void loadAllocations(allocationCursors.value[allocationPageIndex.value])
}

function goBack(): void {
  router.push({ name: 'invoice-list' })
}

onMounted(async () => {
  await loadInvoice()
  // 仅在发票存在时加载其状态历史与三个只读子资源（各自独立 loading / 空态）。
  if (invoice.value) {
    reloadHistoryFromStart()
    void loadReservation()
    void loadQuote()
    reloadAllocationsFromStart()
  }
})
</script>

<template>
  <div class="invoice-detail">
    <div class="invoice-detail__head">
      <div class="invoice-detail__title-wrap">
        <el-button text @click="goBack">返回列表</el-button>
        <h2 class="invoice-detail__title">发票详情</h2>
      </div>
      <div v-if="loaded && invoice && canCancel" class="invoice-detail__actions">
        <el-tooltip
          :disabled="canCancelNow"
          content="仅未入账的「待支付」发票可取消"
          placement="bottom"
        >
          <span>
            <el-button
              type="danger"
              plain
              :disabled="!canCancelNow"
              @click="openCancelDialog"
            >
              取消发票
            </el-button>
          </span>
        </el-tooltip>
      </div>
    </div>

    <el-card v-loading="loading" v-if="loaded && invoice" shadow="never">
      <el-descriptions :column="2" border>
        <el-descriptions-item label="发票编号（invoice_no）" :span="2">
          <span class="invoice-detail__mono">{{ invoice.invoice_no }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="支付编号（payment_id）">
          <span class="invoice-detail__mono">{{ invoice.payment_id }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="尝试序号">{{ invoice.attempt_no }}</el-descriptions-item>
        <el-descriptions-item label="状态">
          <el-tag :type="statusMeta.type" effect="plain">{{ statusMeta.label }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="资金结果">
          <el-tag :type="outcomeMeta.type" effect="plain">{{ outcomeMeta.label }}</el-tag>
        </el-descriptions-item>
        <el-descriptions-item label="是否需要复核">
          <el-tag v-if="invoice.review_required" type="danger" effect="plain">需复核</el-tag>
          <span v-else class="invoice-detail__muted">否</span>
        </el-descriptions-item>
        <el-descriptions-item label="版本（version）">{{ invoice.version }}</el-descriptions-item>
        <el-descriptions-item label="网络">{{ invoice.network }}</el-descriptions-item>
        <el-descriptions-item label="资产">{{ invoice.asset }}</el-descriptions-item>
        <el-descriptions-item label="代币合约" :span="2">
          <span class="invoice-detail__mono">{{ invoice.token_contract }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="资产精度（小数位）">{{ invoice.asset_decimals }}</el-descriptions-item>
        <el-descriptions-item label="汇率来源">{{ invoice.rate_source }}</el-descriptions-item>
        <el-descriptions-item label="收款地址" :span="2">
          <span class="invoice-detail__mono">{{ invoice.payment_address }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="基础应付金额">
          {{ formatAmount(invoice.base_payment_amount, asset) }}
        </el-descriptions-item>
        <el-descriptions-item label="期望应付金额">
          {{ formatAmount(invoice.expected_payment_amount, asset) }}
        </el-descriptions-item>
        <el-descriptions-item label="已接收金额">
          {{ formatAmount(invoice.received_payment_amount, asset) }}
        </el-descriptions-item>
        <el-descriptions-item label="已确认金额">
          {{ formatAmount(invoice.confirmed_payment_amount, asset) }}
        </el-descriptions-item>
        <el-descriptions-item label="汇率（exchange_rate）" :span="2">
          <span class="invoice-detail__mono">{{ formatAmount(invoice.exchange_rate) }}</span>
        </el-descriptions-item>
        <el-descriptions-item label="创建时间">
          {{ formatDateTime(invoice.created_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="更新时间">
          {{ formatDateTime(invoice.updated_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="探测时间（detected_at）">
          {{ formatDateTime(invoice.detected_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="支付时间（paid_at）">
          {{ formatDateTime(invoice.paid_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="过期截止（expires_at）">
          {{ formatDateTime(invoice.expires_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="实际过期时间（expired_at）">
          {{ formatDateTime(invoice.expired_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="取消时间（cancelled_at）">
          {{ formatDateTime(invoice.cancelled_at) }}
        </el-descriptions-item>
        <el-descriptions-item label="匹配窗口截止（matching_until）">
          {{ formatDateTime(invoice.matching_until) }}
        </el-descriptions-item>
        <el-descriptions-item label="地址可复用时间（reuse_after）">
          {{ formatDateTime(invoice.reuse_after) }}
        </el-descriptions-item>
      </el-descriptions>

      <el-alert
        class="invoice-detail__note"
        type="info"
        :closable="false"
        show-icon
        title="金额与汇率为高精度十进制文本，按后端原样展示以保精度（未做四舍五入或单位换算）。金额以资产的最小主单位计，精度见“资产精度（小数位）”。"
      />
    </el-card>

    <el-empty
      v-else-if="loaded && !loading"
      description="未找到该发票，请核对发票编号"
    />

    <!-- 状态历史 -->
    <el-card v-if="loaded && invoice" shadow="never" class="invoice-detail__history">
      <div class="invoice-detail__history-head">
        <h3 class="invoice-detail__history-title">状态历史</h3>
        <div class="invoice-detail__history-toolbar">
          <span class="invoice-detail__limit-label">每页</span>
          <el-select
            v-model="historyLimit"
            style="width: 96px"
            @change="onHistoryLimitChange"
          >
            <el-option :value="10" label="10 条" />
            <el-option :value="20" label="20 条" />
            <el-option :value="50" label="50 条" />
          </el-select>
          <el-button :loading="historyLoading" @click="reloadHistoryFromStart">刷新</el-button>
        </div>
      </div>

      <el-table v-loading="historyLoading" :data="history" border stripe>
        <el-table-column label="版本" width="90">
          <template #default="{ row }">{{ row.invoice_version }}</template>
        </el-table-column>
        <el-table-column label="迁移前" width="120">
          <template #default="{ row }">
            <el-tag v-if="row.from_status" :type="invoiceStatusMeta(row.from_status).type" effect="plain">
              {{ invoiceStatusMeta(row.from_status).label }}
            </el-tag>
            <span v-else class="invoice-detail__muted">—</span>
          </template>
        </el-table-column>
        <el-table-column label="迁移后" width="120">
          <template #default="{ row }">
            <el-tag :type="invoiceStatusMeta(row.to_status).type" effect="plain">
              {{ invoiceStatusMeta(row.to_status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="诱因" width="120">
          <template #default="{ row }">{{ causeTypeLabel(row.cause_type) }}</template>
        </el-table-column>
        <el-table-column label="执行者" width="100">
          <template #default="{ row }">{{ actorTypeLabel(row.actor_type) }}</template>
        </el-table-column>
        <el-table-column prop="reason_code" label="原因码" min-width="150" show-overflow-tooltip />
        <el-table-column label="原因" min-width="200" show-overflow-tooltip>
          <template #default="{ row }">
            <span v-if="row.reason">{{ row.reason }}</span>
            <span v-else class="invoice-detail__muted">—</span>
          </template>
        </el-table-column>
        <el-table-column label="时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
        </el-table-column>
        <template #empty>
          <span>暂无状态历史</span>
        </template>
      </el-table>

      <div class="invoice-detail__history-pager">
        <span class="invoice-detail__pager-info">第 {{ historyPageIndex + 1 }} 页</span>
        <el-button :disabled="!historyHasPrev || historyLoading" @click="onHistoryPrev">
          上一页
        </el-button>
        <el-button :disabled="!historyHasNext || historyLoading" @click="onHistoryNext">
          下一页
        </el-button>
      </div>
    </el-card>

    <!-- 金额预留（与发票 1:1，invoice.read）；无预留 → 空态 -->
    <el-card v-if="loaded && invoice" shadow="never" class="invoice-detail__sub">
      <div class="invoice-detail__sub-head">
        <h3 class="invoice-detail__sub-title">金额预留</h3>
      </div>
      <div v-loading="reservationLoading" class="invoice-detail__sub-body">
        <el-descriptions v-if="reservation" :column="2" border>
          <el-descriptions-item label="发票编号（invoice_no）" :span="2">
            <span class="invoice-detail__mono">{{ reservation.invoice_no }}</span>
          </el-descriptions-item>
          <el-descriptions-item label="基础预留金额（原子单位）">
            {{ formatAmount(reservation.base_amount_atomic, asset) }}
          </el-descriptions-item>
          <el-descriptions-item label="期望预留金额（原子单位）">
            {{ formatAmount(reservation.expected_amount_atomic, asset) }}
          </el-descriptions-item>
          <el-descriptions-item label="后缀配置版本">
            {{ reservation.suffix_config_version }}
          </el-descriptions-item>
          <el-descriptions-item label="后缀单位数（suffix_units）">
            {{ reservation.suffix_units }}
          </el-descriptions-item>
          <el-descriptions-item label="后缀精度（suffix_scale）">
            {{ reservation.suffix_scale }}
          </el-descriptions-item>
          <el-descriptions-item label="预留时间（reserved_at）">
            {{ formatDateTime(reservation.reserved_at) }}
          </el-descriptions-item>
          <el-descriptions-item label="过期截止（expires_at）">
            {{ formatDateTime(reservation.expires_at) }}
          </el-descriptions-item>
          <el-descriptions-item label="地址可复用时间（reuse_after）">
            {{ formatDateTime(reservation.reuse_after) }}
          </el-descriptions-item>
          <el-descriptions-item label="释放时间（released_at）">
            {{ formatDateTime(reservation.released_at) }}
          </el-descriptions-item>
          <el-descriptions-item label="释放原因（release_reason）">
            <span v-if="reservation.release_reason">{{ reservation.release_reason }}</span>
            <span v-else class="invoice-detail__muted">—</span>
          </el-descriptions-item>
        </el-descriptions>
        <el-empty
          v-else-if="reservationLoaded"
          description="无金额预留"
          :image-size="80"
        />
      </div>
    </el-card>

    <!-- 汇率报价（与发票 1:1，invoice.read）；无报价 → 空态 -->
    <el-card v-if="loaded && invoice" shadow="never" class="invoice-detail__sub">
      <div class="invoice-detail__sub-head">
        <h3 class="invoice-detail__sub-title">汇率报价</h3>
      </div>
      <div v-loading="quoteLoading" class="invoice-detail__sub-body">
        <el-descriptions v-if="quote" :column="2" border>
          <el-descriptions-item label="报价编号（quote_no）" :span="2">
            <span class="invoice-detail__mono">{{ quote.quote_no }}</span>
          </el-descriptions-item>
          <el-descriptions-item label="汇率（rate）" :span="2">
            <span class="invoice-detail__mono">{{ formatAmount(quote.rate) }}</span>
          </el-descriptions-item>
          <el-descriptions-item label="汇率下界快照">
            <span class="invoice-detail__mono">{{ formatAmount(quote.min_rate_snapshot) }}</span>
          </el-descriptions-item>
          <el-descriptions-item label="汇率上界快照">
            <span class="invoice-detail__mono">{{ formatAmount(quote.max_rate_snapshot) }}</span>
          </el-descriptions-item>
          <el-descriptions-item label="来源名称（source_name）">
            {{ quote.source_name }}
          </el-descriptions-item>
          <el-descriptions-item label="汇率对配置版本">
            {{ quote.pair_config_version }}
          </el-descriptions-item>
          <el-descriptions-item label="取整模式">
            {{ roundingModeLabel(quote.rounding_mode) }}
          </el-descriptions-item>
          <el-descriptions-item label="平台加成（bps）">
            {{ quote.platform_markup_bps }}
          </el-descriptions-item>
          <el-descriptions-item label="商户加成（bps）">
            {{ quote.merchant_markup_bps }}
          </el-descriptions-item>
          <el-descriptions-item label="门店加成（bps）">
            {{ quote.store_markup_bps }}
          </el-descriptions-item>
          <el-descriptions-item label="计价金额快照（计价货币）">
            {{ formatAmount(quote.quoted_pricing_amount) }}
          </el-descriptions-item>
          <el-descriptions-item label="计算支付金额（支付资产）">
            {{ formatAmount(quote.calculated_payment_amount, asset) }}
          </el-descriptions-item>
          <el-descriptions-item label="来源观测时间（source_observed_at）">
            {{ formatDateTime(quote.source_observed_at) }}
          </el-descriptions-item>
          <el-descriptions-item label="来源有效截止（source_valid_until）">
            {{ formatDateTime(quote.source_valid_until) }}
          </el-descriptions-item>
          <el-descriptions-item label="报价过期（expires_at）">
            {{ formatDateTime(quote.expires_at) }}
          </el-descriptions-item>
          <el-descriptions-item label="消费时间（consumed_at）">
            {{ formatDateTime(quote.consumed_at) }}
          </el-descriptions-item>
          <el-descriptions-item label="创建时间（created_at）">
            {{ formatDateTime(quote.created_at) }}
          </el-descriptions-item>
        </el-descriptions>
        <el-empty
          v-else-if="quoteLoaded"
          description="无汇率报价"
          :image-size="80"
        />
      </div>
    </el-card>

    <!-- 金额分配（列表，invoice.read）；游标栈分页 -->
    <el-card v-if="loaded && invoice" shadow="never" class="invoice-detail__sub">
      <div class="invoice-detail__sub-head">
        <h3 class="invoice-detail__sub-title">金额分配</h3>
        <div class="invoice-detail__history-toolbar">
          <span class="invoice-detail__limit-label">每页</span>
          <el-select
            v-model="allocationLimit"
            style="width: 96px"
            @change="onAllocationLimitChange"
          >
            <el-option :value="10" label="10 条" />
            <el-option :value="20" label="20 条" />
            <el-option :value="50" label="50 条" />
          </el-select>
          <el-button :loading="allocationsLoading" @click="reloadAllocationsFromStart">刷新</el-button>
        </div>
      </div>

      <el-table v-loading="allocationsLoading" :data="allocations" border stripe>
        <el-table-column label="匹配方式" width="120">
          <template #default="{ row }">{{ matchMethodLabel(row.match_method) }}</template>
        </el-table-column>
        <el-table-column label="状态" width="110">
          <template #default="{ row }">
            <el-tag :type="allocationStatusMeta(row.status).type" effect="plain">
              {{ allocationStatusMeta(row.status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="分配金额（原子单位）" min-width="170">
          <template #default="{ row }">
            <span class="invoice-detail__mono">{{ row.allocated_amount_atomic }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="network" label="网络" width="90" />
        <el-table-column label="交易哈希（txid）" min-width="200" show-overflow-tooltip>
          <template #default="{ row }">
            <span class="invoice-detail__mono">{{ row.txid }}</span>
          </template>
        </el-table-column>
        <el-table-column label="链上确认" width="110">
          <template #default="{ row }">
            <el-tag :type="confirmationStatusMeta(row.confirmation_status).type" effect="plain">
              {{ confirmationStatusMeta(row.confirmation_status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="终局状态" width="110">
          <template #default="{ row }">
            <el-tag :type="finalityStatusMeta(row.finality_status).type" effect="plain">
              {{ finalityStatusMeta(row.finality_status).label }}
            </el-tag>
          </template>
        </el-table-column>
        <el-table-column label="到账金额" min-width="150">
          <template #default="{ row }">
            <span class="invoice-detail__mono">{{ row.amount }}</span>
          </template>
        </el-table-column>
        <el-table-column label="区块高度" width="120">
          <template #default="{ row }">
            <span v-if="row.block_number != null">{{ row.block_number }}</span>
            <span v-else class="invoice-detail__muted">—</span>
          </template>
        </el-table-column>
        <el-table-column label="区块时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.block_timestamp) }}</template>
        </el-table-column>
        <el-table-column label="确认时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.confirmed_at) }}</template>
        </el-table-column>
        <el-table-column label="创建时间" min-width="170">
          <template #default="{ row }">{{ formatDateTime(row.created_at) }}</template>
        </el-table-column>
        <template #empty>
          <span>无分配记录</span>
        </template>
      </el-table>

      <div class="invoice-detail__history-pager">
        <span class="invoice-detail__pager-info">第 {{ allocationPageIndex + 1 }} 页</span>
        <el-button :disabled="!allocationHasPrev || allocationsLoading" @click="onAllocationPrev">
          上一页
        </el-button>
        <el-button :disabled="!allocationHasNext || allocationsLoading" @click="onAllocationNext">
          下一页
        </el-button>
      </div>
    </el-card>

    <!-- 取消发票（invoice.cancel）：专用对话框采集审计原因 + 二次确认 -->
    <el-dialog
      v-model="cancelVisible"
      title="取消发票"
      width="480px"
      :close-on-click-modal="false"
    >
      <el-alert
        class="invoice-detail__cancel-alert"
        type="warning"
        :closable="false"
        show-icon
        title="取消后发票将置为「已取消」，此操作不可撤销。仅未入账的待支付发票可被取消。"
      />
      <el-form
        ref="cancelFormRef"
        :model="cancelForm"
        :rules="cancelRules"
        label-position="top"
      >
        <el-form-item label="取消原因" prop="reason">
          <el-input
            v-model="cancelForm.reason"
            type="textarea"
            :rows="3"
            :maxlength="1000"
            show-word-limit
            placeholder="请填写取消原因（8 至 1000 个字符），将记入审计日志"
          />
        </el-form-item>
      </el-form>
      <template #footer>
        <el-button @click="cancelVisible = false">返回</el-button>
        <el-button type="danger" :loading="cancelSubmitting" @click="onCancelSubmit">
          确认取消（不可撤销）
        </el-button>
      </template>
    </el-dialog>
  </div>
</template>

<style scoped>
.invoice-detail__head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 16px;
}
.invoice-detail__title-wrap {
  display: flex;
  align-items: center;
  gap: 12px;
}
.invoice-detail__actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
.invoice-detail__cancel-alert {
  margin-bottom: 16px;
}
.invoice-detail__title {
  margin: 0;
  font-size: 18px;
  font-weight: 600;
}
.invoice-detail__mono {
  font-family: var(--el-font-family-mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
  font-size: 13px;
  word-break: break-all;
}
.invoice-detail__muted {
  color: var(--el-text-color-secondary);
}
.invoice-detail__note {
  margin-top: 16px;
}
.invoice-detail__history {
  margin-top: 16px;
}
.invoice-detail__history-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}
.invoice-detail__history-title {
  margin: 0;
  font-size: 15px;
  font-weight: 600;
}
.invoice-detail__sub {
  margin-top: 16px;
}
.invoice-detail__sub-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  margin-bottom: 12px;
}
.invoice-detail__sub-title {
  margin: 0;
  font-size: 15px;
  font-weight: 600;
}
.invoice-detail__sub-body {
  min-height: 40px;
}
.invoice-detail__history-toolbar {
  display: flex;
  align-items: center;
  gap: 8px;
}
.invoice-detail__limit-label {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
.invoice-detail__history-pager {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 12px;
  margin-top: 16px;
}
.invoice-detail__pager-info {
  font-size: 13px;
  color: var(--el-text-color-secondary);
}
</style>
