import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// Invoice（发票）Admin 只读 API 封装。字段严格对齐后端只读投影：
//   - 传输模型：internal/tenant/admin_invoice_read.go 的 Invoice /
//     InvoiceStatusHistoryEntry（结构体本身即“非密字段白名单”，内部 UUID、
//     结账令牌材料、payment_address_canonical、client_ip、metadata_snapshot 一律不返回）。
//   - 路由：cmd/api/admin_invoice_routes.go。注意发票路由挂在顶层 /invoices，
//     不嵌套在 merchant/store 之下（与 Store / Webhook 端点不同）。
//   - 权限：只读 GET 均为 invoice.read。唯一的写操作是「取消未入账发票」
//     （cancelInvoice，权限 invoice.cancel），见文件末尾；它是 step-up-free +
//     乐观锁（version-CAS）写，端点由后端 W2CPAY_INVOICE_CANCEL_ENABLED（默认关）
//     flag 决定是否挂载。CSRF / Idempotency-Key 由 http.ts 请求拦截器自动附加，
//     取消端点仅消费 version-CAS，忽略多余的 Idempotency-Key 头。
//
// 重要：所有金额类字段后端以 PostgreSQL numeric::text 原样输出（十进制文本，
// 不使用科学计数法），以避免浮点精度损失。前端因此必须把这些字段建模为 string，
// 绝不可当作 number 处理（不解析、不做算术、原样展示）。

/**
 * 发票公共只读投影，逐字段对齐后端 tenant.Invoice。
 * 金额字段（base/expected/received/confirmed_payment_amount、exchange_rate）
 * 均为十进制文本 string；时间字段为 RFC3339 字符串，带 omitempty 的为可选。
 */
export interface Invoice {
  /** 公开发票编号（形如 inv_…），亦为列表游标。 */
  invoice_no: string
  /** 所属支付编号（payment_id）。 */
  payment_id: string
  /** 尝试序号（>=1）。 */
  attempt_no: number
  /** 链网络（如 TRON）。 */
  network: string
  /** 资产符号（如 USDT）。 */
  asset: string
  /** 代币合约地址。 */
  token_contract: string
  /** 资产精度（小数位数，0..36）。金额已是十进制文本，此字段仅作展示说明。 */
  asset_decimals: number
  /** 收款地址（对外可展示的规范化前地址；canonical 版不返回）。 */
  payment_address: string
  /** 基础应付金额（numeric::text，string）。 */
  base_payment_amount: string
  /** 期望应付金额（numeric::text，string）。 */
  expected_payment_amount: string
  /** 已接收金额（numeric::text，string）。 */
  received_payment_amount: string
  /** 已确认金额（numeric::text，string）。 */
  confirmed_payment_amount: string
  /** 汇率（numeric::text，string）。 */
  exchange_rate: string
  /** 汇率来源。 */
  rate_source: string
  /** PENDING | DETECTED | PARTIAL | CONFIRMING | PAID | OVERPAID | EXPIRED | CANCELLED | MANUAL_REVIEW | REFUNDED */
  status: string
  /** NONE | PARTIAL | EXACT | OVERPAID */
  funding_outcome: string
  /** 是否需要人工复核。 */
  review_required: boolean
  /** 乐观锁版本（int64，>=1）；同时是状态历史的游标基。 */
  version: number
  /** 创建时间（RFC3339）。 */
  created_at: string
  /** 首次探测到链上支付的时间；后端 omitempty，缺省不返回。 */
  detected_at?: string
  /** 支付完成时间；后端 omitempty，缺省不返回。 */
  paid_at?: string
  /** 过期截止时间（RFC3339，非可选）。 */
  expires_at: string
  /** 实际置为过期的时间；后端 omitempty，缺省不返回。 */
  expired_at?: string
  /** 取消时间；后端 omitempty，缺省不返回。 */
  cancelled_at?: string
  /** 金额匹配窗口截止（RFC3339，非可选）。 */
  matching_until: string
  /** 地址可复用时间（RFC3339，非可选）。 */
  reuse_after: string
  /** 更新时间（RFC3339，非可选）。 */
  updated_at: string
}

/**
 * 单条发票状态迁移的公共只读投影，逐字段对齐后端
 * tenant.InvoiceStatusHistoryEntry（内部 cause_id / actor_user_id / snapshot 均不返回）。
 */
export interface InvoiceStatusHistoryEntry {
  /** 迁移前状态；后端 omitempty（首次迁移可能缺省）。 */
  from_status?: string
  /** 迁移后状态（必有）。 */
  to_status: string
  /** 该次迁移对应的发票版本（int64，>=1）；亦为状态历史游标。 */
  invoice_version: number
  /** CHAIN_EVENT | EXPIRY | ADMIN | REORG | SYSTEM */
  cause_type: string
  /** SYSTEM | USER */
  actor_type: string
  /** 原因码。 */
  reason_code: string
  /** 自由文本原因；后端 omitempty，缺省不返回。 */
  reason?: string
  /** 迁移发生时间（RFC3339）。 */
  created_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[Invoice]。 */
export interface InvoicePage {
  items: Invoice[]
  /** 为空表示没有更多数据；游标值为上一页最后一条的 invoice_no。 */
  next_cursor?: string
}

/** 游标分页页对象，对齐后端 tenant.Page[InvoiceStatusHistoryEntry]。 */
export interface InvoiceStatusHistoryPage {
  items: InvoiceStatusHistoryEntry[]
  /** 为空表示没有更多数据；游标值为上一页最后一条的 invoice_version（十进制文本）。 */
  next_cursor?: string
}

/** 列表查询参数。后端仅支持 limit（1..100）与 cursor（上一页末尾的 invoice_no）。 */
export interface ListInvoicesParams {
  limit?: number
  cursor?: string
}

/** 状态历史查询参数。后端仅支持 limit（1..100）与 cursor（上一页末尾的 invoice_version 文本）。 */
export interface ListInvoiceStatusHistoryParams {
  limit?: number
  cursor?: string
}

/**
 * 发票金额预留（与发票 1:1）公共只读投影，逐字段对齐后端
 * tenant.InvoiceReservation（internal/tenant/admin_reservation_read.go）。
 * 内部标识（id / invoice_id / store_id / wallet_id / chain_asset_id / base_bucket_id）
 * 均不返回。金额（base/expected_amount_atomic）为原子单位的十进制文本 string；
 * 时间为 RFC3339；released_at / release_reason 带 omitempty（尚未释放时缺省）。
 */
export interface InvoiceReservation {
  /** 父发票公共编号。 */
  invoice_no: string
  /** 基础预留金额（原子单位，numeric::text，string）。 */
  base_amount_atomic: string
  /** 期望预留金额（原子单位，numeric::text，string）。 */
  expected_amount_atomic: string
  /** 后缀反混淆配置版本（int64，>=1）。 */
  suffix_config_version: number
  /** 后缀反混淆单位数（>=0）。 */
  suffix_units: number
  /** 后缀反混淆精度（0..18）。 */
  suffix_scale: number
  /** 预留时间（RFC3339，主时间戳；表无 created_at/updated_at）。 */
  reserved_at: string
  /** 过期截止时间（RFC3339）。 */
  expires_at: string
  /** 地址可复用时间（RFC3339）。 */
  reuse_after: string
  /** 释放时间；后端 omitempty（尚未释放时缺省，与 release_reason 同缺失/同存在）。 */
  released_at?: string
  /** 释放原因；后端 omitempty（尚未释放时缺省）。 */
  release_reason?: string
}

/**
 * 发票汇率报价（与发票 1:1）公共只读投影，逐字段对齐后端
 * tenant.InvoiceExchangeRateQuote（internal/tenant/admin_quote_read.go）。
 * 内部标识（id / pricing_currency_id / rate_pair_id / payment_chain_asset_id）与
 * 原始来源载荷（source_rates）均不返回。汇率 / 金额字段（rate、min/max_rate_snapshot、
 * quoted_pricing_amount、calculated_payment_amount）为十进制文本 string；三档 markup
 * 为基点整数（bps）；consumed_at 带 omitempty（报价被消费前缺省）。
 */
export interface InvoiceExchangeRateQuote {
  /** 父发票公共编号。 */
  invoice_no: string
  /** 报价公共业务键。 */
  quote_no: string
  /** 汇率对配置版本（>=0）。 */
  pair_config_version: number
  /** 报价汇率（numeric::text，string）。 */
  rate: string
  /** 汇率来源名称。 */
  source_name: string
  /** 汇率下界快照（numeric::text，string）。 */
  min_rate_snapshot: string
  /** 汇率上界快照（numeric::text，string）。 */
  max_rate_snapshot: string
  /** 来源观测时间（RFC3339）。 */
  source_observed_at: string
  /** 来源有效截止时间（RFC3339）。 */
  source_valid_until: string
  /** 平台加成（基点 bps，0..10000）。 */
  platform_markup_bps: number
  /** 商户加成（基点 bps，0..10000）。 */
  merchant_markup_bps: number
  /** 门店加成（基点 bps，0..10000）。 */
  store_markup_bps: number
  /** CEILING | HALF_UP | HALF_EVEN */
  rounding_mode: string
  /** 计价金额快照（计价货币，numeric::text，string）。 */
  quoted_pricing_amount: string
  /** 计算得到的支付金额（支付资产，numeric::text，string）。 */
  calculated_payment_amount: string
  /** 报价过期时间（RFC3339）。 */
  expires_at: string
  /** 报价被发票消费（锁定）的时间；后端 omitempty，未消费时缺省。 */
  consumed_at?: string
  /** 报价创建时间（RFC3339）。 */
  created_at: string
}

/**
 * 发票支付分配（matcher 结果 + 链上确认）公共只读投影，逐字段对齐后端
 * tenant.Allocation（internal/tenant/admin_allocation_read.go）。
 * 内部标识（id / invoice_id / blockchain_transaction_id / chain_asset_id）、原始链上
 * 载荷（raw_payload）与地址规范化派生均不返回。金额（allocated_amount_atomic、amount）
 * 为十进制文本 string；链上字段（block_number/block_timestamp/confirmed_at）带 omitempty
 * （PROVISIONAL 分配可能尚在内存池，未入块时缺省）。
 */
export interface Allocation {
  /** 父发票公共编号。 */
  invoice_no: string
  /** EXACT_AMOUNT | EXCLUSIVE_ADDRESS | MANUAL_VERIFIED */
  match_method: string
  /** PROVISIONAL | CONFIRMED | REJECTED | REVOKED */
  status: string
  /** 分配金额（原子单位，numeric::text，string）。 */
  allocated_amount_atomic: string
  /** 链网络（如 TRON）。 */
  network: string
  /** 链上交易标识（64 位小写十六进制）。 */
  txid: string
  /** OBSERVED | CONFIRMING | CONFIRMED | REORGED */
  confirmation_status: string
  /** PENDING | SATISFIED | CONFLICT | REVOKED */
  finality_status: string
  /** 链上到账金额（numeric::text，string）。 */
  amount: string
  /** 区块高度；后端 omitempty（未入块时缺省）。 */
  block_number?: number
  /** 区块时间；后端 omitempty（未入块时缺省）。 */
  block_timestamp?: string
  /** 确认时间；后端 omitempty（未入块时缺省）。 */
  confirmed_at?: string
  /** 分配创建时间（RFC3339）。 */
  created_at: string
  /** 分配更新时间（RFC3339）。 */
  updated_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[Allocation]。 */
export interface AllocationPage {
  items: Allocation[]
  /** 为空表示没有更多数据；游标为不透明 base64url 令牌（内嵌 allocation.id）。 */
  next_cursor?: string
}

/** 分配列表查询参数。后端仅支持 limit（1..100）与 cursor（上一页末尾的不透明游标）。 */
export interface ListInvoiceAllocationsParams {
  limit?: number
  cursor?: string
}

/**
 * 取消发票请求体，逐字段对齐后端严格解码器
 * （internal/invoicecancel；POST /invoices/{invoice_no}/actions/cancel）。
 * 两个字段均必填；解码器拒绝未知字段 / 重复键 / 尾随数据，故这里字段名必须与
 * 后端 JSON 键完全一致（注意是 expected_invoice_version，不是 expected_version）。
 */
export interface CancelInvoiceInput {
  /**
   * 期望的乐观锁版本，取自当前 Invoice.version（int64，>=1）。服务端做 CAS：
   * 若与库中当前版本不一致 → 409 VERSION_CONFLICT，调用方须刷新后基于最新版本重试。
   */
  expected_invoice_version: number
  /**
   * 取消原因，写入审计。后端要求：去除首尾空白后本身即等值（即不得含首尾空白）、
   * 8..1000 个字符（rune）、合法 UTF-8、无控制字符。
   */
  reason: string
}

/**
 * 取消成功响应投影，逐字段对齐后端成功信封 data
 * （HTTP 200，{"success":true,"data":{...}}）。仅回显编号与状态迁移结果，
 * 不含任何金额或内部标识。
 */
export interface InvoiceCancellation {
  /** 被取消的发票公共编号。 */
  invoice_no: string
  /** 取消前状态（成功时恒为 PENDING）。 */
  previous_status: string
  /** 取消后状态（成功时恒为 CANCELLED）。 */
  status: string
  /** 取消后新的乐观锁版本（= 请求所带 expected_invoice_version + 1）。 */
  invoice_version: number
}

const INVOICES_PATH = '/invoices'

function invoicePath(invoiceNo: string): string {
  return `${INVOICES_PATH}/${encodeURIComponent(invoiceNo)}`
}

function invoiceStatusHistoryPath(invoiceNo: string): string {
  return `${invoicePath(invoiceNo)}/status-history`
}

function invoiceReservationPath(invoiceNo: string): string {
  return `${invoicePath(invoiceNo)}/reservation`
}

function invoiceExchangeRateQuotePath(invoiceNo: string): string {
  return `${invoicePath(invoiceNo)}/exchange-rate-quote`
}

function invoiceAllocationsPath(invoiceNo: string): string {
  return `${invoicePath(invoiceNo)}/allocations`
}

function invoiceCancelPath(invoiceNo: string): string {
  return `${invoicePath(invoiceNo)}/actions/cancel`
}

/** GET /invoices —— 游标分页列出授权范围内的发票（游标=invoice_no）。 */
export async function listInvoices(
  params: ListInvoicesParams = {},
): Promise<InvoicePage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<InvoicePage>>(
    INVOICES_PATH,
    { params: query },
  )
  return response.data.data
}

/** GET /invoices/{invoice_no} —— 获取单张发票详情。 */
export async function getInvoice(invoiceNo: string): Promise<Invoice> {
  const response = await apiClient.get<AdminEnvelope<Invoice>>(
    invoicePath(invoiceNo),
  )
  return response.data.data
}

/**
 * GET /invoices/{invoice_no}/status-history —— 游标分页列出某张发票的状态迁移历史
 * （游标=invoice_version，以十进制文本传递）。
 */
export async function listInvoiceStatusHistory(
  invoiceNo: string,
  params: ListInvoiceStatusHistoryParams = {},
): Promise<InvoiceStatusHistoryPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<
    AdminEnvelope<InvoiceStatusHistoryPage>
  >(invoiceStatusHistoryPath(invoiceNo), { params: query })
  return response.data.data
}

/**
 * GET /invoices/{invoice_no}/reservation —— 获取发票的金额预留（与发票 1:1）。
 * 无预留 / 发票不存在 / 越权时后端统一返回 404（RESOURCE_NOT_FOUND），由调用方
 * 捕获后展示空态，不视为硬错误。
 */
export async function getInvoiceReservation(
  invoiceNo: string,
): Promise<InvoiceReservation> {
  const response = await apiClient.get<AdminEnvelope<InvoiceReservation>>(
    invoiceReservationPath(invoiceNo),
  )
  return response.data.data
}

/**
 * GET /invoices/{invoice_no}/exchange-rate-quote —— 获取发票的汇率报价（与发票 1:1）。
 * 无报价 / 发票不存在 / 越权时后端统一返回 404（RESOURCE_NOT_FOUND），由调用方
 * 捕获后展示空态，不视为硬错误。
 */
export async function getInvoiceExchangeRateQuote(
  invoiceNo: string,
): Promise<InvoiceExchangeRateQuote> {
  const response = await apiClient.get<AdminEnvelope<InvoiceExchangeRateQuote>>(
    invoiceExchangeRateQuotePath(invoiceNo),
  )
  return response.data.data
}

/**
 * GET /invoices/{invoice_no}/allocations —— 游标分页列出某张发票的支付分配
 * （游标为不透明 base64url 令牌，按 allocation.id 升序）。发票存在但零分配返回
 * 空列表 200；发票不存在 / 越权返回 404。
 */
export async function listInvoiceAllocations(
  invoiceNo: string,
  params: ListInvoiceAllocationsParams = {},
): Promise<AllocationPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<AllocationPage>>(
    invoiceAllocationsPath(invoiceNo),
    { params: query },
  )
  return response.data.data
}

/**
 * POST /invoices/{invoice_no}/actions/cancel —— 取消一张未入账的「待支付」发票。
 *
 * 唯一的发票写操作。step-up-free：直接经 apiClient.post 发送，由 http.ts 请求拦截器
 * 自动附加 Authorization / 双提交 CSRF /（被本端点忽略的）Idempotency-Key；不需要、
 * 也不应走 withStepUp（后端未为取消注册 step-up 动作码，走 step-up 会被拒 400）。
 *
 * 幂等与并发以 body 内的 expected_invoice_version 做乐观锁 CAS。成功返回 HTTP 200 +
 * 信封 data（InvoiceCancellation）。失败错误码（由调用方按语义处理）：
 *   404 NOT_FOUND（不存在 / 越权 / 功能未启用）、409 INVALID_STATE（非未入账待支付）、
 *   409 VERSION_CONFLICT（版本过期，须刷新重试）、403 FORBIDDEN、400 INVALID_REQUEST、
 *   503 TEMPORARILY_UNAVAILABLE。
 */
export async function cancelInvoice(
  invoiceNo: string,
  input: CancelInvoiceInput,
): Promise<InvoiceCancellation> {
  const response = await apiClient.post<AdminEnvelope<InvoiceCancellation>>(
    invoiceCancelPath(invoiceNo),
    input,
  )
  return response.data.data
}
