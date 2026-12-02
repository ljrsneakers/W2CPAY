import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// Payment Intent（支付意图）Admin 只读 API 封装。字段严格对齐后端只读投影：
//   - 路由：GET /api/admin/v1/payment-intents（列表端点，无单对象详情端点）。
//     axios baseURL 已是 /api/admin/v1，故此处 PATH 常量仅为 '/payment-intents'。
//   - 权限：invoice.read（服务端强制），全部为只读 GET，无任何写 / Step-up。
//   - 服务端过滤：后端支持 limit / cursor / status / created_from / created_to /
//     external_order_id / funding_outcome / review_required 八个查询参数。过滤为
//     服务端行为（收窄结果集），前端只负责按需拼接查询串。
//
// 重要：所有金额类字段后端以 PostgreSQL numeric::text 原样输出（十进制文本，
// 不使用科学计数法），以避免浮点精度损失。前端因此必须把这些字段建模为 string，
// 绝不可当作 number 处理（不解析、不做算术、原样展示）。

/**
 * 支付意图公共只读投影，逐字段对齐后端传输模型。
 * 金额字段（pricing_amount、expected/received/confirmed_payment_amount）
 * 均为十进制文本 string；时间字段为 RFC3339 字符串，带 omitempty 的为可选。
 */
export interface PaymentIntent {
  /** 公开支付编号（payment_id），亦为列表游标。 */
  payment_id: string
  /** 所属商户号。 */
  merchant_no: string
  /** 外部订单号（商户系统内的订单标识）。 */
  external_order_id: string
  /** 计价货币代码（如 USD、CNY）。 */
  pricing_currency_code: string
  /** 计价金额（numeric::text，string）。 */
  pricing_amount: string
  /** 描述；后端 omitempty，缺省不返回。 */
  description?: string
  /** 发票尝试次数（>=0）。 */
  invoice_attempt_count: number
  /** 当前发票编号；后端 omitempty，尚无发票时缺省不返回。 */
  current_invoice_no?: string
  /** 当前发票状态（发票状态枚举）；后端 omitempty，缺省不返回。 */
  current_status?: string
  /** 当前资金结果（NONE | PARTIAL | EXACT | OVERPAID）；后端 omitempty，缺省不返回。 */
  current_funding_outcome?: string
  /** 期望应付金额（numeric::text，string）；后端 omitempty，缺省不返回。 */
  expected_payment_amount?: string
  /** 已接收金额（numeric::text，string）；后端 omitempty，缺省不返回。 */
  received_payment_amount?: string
  /** 已确认金额（numeric::text，string）；后端 omitempty，缺省不返回。 */
  confirmed_payment_amount?: string
  /** 创建时间（RFC3339）。 */
  created_at: string
  /** 更新时间（RFC3339）。 */
  updated_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[PaymentIntent]。 */
export interface PaymentIntentPage {
  items: PaymentIntent[]
  /** 为空表示没有更多数据；游标值为上一页最后一条的 payment_id。 */
  next_cursor?: string
}

/**
 * 列表查询参数。后端支持 limit（分页大小）与 cursor（上一页末尾的 payment_id），
 * 以及五个服务端过滤维度。过滤为可选，仅在设置时拼接进查询串。
 */
export interface ListPaymentIntentsParams {
  limit?: number
  cursor?: string
  /** 按当前发票状态过滤（发票状态枚举值）。 */
  status?: string
  /** 创建时间下界（含），严格 RFC3339（使用 Date.toISOString()）。 */
  created_from?: string
  /** 创建时间上界（不含），严格 RFC3339；半开区间 [from, to)。 */
  created_to?: string
  /** 按外部订单号过滤（1..128 字符）。 */
  external_order_id?: string
  /** 按资金结果过滤：NONE | PARTIAL | EXACT | OVERPAID。 */
  funding_outcome?: string
  /** 三态复核过滤：undefined = 不过滤；发送为 'true' / 'false'。 */
  review_required?: boolean
}

const PAYMENT_INTENTS_PATH = '/payment-intents'

/**
 * GET /payment-intents —— 游标分页列出授权范围内的支付意图（游标=payment_id），
 * 支持服务端过滤（status / created_from / created_to / external_order_id /
 * funding_outcome / review_required）。
 */
export async function listPaymentIntents(
  params: ListPaymentIntentsParams = {},
): Promise<PaymentIntentPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  if (params.status) {
    query.status = params.status
  }
  if (params.created_from) {
    query.created_from = params.created_from
  }
  if (params.created_to) {
    query.created_to = params.created_to
  }
  if (params.external_order_id) {
    query.external_order_id = params.external_order_id
  }
  if (params.funding_outcome) {
    query.funding_outcome = params.funding_outcome
  }
  if (params.review_required != null) {
    query.review_required = params.review_required ? 'true' : 'false'
  }
  const response = await apiClient.get<AdminEnvelope<PaymentIntentPage>>(
    PAYMENT_INTENTS_PATH,
    { params: query },
  )
  return response.data.data
}
