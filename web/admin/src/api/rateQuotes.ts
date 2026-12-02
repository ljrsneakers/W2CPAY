import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// Rate Quote（汇率报价台账）Admin 只读 API 封装。字段严格对齐后端只读投影：
//   - 路由：GET /api/admin/v1/rate-quotes（列表端点，无单对象详情端点）。
//     axios baseURL 已是 /api/admin/v1，故此处 PATH 常量仅为 '/rate-quotes'。
//   - 权限：只读 GET，无任何写 / Step-up。
//   - 游标分页为 DESC（最新优先）；游标为不透明串，前端不解析、原样回传。
//   - 服务端过滤：后端支持 limit / cursor 之外的可选过滤维度
//     pricing_currency_code / payment_network / payment_asset_code / source_name
//     （均为普通字符串等值匹配）、created_from / created_to（严格 RFC3339 半开
//     区间 [from, to)，要求 from<to）、consumed（三态 "true"/"false"）。过滤为
//     服务端行为（收窄结果集），前端只负责按需拼接查询串。
//
// 重要：所有金额 / 汇率类字段后端以 PostgreSQL numeric::text 原样输出（十进制文本，
// 不使用科学计数法），以避免浮点精度损失。前端因此必须把这些字段建模为 string，
// 绝不可当作 number 处理（不解析、不做算术、原样展示）。

/**
 * 汇率报价公共只读投影，逐字段对齐后端传输模型。
 * 金额 / 汇率字段（rate、min/max_rate_snapshot、quoted_pricing_amount、
 * calculated_payment_amount）均为十进制文本 string；时间字段为 RFC3339 字符串，
 * 带 omitempty 的为可选。
 */
export interface RateQuote {
  /** 公开报价编号（quote_no）。 */
  quote_no: string
  /** 计价货币代码（如 USD、CNY）。 */
  pricing_currency_code: string
  /** 支付网络（如 TRON）。 */
  payment_network: string
  /** 支付链 ID。 */
  payment_chain_id: string
  /** 支付资产符号（如 USDT）。 */
  payment_asset_code: string
  /** 汇率对配置版本（>=1）。 */
  pair_config_version: number
  /** 汇率来源名称。 */
  source_name: string
  /** 汇率（numeric::text，string）。 */
  rate: string
  /** 汇率快照下界（numeric::text，string）。 */
  min_rate_snapshot: string
  /** 汇率快照上界（numeric::text，string）。 */
  max_rate_snapshot: string
  /** 报价计价额（numeric::text，string）。 */
  quoted_pricing_amount: string
  /** 计算得出的支付额（numeric::text，string）。 */
  calculated_payment_amount: string
  /** 来源观测时间（RFC3339）。 */
  source_observed_at: string
  /** 来源有效期（RFC3339）。 */
  source_valid_until: string
  /** 平台加价基点（bps）。 */
  platform_markup_bps: number
  /** 商户加价基点（bps）。 */
  merchant_markup_bps: number
  /** 店铺加价基点（bps）。 */
  store_markup_bps: number
  /** 舍入模式：CEILING | HALF_UP | HALF_EVEN。 */
  rounding_mode: string
  /** 报价过期时间（RFC3339）。 */
  expires_at: string
  /** 报价被消费的时间；后端 omitempty，未消费时缺省不返回。 */
  consumed_at?: string
  /** 创建时间（RFC3339）。 */
  created_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[RateQuote]。 */
export interface RateQuotePage {
  items: RateQuote[]
  /** 为空表示没有更多数据；游标为不透明串，前端原样回传。 */
  next_cursor?: string
}

/**
 * 列表查询参数。后端支持 limit（分页大小）与 cursor（不透明游标），
 * 以及若干服务端过滤维度。过滤为可选，仅在设置时拼接进查询串。
 */
export interface ListRateQuotesParams {
  limit?: number
  cursor?: string
  /** 按计价货币代码过滤（字符串等值）。 */
  pricing_currency_code?: string
  /** 按支付网络过滤（字符串等值）。 */
  payment_network?: string
  /** 按支付资产符号过滤（字符串等值）。 */
  payment_asset_code?: string
  /** 按汇率来源名称过滤（字符串等值）。 */
  source_name?: string
  /** 创建时间下界（含），严格 RFC3339（使用 Date.toISOString()）。 */
  created_from?: string
  /** 创建时间上界（不含），严格 RFC3339；半开区间 [from, to)。 */
  created_to?: string
  /** 三态消费过滤：undefined = 不过滤；发送为 'true' / 'false'。 */
  consumed?: boolean
}

const RATE_QUOTES_PATH = '/rate-quotes'

/**
 * GET /rate-quotes —— 游标分页列出汇率报价台账（DESC 最新优先，游标不透明），
 * 支持服务端过滤（pricing_currency_code / payment_network / payment_asset_code /
 * source_name / created_from / created_to / consumed）。
 */
export async function listRateQuotes(
  params: ListRateQuotesParams = {},
): Promise<RateQuotePage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  if (params.pricing_currency_code) {
    query.pricing_currency_code = params.pricing_currency_code
  }
  if (params.payment_network) {
    query.payment_network = params.payment_network
  }
  if (params.payment_asset_code) {
    query.payment_asset_code = params.payment_asset_code
  }
  if (params.source_name) {
    query.source_name = params.source_name
  }
  if (params.created_from) {
    query.created_from = params.created_from
  }
  if (params.created_to) {
    query.created_to = params.created_to
  }
  if (params.consumed != null) {
    query.consumed = String(params.consumed)
  }
  const response = await apiClient.get<AdminEnvelope<RateQuotePage>>(
    RATE_QUOTES_PATH,
    { params: query },
  )
  return response.data.data
}
