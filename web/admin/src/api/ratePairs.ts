import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// 汇率对配置（Rate Pair）Admin 只读 API 封装。字段严格对齐后端只读投影。
//   - 全部为只读 GET，无任何写 / Step-up。
//   - 路由：GET /rate-pairs（列表，游标分页）。baseURL 为 /api/admin/v1，
//     故此处路径常量为 '/rate-pairs'。无详情端点（后端未提供）。
//   - 权限：setting.read（服务端强制；持有者恒为平台范围，前端除既有鉴权
//     管道外无需额外处理）。
//   - 服务端参数：仅 limit / cursor，无任何其它过滤维度。
//     游标为不透明 base64url 字符串，前端原样回传（绝不解析、不拼接、不变形）。
//
// 重要：min_rate / max_rate 为汇率阈值，后端以 PostgreSQL numeric::text 原样
// 输出（十进制文本，不使用科学计数法），以避免浮点精度损失。前端因此必须把
// 这些字段建模为 string，绝不可当作 number 处理（不解析、不做算术、原样展示）。

/**
 * 汇率对配置公共只读投影，逐字段对齐后端传输模型。
 * 阈值字段（min_rate / max_rate）为十进制文本 string；
 * 时间字段为 RFC3339 字符串。
 */
export interface RatePair {
  /** 计价币种代码（如 USD）。 */
  pricing_currency_code: string
  /** 支付网络（如 TRON）。 */
  payment_network: string
  /** 支付链 ID（字符串形态）。 */
  payment_chain_id: string
  /** 支付资产代码（如 USDT）。 */
  payment_asset_code: string
  /** 汇率方向，取值 PRICING_UNITS_PER_PAYMENT_UNIT（每一支付单位对应的计价单位）。 */
  direction: string
  /** 最小汇率（numeric::text，string）。 */
  min_rate: string
  /** 最大汇率（numeric::text，string）。 */
  max_rate: string
  /** 报价最大时效（秒）。 */
  max_quote_age_seconds: number
  /** 最小来源数（参与定价的独立来源下限）。 */
  min_source_count: number
  /** 最大来源偏差（基点 bps）。 */
  max_source_deviation_bps: number
  /** 最大总加价（基点 bps）。 */
  max_total_markup_bps: number
  /** 报价提交余量（秒）。 */
  quote_commit_margin_seconds: number
  /** ACTIVE | DISABLED */
  status: string
  /** 配置版本（乐观锁 / 变更序号，int64，>=1）。 */
  config_version: number
  /** 创建时间（RFC3339）。 */
  created_at: string
  /** 更新时间（RFC3339）。 */
  updated_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[RatePair]。 */
export interface RatePairPage {
  items: RatePair[]
  /** 为空表示没有更多数据；游标为不透明 base64url 字符串，需原样回传。 */
  next_cursor?: string
}

/** 列表查询参数。后端仅支持 limit（1..100）与 cursor（不透明 base64url，原样回传）。 */
export interface ListRatePairsParams {
  limit?: number
  cursor?: string
}

const RATE_PAIRS_PATH = '/rate-pairs'

/**
 * GET /rate-pairs —— 游标分页列出全局汇率对配置。
 * 游标为不透明 base64url 字符串，原样透传，不做任何解析或拼接。
 */
export async function listRatePairs(
  params: ListRatePairsParams = {},
): Promise<RatePairPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<RatePairPage>>(
    RATE_PAIRS_PATH,
    { params: query },
  )
  return response.data.data
}
