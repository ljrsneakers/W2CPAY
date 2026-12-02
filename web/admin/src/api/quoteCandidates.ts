import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// Quote Candidate（定价快照 / 报价候选取证台账）Admin 只读 API 封装。字段严格对齐后端
// 只读投影（internal/tenant/admin_quote_candidate_read.go 的 QuoteCandidate 传输模型，
// 与 migrations/000060 definer 函数 pricing.admin_list_payment_quote_candidates_v1 的
// jsonb_build_object 键逐字段互印）：
//   - 路由：GET /api/admin/v1/quote-candidates（列表端点，无单对象详情端点）。
//     axios baseURL 已是 /api/admin/v1，故此处 PATH 常量仅为 '/quote-candidates'。
//   - 权限：只读 GET，setting.read + 平台范围断言（服务层执行，查询参数绝不作为授权范围）。
//   - 游标分页为 DESC（内部 id 降序、最新优先）；游标为不透明串，前端不解析、原样回传。
//   - 服务端过滤：**无**。定价快照台账无面向租户的业务过滤维度，后端
//     validateAdminReadListRequest 仅白名单化 limit / cursor，任何其它查询参数一律 400。
//     因此本封装只透传 limit / cursor，绝不拼接其它字段。
//
// **STAGED（未启用）提示**：本 reader 由 migration 000060（编号 >54）提供，且消费端点挂
// 在默认关闭的 flag W2CPAY_QUOTE_CANDIDATE_READ_ENABLED 之后。在 55-57 cutover 完成并
// 开启该 flag 之前，路由不存在、请求返回 404。视图层据此做优雅降级（空状态提示），此处
// 封装只负责发起请求，不做特殊处理。
//
// 重要：所有金额 / 汇率类字段后端以 PostgreSQL numeric(38,18)::text 原样输出（十进制文本，
// 不使用科学计数法），以避免浮点精度损失。前端因此必须把这些字段建模为 string，绝不可当作
// number 处理（不解析、不做算术、原样展示）。而版本号 / 秒数 / 计数 / 基点（bps）为整数计数，
// 建模为 number。
//
// 消费语义：本 reader 刻意不投影任何内部 UUID（含消费去向 consumed_quote_id）。一条候选
// 是否被消费改以 status（ACTIVE / CONSUMED）+ consumed_at（消费时刻，可空）表达。

/**
 * 定价快照 / 报价候选公共只读投影，逐字段对齐后端传输模型的 json 标签。
 * 金额 / 汇率字段（pricing_amount、min/max_rate_snapshot、rate、
 * calculated_payment_amount）均为十进制文本 string；版本 / 秒数 / bps / 计数为 number；
 * 时间字段为 RFC3339 字符串，带 omitempty 的（consumed_at）为可选。
 */
export interface QuoteCandidate {
  /** 计价货币代码（如 USD、CNY）。 */
  pricing_currency_code: string
  /** 支付网络（如 TRON，大写）。 */
  payment_network: string
  /** 支付资产符号（如 USDT，大写）。 */
  payment_asset_code: string
  /** 商户配置版本（>=1）。 */
  merchant_version: number
  /** 店铺配置版本（>=1）。 */
  store_version: number
  /** 汇率对配置版本（>=1）。 */
  pair_config_version: number
  /** 计价额（numeric::text，string，原样展示）。 */
  pricing_amount: string
  /** 汇率快照下界（numeric::text，string）。 */
  min_rate_snapshot: string
  /** 汇率快照上界（numeric::text，string）。 */
  max_rate_snapshot: string
  /** 报价最大有效龄（秒，[1,86400]）。 */
  max_quote_age_seconds: number
  /** 最少来源数（[1,16]）。 */
  min_source_count: number
  /** 最大来源偏离基点（bps，[0,10000]）。 */
  max_source_deviation_bps: number
  /** 最大总加价基点（bps，[0,10000]）。 */
  max_total_markup_bps: number
  /** 报价提交余量（秒，[0, max_quote_age_seconds]）。 */
  quote_commit_margin_seconds: number
  /** 选定汇率（numeric::text，string）。 */
  rate: string
  /** 汇率来源名称。 */
  source_name: string
  /** 来源观测时间（RFC3339）。 */
  source_observed_at: string
  /** 来源有效期（RFC3339）。 */
  source_valid_until: string
  /** 报价过期时间（RFC3339）。 */
  quote_expires_at: string
  /** 平台加价基点（bps）。 */
  platform_markup_bps: number
  /** 商户加价基点（bps）。 */
  merchant_markup_bps: number
  /** 店铺加价基点（bps）。 */
  store_markup_bps: number
  /** 舍入模式：CEILING | HALF_UP | HALF_EVEN。 */
  rounding_mode: string
  /** 计算得出的支付额（numeric::text，string）。 */
  calculated_payment_amount: string
  /** 生命周期状态：ACTIVE | CONSUMED。 */
  status: string
  /** 消费截止时间（RFC3339）。 */
  consume_before: string
  /** 被消费的时刻；后端 omitempty，ACTIVE（未消费）时缺省不返回。 */
  consumed_at?: string
  /** 创建时间（RFC3339）。 */
  created_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[QuoteCandidate]。 */
export interface QuoteCandidatePage {
  items: QuoteCandidate[]
  /** 为空表示没有更多数据；游标为不透明串，前端原样回传。 */
  next_cursor?: string
}

/**
 * 列表查询参数。后端仅接受 limit（分页大小）与 cursor（不透明游标）——
 * 定价快照台账无服务端过滤维度，任何其它查询参数都会被后端拒绝为 400。
 */
export interface ListQuoteCandidatesParams {
  limit?: number
  cursor?: string
}

const QUOTE_CANDIDATES_PATH = '/quote-candidates'

/**
 * GET /quote-candidates —— 游标分页列出定价快照 / 报价候选取证台账
 * （DESC 最新优先，游标不透明）。仅透传 limit / cursor。
 */
export async function listQuoteCandidates(
  params: ListQuoteCandidatesParams = {},
): Promise<QuoteCandidatePage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<QuoteCandidatePage>>(
    QUOTE_CANDIDATES_PATH,
    { params: query },
  )
  return response.data.data
}
