import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// Rate Observation（原始汇率观测台账）Admin 只读 API 封装。字段严格对齐后端只读投影
// （internal/tenant/admin_rate_observation_read.go 的 RateObservation json tag，与
//  migrations/000058 的 jsonb_build_object 键逐一一致）：
//   - 路由：GET /api/admin/v1/rate-observations（列表端点，无单对象详情端点）。
//     axios baseURL 已是 /api/admin/v1，故此处 PATH 常量仅为 '/rate-observations'。
//   - 权限：只读 GET，服务层断言 setting.read + 平台范围，无任何写 / Step-up。
//   - 游标分页为 DESC（内部 id 降序、最新优先）；游标为不透明串，前端不解析、原样回传。
//   - 服务端过滤：本端点**无任何业务过滤维度**（后端 validateAdminReadListRequest 仅
//     白名单化 limit / cursor 两个标准查询参数），故前端不构造任何过滤查询串。
//   - 预发布（STAGED）能力:整条路由由默认关闭的 flag W2CPAY_RATE_OBSERVATION_READ_ENABLED
//     门控,且其迁移(000058)在活动 schema 上尚未 apply,开启前调用会得到 404。
//
// 重要：汇率字段（rate）后端以 PostgreSQL numeric::text 原样输出（十进制文本，
// 不使用科学计数法），以避免浮点精度损失。前端因此必须把该字段建模为 string，
// 绝不可当作 number 处理（不解析、不做算术、原样展示）。

/**
 * 原始汇率观测公共只读投影，逐字段对齐后端传输模型。
 * rate 为十进制文本 string（numeric::text，原样展示）；pair_config_version 为
 * int64 计数（number）；时间字段为 RFC3339 字符串，带 omitempty 的为可选。
 */
export interface RateObservation {
  /** 计价货币代码（如 USD、CNY）。 */
  pricing_currency_code: string
  /** 支付网络（如 TRON，大写）。 */
  payment_network: string
  /** 支付链 ID。 */
  payment_chain_id: string
  /** 支付资产符号（如 USDT，大写）。 */
  payment_asset_code: string
  /** 汇率对配置版本（>=1）。 */
  pair_config_version: number
  /** 汇率来源名称。 */
  source_name: string
  /** 来源信任域。 */
  trust_domain: string
  /** 来源种类：MARKET | MANUAL_FIXED。 */
  source_kind: string
  /** 观测汇率（numeric::text，string，原样展示）。 */
  rate: string
  /** 生命周期状态：ACTIVE | REVOKED。 */
  status: string
  /** 采集来源：LEGACY | REGISTERED_PROVIDER。 */
  ingestion_origin: string
  /** 来源观测时间（RFC3339）。 */
  observed_at: string
  /** 有效期至（RFC3339）。 */
  valid_until: string
  /** 采集时间；后端 omitempty，LEGACY 来源可能缺省。 */
  received_at?: string
  /** 创建时间（RFC3339）。 */
  created_at: string
  /** 撤销时间；后端 omitempty，ACTIVE 观测缺省不返回。 */
  revoked_at?: string
}

/** 游标分页页对象，对齐后端 tenant.Page[RateObservation]。 */
export interface RateObservationPage {
  items: RateObservation[]
  /** 为空表示没有更多数据；游标为不透明串，前端原样回传。 */
  next_cursor?: string
}

/**
 * 列表查询参数。后端仅支持 limit（分页大小）与 cursor（不透明游标）两个标准参数；
 * 本端点无任何业务过滤维度。
 */
export interface ListRateObservationsParams {
  limit?: number
  cursor?: string
}

const RATE_OBSERVATIONS_PATH = '/rate-observations'

/**
 * GET /rate-observations —— 游标分页列出原始汇率观测台账（DESC 最新优先，游标不透明）。
 * 仅接受 limit / cursor;无服务端过滤维度。
 */
export async function listRateObservations(
  params: ListRateObservationsParams = {},
): Promise<RateObservationPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<RateObservationPage>>(
    RATE_OBSERVATIONS_PATH,
    { params: query },
  )
  return response.data.data
}
