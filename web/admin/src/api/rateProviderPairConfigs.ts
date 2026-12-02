import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// 采集器配对配置（Rate Provider Pair Config）Admin 只读 API 封装。字段严格对齐后端全局只读投影：
//   - 资源为 GLOBAL（无 merchant 维度），授权为 setting.read + 平台范围。
//   - 路由：GET /rate-provider-pair-configs，游标分页，游标为不透明游标（内部键）。
//   - 权限：setting.read。全部为只读 GET，无任何写 / Step-up。
//
// 重要：fixed_rate 为固定汇率，后端以 PostgreSQL numeric::text 原样输出（十进制文本，
// 不使用科学计数法），以避免浮点精度损失；且为可空（omitempty，仅 MANUAL_FIXED 类来源存在）。
// 前端因此必须把该字段建模为 string，绝不可当作 number 处理（不解析、不做算术、原样展示）。
// next_cursor 为后端不透明游标，必须原样回传（round-trip），前端绝不解析、绝不自行构造。

/**
 * 采集器配对配置公共只读投影，逐字段对齐后端只读传输模型。
 * 时间字段为 RFC3339 字符串；带 omitempty 的（fixed_rate / status_reason_code）为可选。
 */
export interface RateProviderPairConfig {
  /** 提供方代码。 */
  provider_code: string
  /** 计价币种代码（如 USD）。 */
  pricing_currency_code: string
  /** 支付网络（如 TRON）。 */
  payment_network: string
  /** 支付链 ID。 */
  payment_chain_id: string
  /** 支付资产代码（如 USDT）。 */
  payment_asset_code: string
  /** 汇率来源名称。 */
  source_name: string
  /** 轮询间隔（秒）。 */
  poll_interval_seconds: number
  /** 最大观测时效（秒）。 */
  max_observation_age_seconds: number
  /** 最大未来偏移（秒）。 */
  max_future_skew_seconds: number
  /** 最大有效期（秒）。 */
  max_validity_seconds: number
  /** 失败阈值。 */
  failure_threshold: number
  /** 基础退避（秒）。 */
  base_backoff_seconds: number
  /** 最大退避（秒）。 */
  max_backoff_seconds: number
  /** 固定汇率（numeric::text，string）；后端 omitempty，缺省不返回。 */
  fixed_rate?: string
  /** ACTIVE（启用）| DISABLED（停用）。 */
  status: string
  /** 状态原因码；后端 omitempty，ACTIVE 时为空不返回。 */
  status_reason_code?: string
  /** 配置版本（乐观锁 / 变更序号，int64，>=1）。 */
  config_version: number
  /** 关联提供方配置版本。 */
  provider_config_version: number
  /** 关联端点配置版本。 */
  endpoint_config_version: number
  /** 关联汇率对配置版本。 */
  rate_pair_config_version: number
  /** 创建时间（RFC3339）。 */
  created_at: string
  /** 更新时间（RFC3339）。 */
  updated_at: string
  /** 状态最近一次变更时间（RFC3339，始终返回）。 */
  status_changed_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[RateProviderPairConfig]。 */
export interface RateProviderPairConfigPage {
  items: RateProviderPairConfig[]
  /** 为空表示没有更多数据；为不透明游标，原样回传即可。 */
  next_cursor?: string
}

/** 列表查询参数。后端仅支持 limit（1..100）与 cursor（不透明游标）。 */
export interface ListRateProviderPairConfigsParams {
  limit?: number
  cursor?: string
}

const RATE_PROVIDER_PAIR_CONFIGS_PATH = '/rate-provider-pair-configs'

/** GET /rate-provider-pair-configs —— 游标分页列出采集器配对配置（游标为不透明游标，原样回传）。 */
export async function listRateProviderPairConfigs(
  params: ListRateProviderPairConfigsParams = {},
): Promise<RateProviderPairConfigPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<
    AdminEnvelope<RateProviderPairConfigPage>
  >(RATE_PROVIDER_PAIR_CONFIGS_PATH, { params: query })
  return response.data.data
}
