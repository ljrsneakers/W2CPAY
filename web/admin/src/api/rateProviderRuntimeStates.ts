import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// 采集器运行时状态（Rate Provider Runtime State）Admin 只读 API 封装。字段严格对齐后端全局只读投影：
//   - 资源为 GLOBAL（无 merchant 维度），授权为 setting.read + 平台范围。
//   - 路由：GET /rate-provider-runtime-states，游标分页，游标为不透明游标（内部键）。
//   - 权限：setting.read。全部为只读 GET，无任何写 / Step-up。
//
// 重要：consecutive_failures / last_http_status / last_latency_ms 为整数计数 / 状态（非金额），
// 建模为 number 仅作展示；last_http_status 为 0 表示“无”。各 last_* 时间字段为可空（omitempty）。
// next_cursor 为后端不透明游标，必须原样回传（round-trip），前端绝不解析、绝不自行构造。

/**
 * 采集器运行时状态公共只读投影，逐字段对齐后端只读传输模型。
 * 时间字段为 RFC3339 字符串；带 omitempty 的（各 last_* 时间 / last_error_code）为可选。
 */
export interface RateProviderRuntimeState {
  /** 提供方代码。 */
  provider_code: string
  /** 展示名。 */
  display_name: string
  /** 汇率来源名称。 */
  source_name: string
  /** READY | HEALTHY | DEGRADED | CIRCUIT_OPEN | PROBING | DISABLED | STALE_CONFIG */
  source_status: string
  /** 连续失败次数。 */
  consecutive_failures: number
  /** 关联配对配置版本。 */
  provider_pair_config_version: number
  /** 下次轮询时间（RFC3339，始终返回）。 */
  next_poll_at: string
  /** 上次领取时间；后端 omitempty，缺省不返回。 */
  last_claimed_at?: string
  /** 上次成功时间；后端 omitempty，缺省不返回。 */
  last_success_at?: string
  /** 上次失败时间；后端 omitempty，缺省不返回。 */
  last_failure_at?: string
  /** 上次观测时间；后端 omitempty，缺省不返回。 */
  last_observation_at?: string
  /** 上次错误码；后端 omitempty，缺省不返回。 */
  last_error_code?: string
  /** 上次 HTTP 状态码（0 表示无）。 */
  last_http_status: number
  /** 上次时延（毫秒）。 */
  last_latency_ms: number
  /** 更新时间（RFC3339）。 */
  updated_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[RateProviderRuntimeState]。 */
export interface RateProviderRuntimeStatePage {
  items: RateProviderRuntimeState[]
  /** 为空表示没有更多数据；为不透明游标，原样回传即可。 */
  next_cursor?: string
}

/** 列表查询参数。后端仅支持 limit（1..100）与 cursor（不透明游标）。 */
export interface ListRateProviderRuntimeStatesParams {
  limit?: number
  cursor?: string
}

const RATE_PROVIDER_RUNTIME_STATES_PATH = '/rate-provider-runtime-states'

/** GET /rate-provider-runtime-states —— 游标分页列出采集器运行时状态（游标为不透明游标，原样回传）。 */
export async function listRateProviderRuntimeStates(
  params: ListRateProviderRuntimeStatesParams = {},
): Promise<RateProviderRuntimeStatePage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<
    AdminEnvelope<RateProviderRuntimeStatePage>
  >(RATE_PROVIDER_RUNTIME_STATES_PATH, { params: query })
  return response.data.data
}
