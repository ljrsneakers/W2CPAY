import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// 采集器端点（Rate Provider Endpoint）Admin 只读 API 封装。字段严格对齐后端全局只读投影：
//   - 资源为 GLOBAL（无 merchant 维度），授权为 setting.read + 平台范围。
//   - 路由：GET /rate-provider-endpoints，游标分页，游标为不透明游标（内部键）。
//   - 权限：setting.read。全部为只读 GET，无任何写 / Step-up。
//
// 重要：投影为“非密字段白名单”，凭证 / 指纹 / SPKI 等敏感列一律不返回。
// port 始终序列化（INTERNAL_FIXED 类端点为 0）；host / base_path 为可空（omitempty）。
// next_cursor 为后端不透明游标，必须原样回传（round-trip），前端绝不解析、绝不自行构造。

/**
 * 采集器端点公共只读投影，逐字段对齐后端只读传输模型。
 * 时间字段为 RFC3339 字符串；带 omitempty 的（host / base_path / status_reason_code）为可选。
 */
export interface RateProviderEndpoint {
  /** 提供方代码。 */
  provider_code: string
  /** 端点码。 */
  endpoint_code: string
  /** HTTPS_JSON | INTERNAL_FIXED */
  endpoint_kind: string
  /** 主机名；INTERNAL_FIXED 类端点为空，后端 omitempty，缺省不返回。 */
  host?: string
  /** 端口，始终序列化（INTERNAL_FIXED 类端点为 0）。 */
  port: number
  /** 基础路径；后端 omitempty，缺省不返回。 */
  base_path?: string
  /** NONE | API_KEY_HEADER | BEARER_TOKEN | HMAC_SHA256 */
  auth_scheme: string
  /** 连接超时（毫秒）。 */
  connect_timeout_ms: number
  /** 请求超时（毫秒）。 */
  request_timeout_ms: number
  /** 最大响应字节数。 */
  max_response_bytes: number
  /** 最大重定向次数。 */
  max_redirects: number
  /** ACTIVE（启用）| DISABLED（停用）。 */
  status: string
  /** 状态原因码；后端 omitempty，ACTIVE 时为空不返回。 */
  status_reason_code?: string
  /** 配置版本（乐观锁 / 变更序号，int64，>=1）。 */
  config_version: number
  /** 创建时间（RFC3339）。 */
  created_at: string
  /** 更新时间（RFC3339）。 */
  updated_at: string
  /** 状态最近一次变更时间（RFC3339，始终返回）。 */
  status_changed_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[RateProviderEndpoint]。 */
export interface RateProviderEndpointPage {
  items: RateProviderEndpoint[]
  /** 为空表示没有更多数据；为不透明游标，原样回传即可。 */
  next_cursor?: string
}

/** 列表查询参数。后端仅支持 limit（1..100）与 cursor（不透明游标）。 */
export interface ListRateProviderEndpointsParams {
  limit?: number
  cursor?: string
}

const RATE_PROVIDER_ENDPOINTS_PATH = '/rate-provider-endpoints'

/** GET /rate-provider-endpoints —— 游标分页列出采集器端点（游标为不透明游标，原样回传）。 */
export async function listRateProviderEndpoints(
  params: ListRateProviderEndpointsParams = {},
): Promise<RateProviderEndpointPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<
    AdminEnvelope<RateProviderEndpointPage>
  >(RATE_PROVIDER_ENDPOINTS_PATH, { params: query })
  return response.data.data
}
