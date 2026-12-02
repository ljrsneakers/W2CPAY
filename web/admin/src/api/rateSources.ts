import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// 汇率来源（Rate Source）Admin 只读 API 封装。字段严格对齐后端只读投影。
//   - 全部为只读 GET，无任何写 / Step-up。
//   - 路由：GET /rate-sources（列表，游标分页）。baseURL 为 /api/admin/v1，
//     故此处路径常量为 '/rate-sources'。无详情端点（后端未提供）。
//   - 权限：setting.read（服务端强制；持有者恒为平台范围，前端除既有鉴权
//     管道外无需额外处理）。
//   - 服务端参数：仅 limit / cursor，无任何其它过滤维度。
//     游标为自然键 provider_code（上一页最后一条的 provider_code），原样回传。

/**
 * 汇率来源公共只读投影，逐字段对齐后端传输模型。
 * 时间字段为 RFC3339 字符串，带 omitempty 的为可选。
 */
export interface RateSource {
  /** 提供方代码（唯一自然键，亦为列表游标）。 */
  provider_code: string
  /** 展示名。 */
  display_name: string
  /** 信任域（用于隔离 / 信任分层的域标识）。 */
  trust_domain: string
  /** MARKET_API | MANUAL_FIXED */
  provider_type: string
  /** ACTIVE | DISABLED | QUARANTINED */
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

/** 游标分页页对象，对齐后端 tenant.Page[RateSource]。 */
export interface RateSourcePage {
  items: RateSource[]
  /** 为空表示没有更多数据；游标值为上一页最后一条的 provider_code。 */
  next_cursor?: string
}

/** 列表查询参数。后端仅支持 limit（1..100）与 cursor（上一页末尾的 provider_code）。 */
export interface ListRateSourcesParams {
  limit?: number
  cursor?: string
}

const RATE_SOURCES_PATH = '/rate-sources'

/**
 * GET /rate-sources —— 游标分页列出全局汇率来源（游标=provider_code）。
 */
export async function listRateSources(
  params: ListRateSourcesParams = {},
): Promise<RateSourcePage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<RateSourcePage>>(
    RATE_SOURCES_PATH,
    { params: query },
  )
  return response.data.data
}
