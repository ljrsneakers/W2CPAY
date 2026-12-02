import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// 店铺允许来源（Store Allowed Origin）Admin 只读 API 封装。字段严格对齐后端只读投影。
//   - 业务语义：店铺的 CORS / Origin 白名单（反欺诈面），限定哪些来源可发起前端请求。
//   - 全部为只读 GET，无任何写 / Step-up。
//   - 路由：GET /store-allowed-origins（顶层集合，游标分页）。baseURL 为
//     /api/admin/v1，故此处路径常量为 '/store-allowed-origins'。
//   - 后端仅支持游标分页（limit / cursor），不接受任何过滤参数。

/**
 * 店铺允许来源公共只读投影，逐字段对齐后端传输模型。
 * 时间字段为 RFC3339 字符串，带 omitempty 的为可选。
 */
export interface StoreAllowedOrigin {
  /** 所属店铺编号，亦为列表游标基。 */
  store_no: string
  /** 协议（如 https）。 */
  scheme: string
  /** 主机名。 */
  host: string
  /** 端口号。 */
  port: number
  /** PENDING | ACTIVE | DISABLED */
  status: string
  /** 验证时间（RFC3339）；后端 omitempty，未验证时缺省不返回。 */
  verified_at?: string
  /** 创建时间（RFC3339）。 */
  created_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[StoreAllowedOrigin]。 */
export interface StoreAllowedOriginPage {
  items: StoreAllowedOrigin[]
  /** 为空表示没有更多数据。 */
  next_cursor?: string
}

/** 列表查询参数。后端仅支持 limit（1..100）与 cursor（不透明游标）。 */
export interface ListStoreAllowedOriginsParams {
  limit?: number
  cursor?: string
}

const STORE_ALLOWED_ORIGINS_PATH = '/store-allowed-origins'

/** GET /store-allowed-origins —— 游标分页列出授权范围内的店铺允许来源。 */
export async function listStoreAllowedOrigins(
  params: ListStoreAllowedOriginsParams = {},
): Promise<StoreAllowedOriginPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<StoreAllowedOriginPage>>(
    STORE_ALLOWED_ORIGINS_PATH,
    { params: query },
  )
  return response.data.data
}
