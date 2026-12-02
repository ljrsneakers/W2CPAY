import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// 店铺 IP 规则（Store IP Rule）Admin 只读 API 封装。字段严格对齐后端只读投影。
//   - 业务语义：店铺的 IP 允许 / 拒绝规则（反欺诈面）。
//   - 全部为只读 GET，无任何写 / Step-up。
//   - 路由：GET /store-ip-rules（顶层集合，游标分页）。baseURL 为
//     /api/admin/v1，故此处路径常量为 '/store-ip-rules'。
//   - 后端仅支持游标分页（limit / cursor），不接受任何过滤参数。

/**
 * 店铺 IP 规则公共只读投影，逐字段对齐后端传输模型。
 * 时间字段为 RFC3339 字符串。注意：本资源没有 updated_at 字段。
 */
export interface StoreIpRule {
  /** 所属店铺编号，亦为列表游标基。 */
  store_no: string
  /** 规范化 CIDR（::text 形态，如 203.0.113.0/24）。 */
  cidr: string
  /** 动作（如 ALLOW）。 */
  action: string
  /** 规则描述（后端恒返回，可能为空字符串）。 */
  description: string
  /** 创建时间（RFC3339）。 */
  created_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[StoreIpRule]。 */
export interface StoreIpRulePage {
  items: StoreIpRule[]
  /** 为空表示没有更多数据。 */
  next_cursor?: string
}

/** 列表查询参数。后端仅支持 limit（1..100）与 cursor（不透明游标）。 */
export interface ListStoreIpRulesParams {
  limit?: number
  cursor?: string
}

const STORE_IP_RULES_PATH = '/store-ip-rules'

/** GET /store-ip-rules —— 游标分页列出授权范围内的店铺 IP 规则。 */
export async function listStoreIpRules(
  params: ListStoreIpRulesParams = {},
): Promise<StoreIpRulePage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<StoreIpRulePage>>(
    STORE_IP_RULES_PATH,
    { params: query },
  )
  return response.data.data
}
