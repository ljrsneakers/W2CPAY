import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// 金额后缀策略（AmountSuffixPolicy）Admin 只读 API 封装。字段严格对齐后端全局只读投影：
//   - 资源为顶层集合（GET /amount-suffix-policies），授权为 setting.read + 平台范围。
//   - 每条策略描述某店铺（store_no）+ 链资产（network/asset_code）的“唯一金额后缀”参数，
//     驱动唯一金额收款：在基础金额上叠加 [min, max] 区间、按 step 递增的原子级后缀。
//   - 路由：游标分页，游标为后端不透明 base64url（内部复合键），原样回传。
//   - 权限：setting.read。全部为只读 GET，无任何写 / Step-up。
//
// 重要：后缀区间与步长以 PostgreSQL numeric::text 原样输出（十进制原子文本，不使用科学
// 计数法），前端必须建模为 string，绝不可当作 number 处理（不解析、不做算术、原样展示）。

/**
 * 金额后缀策略公共只读投影，逐字段对齐后端 tenant.AmountSuffixPolicy。
 * 后缀区间与步长（suffix_min/max/step_atomic）为十进制原子文本 string；
 * 时间字段为 RFC3339 字符串。
 */
export interface AmountSuffixPolicy {
  /** 所属店铺号。 */
  store_no: string
  /** 链网络（如 TRON）。 */
  network: string
  /** 资产代码（如 USDT）。 */
  asset_code: string
  /** 配置版本（乐观锁 / 变更计数）。 */
  config_version: number
  /** 后缀下界（原子单位，numeric::text，string）。 */
  suffix_min_atomic: string
  /** 后缀上界（原子单位，numeric::text，string）。 */
  suffix_max_atomic: string
  /** 后缀步长（原子单位，numeric::text，string）。 */
  suffix_step_atomic: string
  /** 软上限（并发/容量的软阈值）。 */
  soft_limit: number
  /** 硬上限（并发/容量的硬阈值）。 */
  hard_limit: number
  /** ACTIVE（启用）| DISABLED（停用）。 */
  status: string
  /** 创建时间（RFC3339）。 */
  created_at: string
  /** 更新时间（RFC3339）。 */
  updated_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[AmountSuffixPolicy]。 */
export interface AmountSuffixPolicyPage {
  items: AmountSuffixPolicy[]
  /** 为空表示没有更多数据；为不透明游标，原样回传即可。 */
  next_cursor?: string
}

/** 列表查询参数。后端仅支持 limit（1..100）与 cursor（不透明游标）。 */
export interface ListAmountSuffixPoliciesParams {
  limit?: number
  cursor?: string
}

const AMOUNT_SUFFIX_POLICIES_PATH = '/amount-suffix-policies'

/**
 * GET /amount-suffix-policies —— 游标分页列出金额后缀策略
 * （游标为不透明 base64url，原样回传）。
 */
export async function listAmountSuffixPolicies(
  params: ListAmountSuffixPoliciesParams = {},
): Promise<AmountSuffixPolicyPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<AmountSuffixPolicyPage>>(
    AMOUNT_SUFFIX_POLICIES_PATH,
    { params: query },
  )
  return response.data.data
}
