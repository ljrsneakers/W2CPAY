import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// 币种（Currency）Admin 只读 API 封装。字段严格对齐后端全局只读投影：
//   - 资源为 GLOBAL（无 merchant 维度），授权为 setting.read + 平台范围。
//   - 路由：GET /currencies，游标分页，游标=自然键 code（明文单列）。
//   - 权限：setting.read。全部为只读 GET，无任何写 / Step-up。
//
// 重要：display_decimals / calculation_decimals 为整数小数位数配置（非金额），
// 建模为 number 仅作展示；其余枚举 / 时间字段见下方注释。

/**
 * 币种公共只读投影，逐字段对齐后端 tenant.PricingCurrency。
 * 时间字段为 RFC3339 字符串；带 omitempty 的（symbol）为可选。
 */
export interface PricingCurrency {
  /** 币种代码（如 USD、USDT），亦为列表游标（自然键）。 */
  code: string
  /** 币种类别：FIAT（法币）| CRYPTO（加密货币）。 */
  kind: string
  /** 币种名称。 */
  name: string
  /** 币种符号（如 $）；后端 omitempty，缺省不返回。 */
  symbol?: string
  /** 展示用小数位数。 */
  display_decimals: number
  /** 计算用小数位数。 */
  calculation_decimals: number
  /** ACTIVE（启用）| DISABLED（停用）。 */
  status: string
  /** 创建时间（RFC3339）。 */
  created_at: string
  /** 更新时间（RFC3339）。 */
  updated_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[PricingCurrency]。 */
export interface CurrencyPage {
  items: PricingCurrency[]
  /** 为空表示没有更多数据；游标值为上一页最后一条的 code。 */
  next_cursor?: string
}

/** 列表查询参数。后端仅支持 limit（1..100，默认 50）与 cursor（上一页末尾的 code）。 */
export interface ListCurrenciesParams {
  limit?: number
  cursor?: string
}

const CURRENCIES_PATH = '/currencies'

/** GET /currencies —— 游标分页列出币种配置（游标=code）。 */
export async function listCurrencies(
  params: ListCurrenciesParams = {},
): Promise<CurrencyPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<CurrencyPage>>(
    CURRENCIES_PATH,
    { params: query },
  )
  return response.data.data
}
