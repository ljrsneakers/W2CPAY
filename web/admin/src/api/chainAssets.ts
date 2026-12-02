import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// 链上资产（ChainAsset）Admin 只读 API 封装。字段严格对齐后端全局只读投影：
//   - 资源为 GLOBAL（无 merchant 维度），授权为 setting.read + 平台范围。
//   - 路由：GET /chain-assets，游标分页，游标为不透明 base64url（内部复合键）。
//   - 权限：setting.read。全部为只读 GET，无任何写 / Step-up。
//
// 重要：next_cursor 为后端不透明游标，必须原样回传（round-trip），前端绝不解析、
// 绝不自行构造。contract_address 对原生资产为空（omitempty）。

/**
 * 链上资产公共只读投影，逐字段对齐后端 tenant.ChainAsset。
 * 时间字段为 RFC3339 字符串；带 omitempty 的（contract_address）为可选。
 */
export interface ChainAsset {
  /** 关联币种代码（如 USDT）。 */
  currency_code: string
  /** 链网络（如 TRON）。 */
  network: string
  /** 链 ID。 */
  chain_id: string
  /** 资产代码。 */
  asset_code: string
  /** 代币标准（如 TRC20、ERC20、NATIVE）。 */
  token_standard: string
  /** 合约地址；原生资产为空，后端 omitempty，缺省不返回。 */
  contract_address?: string
  /** 资产精度（小数位数）。 */
  decimals: number
  /** 终局性策略。 */
  finality_policy: string
  /** ACTIVE（启用）| DISABLED（停用）。 */
  status: string
  /** 配置版本（乐观锁 / 变更计数）。 */
  config_version: number
  /** 创建时间（RFC3339）。 */
  created_at: string
  /** 更新时间（RFC3339）。 */
  updated_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[ChainAsset]。 */
export interface ChainAssetPage {
  items: ChainAsset[]
  /** 为空表示没有更多数据；为不透明游标，原样回传即可。 */
  next_cursor?: string
}

/** 列表查询参数。后端仅支持 limit（1..100，默认 50）与 cursor（不透明游标）。 */
export interface ListChainAssetsParams {
  limit?: number
  cursor?: string
}

const CHAIN_ASSETS_PATH = '/chain-assets'

/** GET /chain-assets —— 游标分页列出链上资产（游标为不透明 base64url，原样回传）。 */
export async function listChainAssets(
  params: ListChainAssetsParams = {},
): Promise<ChainAssetPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<ChainAssetPage>>(
    CHAIN_ASSETS_PATH,
    { params: query },
  )
  return response.data.data
}
