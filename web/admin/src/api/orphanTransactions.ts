import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// Orphan Transaction（孤儿 / UNMATCHED 链上交易取证台账）Admin 只读 API 封装。字段严格对齐
// 后端只读投影（internal/tenant/admin_orphan_transaction_read.go 的 OrphanTransaction，经
// SECURITY DEFINER 函数 migrations/000067 curated 投影）：
//   - 路由：GET /api/admin/v1/orphan-transactions（列表端点，无单对象详情端点）。
//     axios baseURL 已是 /api/admin/v1，故此处 PATH 常量仅为 '/orphan-transactions'。
//   - 权限：只读 GET（后端服务层断言 setting.read + 平台范围），无任何写 / Step-up。
//   - 游标分页为 DESC（按内部 id、最新优先）；游标为不透明串，前端不解析、原样回传。
//   - 服务端过滤：**无**。后端只按 match_status = 'UNMATCHED' 固定过滤孤儿行，仅接受标准
//     limit / cursor 查询参数（validateAdminReadListRequest 白名单）。故本封装只透传
//     limit / cursor。
//   - **全局范围**：一笔 UNMATCHED 交易没有发票 → 没有商户，无法按租户收窄。这是仅限平台
//     管理员的、跨租户的原始链上到账取证面。
//   - STAGED（未活）：本端点由默认关闭的 W2CPAY_ORPHAN_TRANSACTION_READ_ENABLED flag
//     门控，且依赖迁移 000067（schema>54，需 000055-057 cutover 后才 apply）。在
//     开关关闭 / 迁移未落地前，路由未挂载，调用会得到 404 —— 视图层据此优雅降级。
//
// 数值语义：amount / amount_atomic 是后端 numeric::text 的**十进制文本**（金额,可超 JS 安全
// 整数），txid / 地址是链上标识文本 —— 一律建模为 string，前端绝不做 Number() 或算术转换。
// event_index / block_number 是有界计数 / 区块高度（整型），建模为 number。

/**
 * 孤儿链上交易公共只读投影，逐字段对齐后端传输模型（json tag 一一对应）。
 * 可空字段 confirmed_at 后端带 omitempty，缺失时不返回，故建模为可选。
 * 刻意不含任何内部 UUID（id / chain_asset_id）、原始节点 RPC 载荷（raw_payload）或
 * 规范化地址 bytea（from_address_canonical / to_address_canonical）。
 */
export interface OrphanTransaction {
  /** 链 / 网络（如 TRON）。 */
  network: string
  /** 交易哈希（64 位小写 hex，逐字文本）。 */
  txid: string
  /** 同一 txid 内的事件序号（>=0）。 */
  event_index: number
  /** 区块高度（>=0）。 */
  block_number: number
  /** 区块哈希。 */
  block_hash: string
  /** 代币合约地址（公共链上标识，非机密）。 */
  token_contract: string
  /** 转出地址（逐字文本）。 */
  from_address: string
  /** 转入地址 = 平台受监控收款地址（逐字文本）。 */
  to_address: string
  /** 观测金额（numeric::text 十进制文本，绝不做 Number()）。 */
  amount: string
  /** 观测金额（最小单位原子值，numeric::text 十进制文本）。 */
  amount_atomic: string
  /** 交易状态：SUCCESS | FAILED。 */
  transaction_status: string
  /** 确认状态：OBSERVED | CONFIRMING | CONFIRMED | REORGED。 */
  confirmation_status: string
  /** 终局状态：PENDING | SATISFIED | CONFLICT | REVOKED。 */
  finality_status: string
  /** 匹配状态：本端点固定为 UNMATCHED（孤儿）。 */
  match_status: string
  /** 区块时间（RFC3339，NOT NULL）。 */
  block_timestamp: string
  /** 首次观测时刻（RFC3339，NOT NULL）。 */
  first_seen_at: string
  /** 确认时刻（RFC3339）；后端 omitempty，未确认时缺省不返回。 */
  confirmed_at?: string
  /** 创建时间（RFC3339）。 */
  created_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[OrphanTransaction]。 */
export interface OrphanTransactionPage {
  items: OrphanTransaction[]
  /** 为空表示没有更多数据；游标为不透明串，前端原样回传。 */
  next_cursor?: string
}

/**
 * 列表查询参数。后端仅支持 limit（分页大小）与 cursor（不透明游标），
 * 无任何服务端过滤维度（孤儿过滤 match_status='UNMATCHED' 在后端固定施加）。
 */
export interface ListOrphanTransactionsParams {
  limit?: number
  cursor?: string
}

const ORPHAN_TRANSACTIONS_PATH = '/orphan-transactions'

/**
 * GET /orphan-transactions —— 游标分页列出孤儿（UNMATCHED）链上交易台账（DESC 最新优先，
 * 游标不透明）。仅透传 limit / cursor（后端无过滤维度）。
 */
export async function listOrphanTransactions(
  params: ListOrphanTransactionsParams = {},
): Promise<OrphanTransactionPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<OrphanTransactionPage>>(
    ORPHAN_TRANSACTIONS_PATH,
    { params: query },
  )
  return response.data.data
}
