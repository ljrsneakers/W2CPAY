import { apiClient } from './http'
import type { AdminEnvelope } from './types'

// Wallet（收款钱包 / 收款地址）Admin 只读 API 封装。字段严格对齐后端只读投影：
//   - 传输模型：internal/tenant/admin_wallet_read.go 的 Wallet（结构体本身即
//     “非密字段白名单”：内部 UUID、address_canonical、quarantine_reason 一律不返回）。
//   - 路由：cmd/api/admin_wallet_routes.go。钱包从属于 Merchant（wallet.wallets.merchant_id
//     NOT NULL），故与 Store 一样嵌套在 /merchants/{merchant_no}/wallets 之下；
//     钱包无公开单列业务键（无 wallet_no），以链上 address 作为公开引用；列表分页游标
//     为后端返回的不透明令牌（见 next_cursor），非裸 address。
//   - 权限：wallet.read。全部为只读 GET，无任何写 / Step-up。
//
// 重要：三个金额字段（daily_limit / minimum_amount / maximum_amount）后端以
// PostgreSQL numeric::text 原样输出（十进制文本），以避免浮点精度损失。前端因此
// 必须把这些字段建模为 string，绝不可当作 number 处理（不解析、不做算术、原样展示）。

/**
 * 钱包公共只读投影，逐字段对齐后端 tenant.Wallet。
 * 约定：
 *   - daily_limit / minimum_amount / maximum_amount 为十进制文本 string（后端 omitempty，
 *     缺省不返回，故声明为可选）；
 *   - assignment_sequence / version 对应 Go int64，此处建模为 number（与 Invoice.version 一致）；
 *   - 所有时间字段为 RFC3339 字符串，带 omitempty 的（*time.Time）声明为可选（缺省不返回）。
 */
export interface Wallet {
  /** 所属商户的公开编号。 */
  merchant_no: string
  /** 链网络（如 TRON）。 */
  network: string
  /** 资产符号（如 USDT）。 */
  asset: string
  /** 链上收款地址（对外可展示；亦为详情端点的公开引用）。 */
  address: string
  /** 备注标签；后端 omitempty，缺省不返回。 */
  label?: string
  /** 分配优先级。 */
  priority: number
  /** ACTIVE | PAUSED | QUARANTINED | DISABLED */
  status: string
  /** UNKNOWN | HEALTHY | DEGRADED | UNHEALTHY */
  health_status: string
  /** PENDING | VERIFIED | EXEMPTED | FAILED */
  ownership_status: string
  /** 地址归属验证方法；后端 omitempty，缺省不返回。 */
  ownership_method?: string
  /** CLEAR | BLACKLISTED | UNKNOWN */
  compliance_status: string
  /** 单日限额（numeric::text，string）；后端 omitempty，缺省不返回。 */
  daily_limit?: string
  /** 单笔最小金额（numeric::text，string）；后端 omitempty，缺省不返回。 */
  minimum_amount?: string
  /** 单笔最大金额（numeric::text，string）；后端 omitempty，缺省不返回。 */
  maximum_amount?: string
  /** 允许的最大待处理笔数。 */
  max_pending_count: number
  /** 当前待处理笔数（<= max_pending_count）。 */
  current_pending_count: number
  /** 分配序号（int64）。 */
  assignment_sequence: number
  /** 乐观锁版本（int64，>=1）。 */
  version: number
  /** 归属验证通过时间；后端 omitempty，缺省不返回或为 null。 */
  ownership_verified_at?: string | null
  /** 合规检查时间；后端 omitempty，缺省不返回或为 null。 */
  compliance_checked_at?: string | null
  /** 合规结论有效期截止；后端 omitempty，缺省不返回或为 null。 */
  compliance_valid_until?: string | null
  /** 被隔离时间；后端 omitempty，缺省不返回或为 null。 */
  quarantined_at?: string | null
  /** 最近一次被分配时间；后端 omitempty，缺省不返回或为 null。 */
  last_assigned_at?: string | null
  /** 最近一次健康检查时间；后端 omitempty，缺省不返回或为 null。 */
  health_checked_at?: string | null
  /** 创建时间（RFC3339）。 */
  created_at: string
  /** 更新时间（RFC3339）。 */
  updated_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[Wallet]。 */
export interface WalletPage {
  items: Wallet[]
  /** 为空表示没有更多数据；否则为后端返回的不透明分页令牌（客户端原样透传，不解析、不构造）。 */
  next_cursor?: string
}

/** 列表查询参数。后端仅支持 limit（1..100，默认 50）与 cursor（上一页返回的不透明令牌，原样回传）。 */
export interface ListWalletsParams {
  limit?: number
  cursor?: string
}

function merchantWalletsPath(merchantNo: string): string {
  return `/merchants/${encodeURIComponent(merchantNo)}/wallets`
}

function walletPath(merchantNo: string, address: string): string {
  return `${merchantWalletsPath(merchantNo)}/${encodeURIComponent(address)}`
}

/**
 * GET /merchants/{merchant_no}/wallets —— 游标分页列出该商户下的钱包
 * （cursor 为不透明分页令牌，原样透传；limit 1..100，默认 50）。
 */
export async function listWallets(
  merchantNo: string,
  params: ListWalletsParams = {},
): Promise<WalletPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<WalletPage>>(
    merchantWalletsPath(merchantNo),
    { params: query },
  )
  return response.data.data
}

/** GET /merchants/{merchant_no}/wallets/{address} —— 获取单个钱包详情（以链上 address 为公开引用）。 */
export async function getWallet(
  merchantNo: string,
  address: string,
): Promise<Wallet> {
  const response = await apiClient.get<AdminEnvelope<Wallet>>(
    walletPath(merchantNo, address),
  )
  return response.data.data
}

// ---------------------------------------------------------------------------
// 钱包子资源只读列表（合规检查历史 / 每日计数器），均嵌套在单个钱包之下、复用
// wallet.read。逐字段对齐后端只读投影传输模型，路由构造与封套解包沿用上方
// listWallets / getWallet 的既有约定（envelope.data.data + 不透明 next_cursor）。
// ---------------------------------------------------------------------------

/** 钱包子资源列表查询参数：后端仅支持 limit（1..100）与 cursor（上一页返回的不透明令牌，原样回传）。 */
export interface WalletSubresourceListParams {
  limit?: number
  cursor?: string
}

/**
 * 钱包合规检查历史条目，逐字段对齐后端 tenant.WalletComplianceCheck
 * （internal/tenant/admin_wallet_compliance_read.go）。结构体本身即“非密字段
 * 白名单”：内部 id / wallet_id、address_canonical、evidence_hash 一律不返回。
 * 约定：
 *   - check_type：CHECK 枚举（当前仅 TETHER_BLACKLIST）；result：CLEAR / BLACKLISTED / UNKNOWN；
 *   - block_number 对应 Go *int64（链下核验可缺省，omitempty），建模为可选 number；
 *   - block_hash / error_code 为 omitempty string，缺省不返回，声明为可选；
 *   - checked_at / valid_until / created_at 为 RFC3339 字符串（必返）。
 */
export interface WalletComplianceCheck {
  /** 链上收款地址（随父钱包一并回显以校验一致性）。 */
  address: string
  /** 核验类型（CHECK 枚举，如 TETHER_BLACKLIST）。 */
  check_type: string
  /** 核验结果：CLEAR | BLACKLISTED | UNKNOWN。 */
  result: string
  /** 执行核验的服务方。 */
  provider: string
  /** 服务方所属信任域。 */
  trust_domain: string
  /** 所依据的链上区块高度（Go *int64，链下核验缺省，omitempty）。 */
  block_number?: number | null
  /** 所依据的链上区块哈希；后端 omitempty，缺省不返回。 */
  block_hash?: string
  /** 核验执行时间（RFC3339）。 */
  checked_at: string
  /** 核验结论有效期截止（RFC3339）。 */
  valid_until: string
  /** 核验失败错误码；后端 omitempty，缺省不返回。 */
  error_code?: string
  /** 记录创建时间（RFC3339）。 */
  created_at: string
}

/** 合规检查历史页对象，对齐后端 tenant.Page[WalletComplianceCheck]。 */
export interface WalletComplianceCheckPage {
  items: WalletComplianceCheck[]
  /** 为空表示没有更多数据；否则为后端返回的不透明分页令牌（原样透传，不解析、不构造）。 */
  next_cursor?: string
}

/**
 * 钱包每日计数器条目，逐字段对齐后端 tenant.WalletDailyCounter
 * （internal/tenant/admin_wallet_daily_counter_read.go）。结构体本身即白名单：
 * 内部 wallet_id 不返回。
 * 重要（金额精度）：reserved_amount_atomic / confirmed_received_amount_atomic 由
 * 后端以 PostgreSQL numeric(78,0)::text 原样输出（十进制文本），故必须建模为 string，
 * 前端不解析、不做算术、原样展示以保精度。invoice_count / version 对应 Go int64，
 * 为计数 / 版本（非 numeric::text），建模为 number（与 Wallet.version 一致）。
 */
export interface WalletDailyCounter {
  /** 业务日（严格 YYYY-MM-DD，父钱包主键的一部分，亦为分页游标位置）。 */
  business_date: string
  /** 业务日所用时区快照。 */
  timezone_snapshot: string
  /** 当日预留原子金额（numeric(78,0)::text，string，原样展示，绝不算术）。 */
  reserved_amount_atomic: string
  /** 当日已确认到账原子金额（numeric(78,0)::text，string，原样展示，绝不算术）。 */
  confirmed_received_amount_atomic: string
  /** 当日发票计数（Go int64）。 */
  invoice_count: number
  /** 乐观锁版本（Go int64，>=1）。 */
  version: number
  /** 更新时间（RFC3339）。 */
  updated_at: string
}

/** 每日计数器页对象，对齐后端 tenant.Page[WalletDailyCounter]。 */
export interface WalletDailyCounterPage {
  items: WalletDailyCounter[]
  /** 为空表示没有更多数据；否则为后端返回的不透明分页令牌（原样透传，不解析、不构造）。 */
  next_cursor?: string
}

function walletComplianceChecksPath(merchantNo: string, address: string): string {
  return `${walletPath(merchantNo, address)}/compliance-checks`
}

function walletDailyCountersPath(merchantNo: string, address: string): string {
  return `${walletPath(merchantNo, address)}/daily-counters`
}

/**
 * GET /merchants/{merchant_no}/wallets/{address}/compliance-checks —— 游标分页列出
 * 该钱包的合规检查历史（cursor 为不透明分页令牌，原样透传；limit 1..100）。
 */
export async function listWalletComplianceChecks(
  merchantNo: string,
  address: string,
  params: WalletSubresourceListParams = {},
): Promise<WalletComplianceCheckPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<WalletComplianceCheckPage>>(
    walletComplianceChecksPath(merchantNo, address),
    { params: query },
  )
  return response.data.data
}

/**
 * GET /merchants/{merchant_no}/wallets/{address}/daily-counters —— 游标分页列出
 * 该钱包的每日计数器历史（cursor 为不透明分页令牌，原样透传；limit 1..100）。
 */
export async function listWalletDailyCounters(
  merchantNo: string,
  address: string,
  params: WalletSubresourceListParams = {},
): Promise<WalletDailyCounterPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<WalletDailyCounterPage>>(
    walletDailyCountersPath(merchantNo, address),
    { params: query },
  )
  return response.data.data
}
