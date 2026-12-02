import { apiClient } from './http'
import { withStepUp, type StepUpCodePrompt } from './stepUp'
import { StepUpAction, type AdminEnvelope } from './types'

// Merchant（商户）Admin API 封装。字段严格对齐后端：
//   - 读模型：internal/tenant/types.go 的 Merchant / Currency / Page[T]
//   - 写负载：internal/tenant/admin_write_http.go 的严格解码器（字段名与数量必须精确匹配）
// 读操作走普通 http（GET）；写操作（创建/更新/激活）走 withStepUp（三步 Step-up 编排）。

/** 计价货币（FIAT 或 CRYPTO），对齐后端 Currency。 */
export interface Currency {
  code: string
  kind: string
}

/** 商户公开元数据，对齐后端 tenant.Merchant（不含内部 UUID）。 */
export interface Merchant {
  merchant_no: string
  name: string
  /** ACTIVE | SUSPENDED | DISABLED */
  status: string
  /** 乐观锁版本（>=1），编辑/激活时作为 expected_version 回传。 */
  version: number
  timezone: string
  default_pricing_currency: Currency
  default_markup_bps: number
  created_at: string
  updated_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[Merchant]。 */
export interface MerchantPage {
  items: Merchant[]
  /** 为空表示没有更多数据。 */
  next_cursor?: string
}

/** 列表查询参数。后端仅支持 limit（1..100）与 cursor（上一页的末尾公开引用）。 */
export interface ListMerchantsParams {
  limit?: number
  cursor?: string
}

/**
 * 创建商户负载。后端严格解码要求恰好这 5 个字段（internal/tenant，len(seen)==5）。
 * 约束：name 1..160 且首尾无空白；timezone 为合法 IANA 时区；
 * default_pricing_currency 为 1..20 位大写字母/数字；default_markup_bps 0..10000；
 * reason 1..512（不得包含凭据material）。
 */
export interface CreateMerchantInput {
  name: string
  timezone: string
  default_pricing_currency: string
  default_markup_bps: number
  reason: string
}

/** 更新商户配置负载。后端要求恰好这 6 个字段（含 expected_version，len(seen)==6）。 */
export interface UpdateMerchantInput {
  expected_version: number
  name: string
  timezone: string
  default_pricing_currency: string
  default_markup_bps: number
  reason: string
}

/** 激活商户负载。后端要求恰好这 2 个字段（len(seen)==2）。 */
export interface ActivateMerchantInput {
  expected_version: number
  reason: string
}

const MERCHANTS_PATH = '/merchants'

// 创建商户的 Step-up 资源引用是后端固定常量（cmd/api/admin_step_up_actions.go）：
// resource_type=MERCHANT_COLLECTION，resource_ref=merchant_collection。
const MERCHANT_COLLECTION_RESOURCE_TYPE = 'MERCHANT_COLLECTION'
const MERCHANT_COLLECTION_RESOURCE_REF = 'merchant_collection'
// 更新/激活针对具体商户：resource_type=MERCHANT，resource_ref=merchant_no。
const MERCHANT_RESOURCE_TYPE = 'MERCHANT'

function merchantPath(merchantNo: string): string {
  return `${MERCHANTS_PATH}/${encodeURIComponent(merchantNo)}`
}

/** GET /merchants —— 游标分页列出授权范围内的商户。 */
export async function listMerchants(
  params: ListMerchantsParams = {},
): Promise<MerchantPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<MerchantPage>>(
    MERCHANTS_PATH,
    { params: query },
  )
  return response.data.data
}

/** GET /merchants/{merchant_no} —— 获取单个商户详情。 */
export async function getMerchant(merchantNo: string): Promise<Merchant> {
  const response = await apiClient.get<AdminEnvelope<Merchant>>(
    merchantPath(merchantNo),
  )
  return response.data.data
}

/** POST /merchants —— 创建商户（高风险，走 Step-up）。 */
export function createMerchant(
  input: CreateMerchantInput,
  promptForCode: StepUpCodePrompt,
): Promise<Merchant> {
  return withStepUp<CreateMerchantInput, Merchant>({
    action: StepUpAction.MerchantCreate,
    resourceType: MERCHANT_COLLECTION_RESOURCE_TYPE,
    resourceRef: MERCHANT_COLLECTION_RESOURCE_REF,
    url: MERCHANTS_PATH,
    method: 'POST',
    body: input,
    promptForCode,
  })
}

/** PUT /merchants/{merchant_no} —— 更新商户配置（高风险 + 乐观锁 CAS）。 */
export function updateMerchant(
  merchantNo: string,
  input: UpdateMerchantInput,
  promptForCode: StepUpCodePrompt,
): Promise<Merchant> {
  return withStepUp<UpdateMerchantInput, Merchant>({
    action: StepUpAction.MerchantUpdateConfiguration,
    resourceType: MERCHANT_RESOURCE_TYPE,
    resourceRef: merchantNo,
    url: merchantPath(merchantNo),
    method: 'PUT',
    body: input,
    promptForCode,
  })
}

/**
 * POST /merchants/{merchant_no}/actions/activate —— 激活商户
 * （高风险 + 乐观锁 CAS，后端要求 Platform 范围的 merchant.write）。
 */
export function activateMerchant(
  merchantNo: string,
  input: ActivateMerchantInput,
  promptForCode: StepUpCodePrompt,
): Promise<Merchant> {
  return withStepUp<ActivateMerchantInput, Merchant>({
    action: StepUpAction.MerchantActivate,
    resourceType: MERCHANT_RESOURCE_TYPE,
    resourceRef: merchantNo,
    url: `${merchantPath(merchantNo)}/actions/activate`,
    method: 'POST',
    body: input,
    promptForCode,
  })
}

/**
 * 只读 store→wallet 绑定（收款钱包挂载到门店），逐字段对齐后端
 * internal/tenant/admin_store_wallet_read.go 的 StoreWallet：
 *   merchant_no / store_no / network / asset / address / status / created_at。
 * 全部字段均为字符串——本传输模型无任何金额或 atomic 数值字段；内部数据库标识
 * （store_id / wallet_id / merchant_id）后端从不投影，故此处也无对应字段。
 * address 为链上公开收款地址（可安全展示）；status 有 CHECK 枚举背书（ACTIVE / DISABLED）。
 */
export interface StoreWallet {
  merchant_no: string
  store_no: string
  network: string
  asset: string
  /** 链上公开收款地址。 */
  address: string
  /** ACTIVE | DISABLED */
  status: string
  created_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[StoreWallet]。 */
export interface StoreWalletPage {
  items: StoreWallet[]
  /** 为空表示没有更多数据。 */
  next_cursor?: string
}

/** store-wallets 列表查询参数。后端仅支持 limit（1..100）与 cursor（不透明分页令牌）。 */
export interface ListStoreWalletsParams {
  limit?: number
  cursor?: string
}

/**
 * GET /merchants/{merchant_no}/store-wallets —— 游标分页列出该 merchant 之下的
 * store→wallet 绑定（哪些收款钱包挂载到哪个门店、每条绑定是否 ACTIVE）。
 *
 * 注意 RBAC：该端点要求 wallet.read 权限（区别于商户读写端点的 merchant.read /
 * merchant.write）。持有 merchant.read 但无 wallet.read 的操作员访问会得到 403。
 * 因此调用方须先以 wallet.read 门控再调用，并对子资源级 403 做优雅降级。
 */
export async function listStoreWallets(
  merchantNo: string,
  params: ListStoreWalletsParams = {},
): Promise<StoreWalletPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<StoreWalletPage>>(
    `${merchantPath(merchantNo)}/store-wallets`,
    { params: query },
  )
  return response.data.data
}
