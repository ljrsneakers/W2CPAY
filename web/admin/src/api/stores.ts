import { apiClient } from './http'
import { withStepUp, type StepUpCodePrompt } from './stepUp'
import { StepUpAction, type AdminEnvelope } from './types'
import type { Currency } from './merchants'

// Store（店铺）Admin API 封装。字段严格对齐后端：
//   - 读模型：internal/tenant/types.go 的 Store / Currency / Page[T]
//   - 写负载：internal/tenant/admin_write_http.go 的严格解码器
//     （decodeCreateStorePayload / decodeUpdateStorePayload / decodeAdminActivationPayload，
//      字段名与数量必须精确匹配，多一个或少一个都会被判为 INVALID_REQUEST）。
// Store 从属于 Merchant：所有端点都嵌套在 /merchants/{merchant_no}/stores 之下。
// 读操作走普通 http（GET）；写操作（创建/更新/激活）走 withStepUp（三步 Step-up 编排）。

export type { Currency }

/** 店铺公开元数据，对齐后端 tenant.Store（不含内部 UUID）。 */
export interface Store {
  /** 所属商户的公开编号。 */
  merchant_no: string
  store_no: string
  name: string
  domain: string
  /** ACTIVE | SUSPENDED | DISABLED */
  status: string
  /** 乐观锁版本（>=1），编辑/激活时作为 expected_version 回传。 */
  version: number
  /** 以下三个 URL 为只读展示字段：后端读模型返回，但写负载明确禁止携带（TEN-002/003 尚未开放）。 */
  success_url?: string
  cancel_url?: string
  logo_url?: string
  default_pricing_currency: Currency
  /** SHARED_EXACT | EXCLUSIVE_ADDRESS */
  matching_mode: string
  invoice_ttl_seconds: number
  late_payment_window_seconds: number
  markup_bps: number
  created_at: string
  updated_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[Store]。 */
export interface StorePage {
  items: Store[]
  /** 为空表示没有更多数据。 */
  next_cursor?: string
}

/** 列表查询参数。后端仅支持 limit（1..100）与 cursor（上一页的末尾公开引用）。 */
export interface ListStoresParams {
  limit?: number
  cursor?: string
}

/**
 * 创建店铺负载。后端严格解码要求恰好这 8 个字段（len(seen)==8）。
 * 约束（对齐 internal/tenant）：
 *   - name：1..160，且首尾无空白；
 *   - domain：3..253，全小写 ASCII，至少两段（含点），各段 1..63 且首尾为字母/数字、中间可含连字符；
 *   - default_pricing_currency：1..20 位大写字母/数字；
 *   - matching_mode：SHARED_EXACT 或 EXCLUSIVE_ADDRESS；
 *   - invoice_ttl_seconds：60..86400；
 *   - late_payment_window_seconds：0..2592000；
 *   - markup_bps：0..10000；
 *   - reason：1..512（不得包含凭据 material）。
 */
export interface CreateStoreInput {
  name: string
  domain: string
  default_pricing_currency: string
  matching_mode: string
  invoice_ttl_seconds: number
  late_payment_window_seconds: number
  markup_bps: number
  reason: string
}

/** 更新店铺配置负载。后端要求恰好这 9 个字段（含 expected_version，len(seen)==9）。 */
export interface UpdateStoreInput {
  expected_version: number
  name: string
  domain: string
  default_pricing_currency: string
  matching_mode: string
  invoice_ttl_seconds: number
  late_payment_window_seconds: number
  markup_bps: number
  reason: string
}

/** 激活店铺负载。后端要求恰好这 2 个字段（len(seen)==2）。 */
export interface ActivateStoreInput {
  expected_version: number
  reason: string
}

// Step-up 资源引用（cmd/api/admin_step_up_actions.go 固定契约）：
//   - 创建店铺针对父商户：resource_type=MERCHANT，resource_ref=merchant_no。
//   - 更新/激活针对具体店铺：resource_type=STORE，resource_ref="merchant_no/store_no"
//     （后端 parseAdminStepUpStoreReference 以单个 "/" 拆分，故此处按原样拼接、不做 URL 编码）。
const MERCHANT_RESOURCE_TYPE = 'MERCHANT'
const STORE_RESOURCE_TYPE = 'STORE'

function merchantStoresPath(merchantNo: string): string {
  return `/merchants/${encodeURIComponent(merchantNo)}/stores`
}

function storePath(merchantNo: string, storeNo: string): string {
  return `${merchantStoresPath(merchantNo)}/${encodeURIComponent(storeNo)}`
}

/** 拼接 STORE 类型的 Step-up 资源引用（逐字节等于后端期望，不能 URL 编码）。 */
function storeResourceRef(merchantNo: string, storeNo: string): string {
  return `${merchantNo}/${storeNo}`
}

/** GET /merchants/{merchant_no}/stores —— 游标分页列出该商户下的店铺。 */
export async function listStores(
  merchantNo: string,
  params: ListStoresParams = {},
): Promise<StorePage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<StorePage>>(
    merchantStoresPath(merchantNo),
    { params: query },
  )
  return response.data.data
}

/** GET /merchants/{merchant_no}/stores/{store_no} —— 获取单个店铺详情。 */
export async function getStore(
  merchantNo: string,
  storeNo: string,
): Promise<Store> {
  const response = await apiClient.get<AdminEnvelope<Store>>(
    storePath(merchantNo, storeNo),
  )
  return response.data.data
}

/** POST /merchants/{merchant_no}/stores —— 创建店铺（高风险，走 Step-up）。 */
export function createStore(
  merchantNo: string,
  input: CreateStoreInput,
  promptForCode: StepUpCodePrompt,
): Promise<Store> {
  return withStepUp<CreateStoreInput, Store>({
    action: StepUpAction.StoreCreate,
    resourceType: MERCHANT_RESOURCE_TYPE,
    resourceRef: merchantNo,
    url: merchantStoresPath(merchantNo),
    method: 'POST',
    body: input,
    promptForCode,
  })
}

/** PUT /merchants/{merchant_no}/stores/{store_no} —— 更新店铺配置（高风险 + 乐观锁 CAS）。 */
export function updateStore(
  merchantNo: string,
  storeNo: string,
  input: UpdateStoreInput,
  promptForCode: StepUpCodePrompt,
): Promise<Store> {
  return withStepUp<UpdateStoreInput, Store>({
    action: StepUpAction.StoreUpdateConfiguration,
    resourceType: STORE_RESOURCE_TYPE,
    resourceRef: storeResourceRef(merchantNo, storeNo),
    url: storePath(merchantNo, storeNo),
    method: 'PUT',
    body: input,
    promptForCode,
  })
}

/**
 * POST /merchants/{merchant_no}/stores/{store_no}/actions/activate —— 激活店铺
 * （高风险 + 乐观锁 CAS，后端额外要求父商户已处于 ACTIVE，否则返回 ACTIVATION_NOT_READY）。
 */
export function activateStore(
  merchantNo: string,
  storeNo: string,
  input: ActivateStoreInput,
  promptForCode: StepUpCodePrompt,
): Promise<Store> {
  return withStepUp<ActivateStoreInput, Store>({
    action: StepUpAction.StoreActivate,
    resourceType: STORE_RESOURCE_TYPE,
    resourceRef: storeResourceRef(merchantNo, storeNo),
    url: `${storePath(merchantNo, storeNo)}/actions/activate`,
    method: 'POST',
    body: input,
    promptForCode,
  })
}
