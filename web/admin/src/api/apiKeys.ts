import { apiClient } from './http'
import { withStepUp, type StepUpCodePrompt } from './stepUp'
import { StepUpAction, type AdminEnvelope } from './types'

// API Key（API 密钥）Admin API 封装。字段严格对齐后端：
//   - 读模型：internal/tenant/types.go 的 APIKeyMetadata / Page[APIKeyMetadata]
//   - 写负载：internal/tenant/admin_api_key_write_http.go 的严格解码器
//   - Step-up 资源绑定：cmd/api/admin_step_up_actions.go
// 读操作走普通 http（GET）；写操作（创建/吊销）走 withStepUp（三步 Step-up 编排）。
//
// 重要安全约定：创建 API Key 时明文密钥（api_secret）只在创建响应里返回“一次”，
// 之后后端只暴露非敏感标识（key_id / secret_fingerprint 等），永远无法再次取回明文。

/**
 * API Key 非敏感元数据，对齐后端 tenant.APIKeyMetadata。
 * 后端刻意排除了一切可还原/派生的密钥材料（密文、nonce、hash、key 版本），
 * 仅保留 key_id 与 secret_fingerprint 等可安全展示的标识。
 */
export interface ApiKeyMetadata {
  merchant_no: string
  store_no: string
  /** 公开密钥标识（形如 w2c_pk_live_...），可安全展示。 */
  key_id: string
  /** 明文密钥的指纹（sha256 前 8 字节的十六进制），用于事后核对，非明文。 */
  secret_fingerprint: string
  /** 该密钥被授予的业务权限（当前控制台仅支持 payment_intent.create）。 */
  permissions: string[]
  /** 允许调用的来源 IP（CIDR，规范化后的掩码形式）；为空表示不限制 IP。 */
  allowed_ips: string[]
  /** ACTIVE | REVOKED（后端 CHECK 约束仅这两种）。过期通过 expires_at 表达。 */
  status: string
  /** 乐观锁版本（>=1），吊销时作为 expected_version 回传。 */
  version: number
  /** 过期时间（RFC3339，UTC）；缺省表示永不过期。 */
  expires_at?: string
  /** 最近一次使用时间（RFC3339）；从未使用则缺省。 */
  last_used_at?: string
  /** 吊销时间（RFC3339）；未吊销则缺省。 */
  revoked_at?: string
  created_at: string
  updated_at: string
}

/** 游标分页页对象，对齐后端 tenant.Page[APIKeyMetadata]。 */
export interface ApiKeyPage {
  items: ApiKeyMetadata[]
  /** 为空表示没有更多数据。 */
  next_cursor?: string
}

/** 列表查询参数。密钥归属于具体门店，故 merchantNo + storeNo 必填。 */
export interface ListApiKeysParams {
  merchantNo: string
  storeNo: string
  /** 后端支持 1..100；缺省用后端默认（50）。 */
  limit?: number
  /** 上一页末尾的稳定游标。 */
  cursor?: string
}

/**
 * 创建 API Key 负载。后端 HTTP 严格解码要求恰好 3 或 4 个字段
 * （internal/tenant/admin_api_key_write_http.go，len(seen)==3||4）：
 *   - permissions：数组且必须恰好为 ["payment_intent.create"]（HTTP 边界只放行这一个权限）；
 *   - allowed_ips：数组且必须存在（可为空数组=不限制 IP），每项为规范化 CIDR，最多 64 条；
 *   - reason：1..512 且首尾无空白，不得含凭据材料；
 *   - expires_at：可选，规范 RFC3339（UTC、以 Z 结尾、最多微秒精度、且必须晚于当前）。
 */
export interface CreateApiKeyInput {
  permissions: string[]
  allowed_ips: string[]
  expires_at?: string
  reason: string
}

/**
 * 创建 API Key 的响应模型（对一次性密钥披露单独建模）。
 * 后端 internal/tenant/admin_api_key_write_http.go：
 *   - 全新创建（HTTP 201）：{ api_key, api_secret, secret_disclosed:true }
 *     —— api_secret 是明文密钥，仅此一次返回，务必立即引导用户保存。
 *   - 幂等重放（HTTP 200）：{ api_key, secret_disclosed:false, recovery_action }
 *     —— 明文不再返回；recovery_action 固定为 create_new_key_then_revoke_old，
 *        即“创建新密钥后再吊销旧密钥”。
 */
export interface CreateApiKeyResult {
  api_key: ApiKeyMetadata
  /** 明文密钥（形如 w2c_sk_live_...）；仅在全新创建时出现。 */
  api_secret?: string
  secret_disclosed: boolean
  /** 幂等重放时的补救指引；全新创建时缺省。 */
  recovery_action?: string
}

/** 吊销 API Key 负载。后端要求恰好这 2 个字段（len(seen)==2）。 */
export interface RevokeApiKeyInput {
  expected_version: number
  reason: string
}

// 控制台唯一可签发的业务权限（后端 HTTP 边界固定）。注意：这是“密钥被授予的
// 业务权限”，与创建密钥所需的 Admin RBAC 权限 api_key.create 是两回事。
export const API_KEY_ISSUABLE_PERMISSION = 'payment_intent.create'

// Step-up 资源绑定（cmd/api/admin_step_up_actions.go）：
//   - 创建：action=api_key.create，但资源是“门店集合”，故 resource_type=STORE，
//     resource_ref="{merchant_no}/{store_no}"（走 resolveStoreExactAction，易踩坑）。
//   - 吊销：action=api_key.revoke，resource_type=API_KEY，
//     resource_ref="{merchant_no}/{store_no}/{key_id}"。
const API_KEY_CREATE_RESOURCE_TYPE = 'STORE'
const API_KEY_REVOKE_RESOURCE_TYPE = 'API_KEY'

function storeApiKeysPath(merchantNo: string, storeNo: string): string {
  return `/merchants/${encodeURIComponent(merchantNo)}/stores/${encodeURIComponent(
    storeNo,
  )}/api-keys`
}

function apiKeyPath(merchantNo: string, storeNo: string, keyId: string): string {
  return `${storeApiKeysPath(merchantNo, storeNo)}/${encodeURIComponent(keyId)}`
}

/** GET /merchants/{m}/stores/{s}/api-keys —— 游标分页列出某门店下的 API 密钥。 */
export async function listApiKeys(params: ListApiKeysParams): Promise<ApiKeyPage> {
  const query: Record<string, string> = {}
  if (params.limit != null) {
    query.limit = String(params.limit)
  }
  if (params.cursor) {
    query.cursor = params.cursor
  }
  const response = await apiClient.get<AdminEnvelope<ApiKeyPage>>(
    storeApiKeysPath(params.merchantNo, params.storeNo),
    { params: query },
  )
  return response.data.data
}

/** GET /merchants/{m}/stores/{s}/api-keys/{key_id} —— 获取单个密钥的非敏感详情。 */
export async function getApiKey(
  merchantNo: string,
  storeNo: string,
  keyId: string,
): Promise<ApiKeyMetadata> {
  const response = await apiClient.get<AdminEnvelope<ApiKeyMetadata>>(
    apiKeyPath(merchantNo, storeNo, keyId),
  )
  return response.data.data
}

/**
 * POST /merchants/{m}/stores/{s}/api-keys —— 创建 API 密钥（高风险，走 Step-up）。
 * 返回的 CreateApiKeyResult 可能是“全新创建（含一次性明文）”或“幂等重放（无明文）”，
 * 由调用方依据 secret_disclosed 分支处理。
 */
export function createApiKey(
  merchantNo: string,
  storeNo: string,
  input: CreateApiKeyInput,
  promptForCode: StepUpCodePrompt,
): Promise<CreateApiKeyResult> {
  return withStepUp<CreateApiKeyInput, CreateApiKeyResult>({
    action: StepUpAction.ApiKeyCreate,
    resourceType: API_KEY_CREATE_RESOURCE_TYPE,
    resourceRef: `${merchantNo}/${storeNo}`,
    url: storeApiKeysPath(merchantNo, storeNo),
    method: 'POST',
    body: input,
    promptForCode,
  })
}

/**
 * POST /merchants/{m}/stores/{s}/api-keys/{key_id}/actions/revoke —— 吊销密钥
 * （高风险 + 乐观锁 CAS，不可逆）。成功后返回吊销后的元数据（status=REVOKED）。
 */
export function revokeApiKey(
  merchantNo: string,
  storeNo: string,
  keyId: string,
  input: RevokeApiKeyInput,
  promptForCode: StepUpCodePrompt,
): Promise<ApiKeyMetadata> {
  return withStepUp<RevokeApiKeyInput, ApiKeyMetadata>({
    action: StepUpAction.ApiKeyRevoke,
    resourceType: API_KEY_REVOKE_RESOURCE_TYPE,
    resourceRef: `${merchantNo}/${storeNo}/${keyId}`,
    url: `${apiKeyPath(merchantNo, storeNo, keyId)}/actions/revoke`,
    method: 'POST',
    body: input,
    promptForCode,
  })
}
