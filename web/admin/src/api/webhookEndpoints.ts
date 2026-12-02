import { apiClient } from './http'
import { withStepUp, type StepUpCodePrompt } from './stepUp'
import { StepUpAction, type AdminEnvelope } from './types'

// Webhook 端点（Webhook Endpoint）Admin API 封装。字段严格对齐后端：
//   - 读模型：internal/tenant/admin_webhook_endpoint_read_http.go 的
//     projectAdminWebhookEndpointRead（与写路径 writeAdminWebhookEndpointResult
//     完全一致的“非密字段白名单”）。读端点：
//     GET /merchants/{merchant_no}/stores/{store_no}/webhook-endpoints/{endpoint_no}
//     权限 webhook.read；由 cmd/api/admin_webhook_endpoint_routes.go 挂载。
//   - 写生命周期（create / request-verification / activate / rotate-secret / disable）：
//     负载对齐 internal/tenant/admin_webhook_endpoint_http.go 的严格解码器
//     decodeAdminWebhookEndpointPayload（DisallowUnknownFields，字段名与形态必须精确匹配）；
//     Step-up 资源绑定对齐 cmd/api/admin_step_up_actions.go。
//     全部写命令均为高风险，走 withStepUp（三步 Step-up 编排 + CAS + 幂等）。
//
// 重要契约提醒（与直觉不同，务必对齐后端实际实现）：
//   1. 写生命周期的 RBAC 权限是 store.write（后端 permissionWebhookEndpointWrite="store.write"，
//      注释明确：“端点生命周期属于门店配置，故复用已播种的 store.write”）。后端并不存在
//      webhook.write 权限；只读才用 webhook.read。故前端按钮门控使用 Permission.StoreWrite。
//   2. create 与 rotate-secret 都会一次性披露明文签名密钥（webhook_secret，base64url），
//      仅返回一次、关闭即不可再取（镜像 API Key 的一次性 secret 披露）。
//   3. 只读投影刻意剔除了明文 webhook 密钥与全部内部数据库标识
//      （id / merchant_id / store_id / created_at / updated_at），仅返回下述 7 个非密字段。

/**
 * Webhook 端点非敏感元数据，对齐后端只读投影的 7 字段白名单。
 * 注意后端 description 带 omitempty，缺省时字段不出现，故此处为可选。
 */
export interface WebhookEndpoint {
  /** 公开端点编号（形如 whep_...），可安全展示。 */
  endpoint_no: string
  /** 回调 URL。 */
  url: string
  /** 描述；后端 omitempty，缺省时不返回。 */
  description?: string
  /** PENDING_VERIFY | ACTIVE | DISABLED（对齐 internal/webhookendpoint/types.go）。 */
  status: string
  /** 是否为该门店的默认端点。 */
  is_default: boolean
  /** 密钥版本（int32）；仅为版本号，非明文密钥。 */
  secret_version: number
  /** 乐观锁版本（int64，>=1）。 */
  version: number
}

function webhookEndpointPath(
  merchantNo: string,
  storeNo: string,
  endpointNo: string,
): string {
  return `/merchants/${encodeURIComponent(merchantNo)}/stores/${encodeURIComponent(
    storeNo,
  )}/webhook-endpoints/${encodeURIComponent(endpointNo)}`
}

/**
 * GET /merchants/{m}/stores/{s}/webhook-endpoints/{endpoint_no}
 * —— 在“商户/门店”范围内按 endpoint_no 获取单个 Webhook 端点的非密详情。
 * 这是后端唯一的只读端点（无列表端点）。绝不返回明文密钥。
 */
export async function getWebhookEndpoint(
  merchantNo: string,
  storeNo: string,
  endpointNo: string,
): Promise<WebhookEndpoint> {
  const response = await apiClient.get<AdminEnvelope<WebhookEndpoint>>(
    webhookEndpointPath(merchantNo, storeNo, endpointNo),
  )
  return response.data.data
}

// ---------------------------------------------------------------------------
// 写生命周期（全部高风险，走 Step-up；后端 RBAC 为 store.write）。
// ---------------------------------------------------------------------------

/**
 * Webhook 端点写命令的响应模型，对齐后端 writeAdminWebhookEndpointResult：
 *   - 全新创建 / 轮换（未幂等重放）：secret_disclosed=true，webhook_secret 为一次性
 *     明文签名密钥（base64url，无填充），仅此一次返回，关闭后不可再取。
 *   - 幂等重放：secret_disclosed=false，不返回 webhook_secret；recovery_action 固定为
 *     rotate_secret_then_update_consumer（“轮换密钥后更新消费方”），响应头附带
 *     X-W2CPay-Idempotent-Replayed: true。
 *   - activate / disable：不涉及密钥，secret_disclosed 恒为 false、无 webhook_secret。
 * endpoint 字段即只读投影的 7 个非密字段（复用 WebhookEndpoint）。
 */
export interface WebhookEndpointWriteResult {
  endpoint: WebhookEndpoint
  /** 一次性明文签名密钥（base64url，无填充）；仅在 secret_disclosed=true 时出现。 */
  webhook_secret?: string
  secret_disclosed: boolean
  /** 幂等重放时的补救指引；非重放时缺省。 */
  recovery_action?: string
}

/**
 * request-verification 的响应模型，对齐后端 AdminWebhookVerificationResult。
 * verification_id 为本次验证尝试的 UUID（有效期约 10 分钟），随后 activate 必须回传它。
 */
export interface WebhookVerificationResult {
  verification_id: string
  endpoint_no: string
  status: string
}

/**
 * 创建 Webhook 端点负载。后端严格解码（DisallowUnknownFields）要求：
 * url 非空、reason 合法；不得携带 expected_version / verification_id / grace_seconds；
 * description 可选（后端 <=256）。创建后端点初始状态为 PENDING_VERIFY，并一次性披露密钥。
 */
export interface CreateWebhookEndpointInput {
  url: string
  description?: string
  reason: string
}

/** request-verification 负载：后端要求恰好 expected_version(>0) 与 reason。 */
export interface RequestWebhookVerificationInput {
  expected_version: number
  reason: string
}

/** activate 负载：后端要求 expected_version(>0) + verification_id(UUID) + reason。 */
export interface ActivateWebhookEndpointInput {
  expected_version: number
  verification_id: string
  reason: string
}

/** rotate-secret 负载：后端要求 expected_version(>0) + grace_seconds(60..86400) + reason。 */
export interface RotateWebhookSecretInput {
  expected_version: number
  grace_seconds: number
  reason: string
}

/** disable 负载：后端要求 expected_version(>0) + reason。 */
export interface DisableWebhookEndpointInput {
  expected_version: number
  reason: string
}

// rotate-secret 的 grace_seconds 边界（后端 decodeAdminWebhookEndpointPayload：60..86400）。
export const WEBHOOK_ROTATE_GRACE_MIN_SECONDS = 60
export const WEBHOOK_ROTATE_GRACE_MAX_SECONDS = 86400

// Step-up 资源绑定（cmd/api/admin_step_up_actions.go）：
//   - 创建：action=webhook.endpoint.create 走 resolveStoreExactAction，
//     resource_type=STORE，resource_ref="{merchant_no}/{store_no}"（与 api_key.create 同形）。
//   - verify / activate / rotate / disable：走 resolveWebhookEndpointAction，
//     resource_type=WEBHOOK_ENDPOINT，resource_ref="{merchant_no}/{store_no}/{endpoint_no}"。
const WEBHOOK_ENDPOINT_CREATE_RESOURCE_TYPE = 'STORE'
const WEBHOOK_ENDPOINT_RESOURCE_TYPE = 'WEBHOOK_ENDPOINT'

function storeWebhookEndpointsPath(merchantNo: string, storeNo: string): string {
  return `/merchants/${encodeURIComponent(merchantNo)}/stores/${encodeURIComponent(
    storeNo,
  )}/webhook-endpoints`
}

/** verify/activate/rotate/disable 共用的三段 resource_ref。 */
function webhookEndpointResourceRef(
  merchantNo: string,
  storeNo: string,
  endpointNo: string,
): string {
  return `${merchantNo}/${storeNo}/${endpointNo}`
}

/**
 * POST /merchants/{m}/stores/{s}/webhook-endpoints —— 创建 Webhook 端点（高风险，走 Step-up）。
 * 返回 WebhookEndpointWriteResult：全新创建含一次性 webhook_secret（secret_disclosed=true）；
 * 幂等重放则无明文（secret_disclosed=false，带 recovery_action），由调用方分支处理。
 */
export function createWebhookEndpoint(
  merchantNo: string,
  storeNo: string,
  input: CreateWebhookEndpointInput,
  promptForCode: StepUpCodePrompt,
): Promise<WebhookEndpointWriteResult> {
  return withStepUp<CreateWebhookEndpointInput, WebhookEndpointWriteResult>({
    action: StepUpAction.WebhookEndpointCreate,
    resourceType: WEBHOOK_ENDPOINT_CREATE_RESOURCE_TYPE,
    resourceRef: `${merchantNo}/${storeNo}`,
    url: storeWebhookEndpointsPath(merchantNo, storeNo),
    method: 'POST',
    body: input,
    promptForCode,
  })
}

/**
 * POST /merchants/{m}/stores/{s}/webhook-endpoints/{endpoint_no}/actions/request-verification
 * —— 发起端点所有权验证（高风险 + 乐观锁 CAS）。仅在端点为 PENDING_VERIFY 且版本匹配时可用。
 * 成功（HTTP 202）返回 verification_id，供随后 activate 回传。
 */
export function requestWebhookEndpointVerification(
  merchantNo: string,
  storeNo: string,
  endpointNo: string,
  input: RequestWebhookVerificationInput,
  promptForCode: StepUpCodePrompt,
): Promise<WebhookVerificationResult> {
  return withStepUp<RequestWebhookVerificationInput, WebhookVerificationResult>({
    action: StepUpAction.WebhookEndpointVerify,
    resourceType: WEBHOOK_ENDPOINT_RESOURCE_TYPE,
    resourceRef: webhookEndpointResourceRef(merchantNo, storeNo, endpointNo),
    url: `${webhookEndpointPath(merchantNo, storeNo, endpointNo)}/actions/request-verification`,
    method: 'POST',
    body: input,
    promptForCode,
  })
}

/**
 * POST /merchants/{m}/stores/{s}/webhook-endpoints/{endpoint_no}/actions/activate
 * —— 激活端点（高风险 + 乐观锁 CAS）。需回传一次有效的 verification_id（UUID），
 * 后端据此校验此前发起的验证仍在有效期内。成功后端点变为 ACTIVE，不返回密钥。
 */
export function activateWebhookEndpoint(
  merchantNo: string,
  storeNo: string,
  endpointNo: string,
  input: ActivateWebhookEndpointInput,
  promptForCode: StepUpCodePrompt,
): Promise<WebhookEndpointWriteResult> {
  return withStepUp<ActivateWebhookEndpointInput, WebhookEndpointWriteResult>({
    action: StepUpAction.WebhookEndpointActivate,
    resourceType: WEBHOOK_ENDPOINT_RESOURCE_TYPE,
    resourceRef: webhookEndpointResourceRef(merchantNo, storeNo, endpointNo),
    url: `${webhookEndpointPath(merchantNo, storeNo, endpointNo)}/actions/activate`,
    method: 'POST',
    body: input,
    promptForCode,
  })
}

/**
 * POST /merchants/{m}/stores/{s}/webhook-endpoints/{endpoint_no}/actions/rotate-secret
 * —— 轮换签名密钥（高风险 + 乐观锁 CAS）。grace_seconds 为旧密钥宽限期（60..86400）。
 * 全新轮换会一次性披露新的 webhook_secret（secret_disclosed=true）；幂等重放则无明文。
 */
export function rotateWebhookEndpointSecret(
  merchantNo: string,
  storeNo: string,
  endpointNo: string,
  input: RotateWebhookSecretInput,
  promptForCode: StepUpCodePrompt,
): Promise<WebhookEndpointWriteResult> {
  return withStepUp<RotateWebhookSecretInput, WebhookEndpointWriteResult>({
    action: StepUpAction.WebhookEndpointRotateSecret,
    resourceType: WEBHOOK_ENDPOINT_RESOURCE_TYPE,
    resourceRef: webhookEndpointResourceRef(merchantNo, storeNo, endpointNo),
    url: `${webhookEndpointPath(merchantNo, storeNo, endpointNo)}/actions/rotate-secret`,
    method: 'POST',
    body: input,
    promptForCode,
  })
}

/**
 * POST /merchants/{m}/stores/{s}/webhook-endpoints/{endpoint_no}/actions/disable
 * —— 停用端点（高风险 + 乐观锁 CAS，破坏性）。成功后端点变为 DISABLED，停止投递，不返回密钥。
 */
export function disableWebhookEndpoint(
  merchantNo: string,
  storeNo: string,
  endpointNo: string,
  input: DisableWebhookEndpointInput,
  promptForCode: StepUpCodePrompt,
): Promise<WebhookEndpointWriteResult> {
  return withStepUp<DisableWebhookEndpointInput, WebhookEndpointWriteResult>({
    action: StepUpAction.WebhookEndpointDisable,
    resourceType: WEBHOOK_ENDPOINT_RESOURCE_TYPE,
    resourceRef: webhookEndpointResourceRef(merchantNo, storeNo, endpointNo),
    url: `${webhookEndpointPath(merchantNo, storeNo, endpointNo)}/actions/disable`,
    method: 'POST',
    body: input,
    promptForCode,
  })
}
