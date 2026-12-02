// Backend DTOs for the Admin API (/api/admin/v1). Field names mirror the Go
// handlers EXACTLY — do not rename without checking cmd/api + internal/auth,
// internal/tenant. Where the backend contract is uncertain it is called out
// with a TODO rather than guessed.

/** Permission / role grant scope as returned by GET /me. */
export type GrantScope = 'PLATFORM' | 'MERCHANT'

export interface AdminMeUser {
  id: string
  username: string
  email: string
}

export interface AdminMeSession {
  id: string
}

export interface AdminMeRole {
  code: string
  scope: GrantScope
  /** null for PLATFORM-scoped roles; merchant UUID for MERCHANT-scoped. */
  merchant_id: string | null
}

export interface AdminMePermission {
  code: string
  scope: GrantScope
  /** null for PLATFORM grants; merchant UUID for MERCHANT-scoped grants. */
  merchant_id: string | null
}

/** GET /api/admin/v1/me — live identity + RBAC snapshot (re-checked per request). */
export interface AdminMe {
  user: AdminMeUser
  session: AdminMeSession
  roles: AdminMeRole[]
  permissions: AdminMePermission[]
}

/** GET /api/admin/v1/auth/csrf */
export interface CsrfBootstrapResponse {
  token: string
}

/** POST /api/admin/v1/auth/login (body: { identifier, password }) */
export interface LoginResponse {
  preauth_token: string
  /** RFC3339; authoritative pre-auth challenge expiry. */
  expires_at: string
}

/** POST /api/admin/v1/auth/mfa/verify (body: { preauth_token, code }) */
export interface MfaVerifyResponse {
  access_token: string
  token_type: string // "Bearer"
  expires_at: string // RFC3339 access-token expiry (TTL <= 15m)
  /** Authoritative double-submit CSRF token for the new session. */
  csrf_token: string
}

/** POST /api/admin/v1/auth/refresh (empty body; refresh __Host- cookie) */
export interface RefreshResponse {
  access_token: string
  token_type: string
  expires_at: string
}

/** POST /api/admin/v1/auth/step-up-challenges */
export interface StepUpChallengeResponse {
  challenge_token: string
  /** RFC3339; authoritative challenge expiry (<= 5 min). Drives the countdown. */
  expires_at: string
}

/** POST /api/admin/v1/auth/step-up-challenges/verify */
export interface StepUpVerifyResponse {
  proof_token: string
  /** RFC3339; one-time proof grant expiry (<= 2 min). */
  expires_at: string
}

/** Enveloped success body used by tenant/webhook read + write endpoints. */
export interface AdminEnvelope<T> {
  success: boolean
  data: T
}

/**
 * Known permission codes (subset that the P1 pages will gate on). The backend
 * is authoritative; unknown codes are still accepted as plain strings.
 */
export const Permission = {
  MerchantRead: 'merchant.read',
  MerchantWrite: 'merchant.write',
  StoreRead: 'store.read',
  StoreWrite: 'store.write',
  ApiKeyRead: 'api_key.read',
  ApiKeyCreate: 'api_key.create',
  ApiKeyRevoke: 'api_key.revoke',
  WebhookRead: 'webhook.read',
  InvoiceRead: 'invoice.read',
  // 取消未入账「待支付」发票的资金写权限。镜像后端既有权限字符串
  // （internal/invoicecancel/types.go:34 的 invoice.cancel），非新增后端授权，
  // 仅供前端按钮显隐门控。后端整条取消路由由 W2CPAY_INVOICE_CANCEL_ENABLED
  // （默认关）flag 决定是否挂载；关时调用会得到 404。
  InvoiceCancel: 'invoice.cancel',
  WalletRead: 'wallet.read',
  AuditRead: 'audit.read',
  // 全局引用/汇率/定价只读族门控（币种、链上资产、汇率对/来源/报价台账、采集器配置/端点/运行时状态）。
  // 镜像后端既有 setting.read 权限字符串（cmd/api 各 rate/pricing 路由 permissionScope(setting.read)），
  // 非新增后端授权，仅供前端路由/导航 RBAC 门显隐。
  SettingRead: 'setting.read',
} as const

export type PermissionCode = (typeof Permission)[keyof typeof Permission]

/**
 * Known high-risk step-up action codes (authoritative registry lives in
 * cmd/api/admin_step_up_actions.go). Used by P1 write pages via withStepUp().
 */
export const StepUpAction = {
  MerchantCreate: 'merchant.create',
  MerchantUpdateConfiguration: 'merchant.update_configuration',
  MerchantActivate: 'merchant.activate',
  StoreCreate: 'store.create',
  StoreUpdateConfiguration: 'store.update_configuration',
  StoreActivate: 'store.activate',
  ApiKeyCreate: 'api_key.create',
  ApiKeyRevoke: 'api_key.revoke',
  WebhookEndpointCreate: 'webhook.endpoint.create',
  WebhookEndpointVerify: 'webhook.endpoint.verify',
  WebhookEndpointActivate: 'webhook.endpoint.activate',
  WebhookEndpointRotateSecret: 'webhook.endpoint.rotate_secret',
  WebhookEndpointDisable: 'webhook.endpoint.disable',
} as const

export type StepUpActionCode = (typeof StepUpAction)[keyof typeof StepUpAction]
