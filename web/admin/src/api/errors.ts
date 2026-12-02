import axios, { type AxiosError } from 'axios'

// The Admin API uses two error body shapes:
//   - Auth endpoints (login/mfa/refresh/logout/me/step-up): flat
//       { "error": "snake_case_code" }
//   - Tenant/webhook read+write endpoints: enveloped
//       { "success": false, "error": { "code": "UPPER_SNAKE", "message": "..." } }
// ApiError normalizes both into a single structured error the UI can branch on.

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly retryAfterSeconds: number | null
  readonly raw: unknown

  constructor(
    status: number,
    code: string,
    message: string,
    retryAfterSeconds: number | null,
    raw: unknown,
  ) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.retryAfterSeconds = retryAfterSeconds
    this.raw = raw
  }

  /** HTTP 401 — access token missing/expired/invalid or session gone. */
  get isUnauthenticated(): boolean {
    return this.status === 401
  }

  /** HTTP 403 — authenticated but not authorized (may be runtime revocation). */
  get isForbidden(): boolean {
    return this.status === 403
  }

  /** HTTP 429 — rate limited; see retryAfterSeconds. */
  get isRateLimited(): boolean {
    return this.status === 429
  }

  /** HTTP 409 — a version / idempotency / state conflict. */
  get isConflict(): boolean {
    return this.status === 409
  }

  /** expected_version CAS mismatch — the caller must re-fetch and retry. */
  get isVersionConflict(): boolean {
    return this.code === 'VERSION_CONFLICT'
  }

  /** Same Idempotency-Key with a different body fingerprint. */
  get isIdempotencyConflict(): boolean {
    return this.code === 'IDEMPOTENCY_CONFLICT'
  }

  /** Step-up authorization rejected (opaque: unknown/expired/mismatch/wrong TOTP). */
  get isStepUpRejected(): boolean {
    return this.code === 'STEP_UP_REJECTED' || this.code === 'step_up_rejected'
  }
}

interface EnvelopeErrorBody {
  error?: string | { code?: string; message?: string }
}

function parseRetryAfter(error: AxiosError): number | null {
  const header = error.response?.headers?.['retry-after']
  if (typeof header !== 'string' && typeof header !== 'number') {
    return null
  }
  const seconds = Number(header)
  return Number.isFinite(seconds) && seconds >= 0 ? seconds : null
}

/** Convert any thrown value into a normalized ApiError. */
export function toApiError(error: unknown): ApiError {
  if (axios.isAxiosError(error)) {
    const status = error.response?.status ?? 0
    const data = error.response?.data as EnvelopeErrorBody | string | undefined

    let code = status === 0 ? 'NETWORK_ERROR' : 'REQUEST_FAILED'
    let message = error.message

    if (data && typeof data === 'object' && 'error' in data) {
      const inner = data.error
      if (typeof inner === 'string') {
        // Flat auth-endpoint shape: { error: "authentication_failed" }.
        code = inner
        message = inner
      } else if (inner && typeof inner === 'object') {
        // Enveloped shape: { error: { code, message } }.
        code = inner.code ?? code
        message = inner.message ?? message
      }
    }

    return new ApiError(status, code, message, parseRetryAfter(error), error)
  }

  if (error instanceof ApiError) {
    return error
  }
  if (error instanceof Error) {
    return new ApiError(0, 'CLIENT_ERROR', error.message, null, error)
  }
  return new ApiError(0, 'CLIENT_ERROR', 'unknown error', null, error)
}

/**
 * 把标准化后的 ApiError 映射为面向操作员的中文提示。后端的错误码故意保持稳定
 * （见 internal/tenant/admin_write_http.go 与 internal/auth/step_up_http.go），
 * 因此这里按“错误码优先、HTTP 状态兜底”的顺序给出可读文案。
 */
export function messageForApiError(error: unknown): string {
  const apiError = toApiError(error)

  switch (apiError.code) {
    case 'VERSION_CONFLICT':
      return '该资源已被他人修改，请刷新后基于最新版本重试。'
    case 'IDEMPOTENCY_CONFLICT':
      return '提交发生幂等冲突（相同幂等键但内容不同），请刷新页面后重新提交。'
    case 'INVALID_STATE_TRANSITION':
      return '当前状态不允许该操作。'
    case 'ACTIVATION_NOT_READY':
      return '激活的前置条件尚未满足，无法激活。'
    case 'PRICING_CURRENCY_UNAVAILABLE':
      return '所选计价货币当前不可用，请更换后重试。'
    case 'WRITE_CONFLICT':
      return '操作与资源当前状态冲突，请刷新后重试。'
    case 'WEBHOOK_ENDPOINT_CONFLICT':
      return '该 Webhook 端点的状态或版本已变化（可能已被他人修改，或当前状态不允许此操作），请刷新后基于最新版本重试。'
    case 'RESOURCE_NOT_FOUND':
      return '目标资源不存在或已被删除。'
    case 'STEP_UP_REJECTED':
    case 'step_up_rejected':
      return '二次验证失败（验证码错误或已过期），请重新发起并输入新的验证码。'
    case 'INVALID_REQUEST':
      return '请求参数不合法，请检查输入后重试。'
    case 'NETWORK_ERROR':
      return '网络异常，请检查连接后重试。'
    default:
      break
  }

  if (apiError.isForbidden) {
    return '您没有执行该操作的权限。'
  }
  if (apiError.isRateLimited) {
    const seconds = apiError.retryAfterSeconds
    return seconds != null
      ? `操作过于频繁，请在 ${seconds} 秒后重试。`
      : '操作过于频繁，请稍后重试。'
  }
  if (apiError.status === 503) {
    return '服务暂时不可用，请稍后重试。'
  }
  return '操作失败，请稍后重试。'
}
