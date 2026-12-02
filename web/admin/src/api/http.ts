import axios, {
  AxiosHeaders,
  type AxiosInstance,
  type AxiosResponse,
  type InternalAxiosRequestConfig,
} from 'axios'

import { AdminCsrfHeaderName, ensureCsrfToken } from './csrf'
import { sha256Hex } from './hash'

// ---------------------------------------------------------------------------
// Custom per-request flags. Augment Axios's config type so callers get full
// type-safety on the extra knobs the interceptors read.
// ---------------------------------------------------------------------------
declare module 'axios' {
  export interface AxiosRequestConfig {
    /**
     * A stable, content-addressed Idempotency-Key for a write. Set once by the
     * caller (or auto-derived) so retries reuse the exact same key. Provide the
     * SAME key on every retry of the SAME logical operation.
     */
    idempotencyKey?: string
    /**
     * A step-up proof token to attach as X-W2CPay-Step-Up. Set by withStepUp()
     * once the challenge has been verified.
     */
    stepUpProof?: string
    /**
     * Skip the Authorization header (used by the auth endpoints that establish
     * or refresh the token themselves).
     */
    skipAuthHeader?: boolean
    /**
     * Skip the 401 -> silent-refresh -> replay behaviour (used by /auth/refresh
     * itself so a failed refresh does not recurse).
     */
    skipAuthRefresh?: boolean
    /** Internal: set after a request has been replayed once post-refresh. */
    _retried?: boolean
  }
}

// ---------------------------------------------------------------------------
// Header + carrier constants (verified against internal/tenant + internal/auth).
// ---------------------------------------------------------------------------
export const AdminIdempotencyHeaderName = 'Idempotency-Key'
export const AdminStepUpProofHeaderName = 'X-W2CPay-Step-Up'
export const AdminRequestIdHeaderName = 'X-Request-ID'

// ---------------------------------------------------------------------------
// Auth bridge. The store depends on this module (for apiClient) and this module
// needs the store (to read the access token, trigger refresh, and force logout
// on a failed refresh). To avoid an import cycle the store installs a small
// bridge of callbacks at startup instead of being imported here directly.
// ---------------------------------------------------------------------------
export interface AuthBridge {
  /** Current in-memory access token, or null when unauthenticated. */
  getAccessToken(): string | null
  /**
   * Perform a single-flight refresh and resolve to the new access token, or
   * reject if the session cannot be refreshed. Concurrency is the store's job.
   */
  refresh(): Promise<string>
  /** Tear down the in-memory session after an unrecoverable auth failure. */
  onAuthLost(): void
}

let authBridge: AuthBridge | null = null

export function installAuthBridge(bridge: AuthBridge): void {
  authBridge = bridge
}

// ---------------------------------------------------------------------------
// The shared client. Same-origin: baseURL is a relative path so cookies
// (__Host-*) are sent, and no CORS preflight is triggered for simple headers.
// withCredentials lets the browser attach the HttpOnly refresh + CSRF cookies.
// ---------------------------------------------------------------------------
export const apiClient: AxiosInstance = axios.create({
  baseURL: '/api/admin/v1',
  withCredentials: true,
  headers: { Accept: 'application/json' },
})

/** Writes carry CSRF + Idempotency + (optional) step-up; reads do not. */
function isWriteMethod(method: string | undefined): boolean {
  const verb = (method ?? 'get').toUpperCase()
  return verb === 'POST' || verb === 'PUT' || verb === 'PATCH' || verb === 'DELETE'
}

/**
 * Serialize a body to the exact bytes we will send, so the Idempotency-Key
 * fingerprint is computed over precisely what the server receives. For step-up
 * writes the caller pre-freezes data to a string (see withStepUp) — we must not
 * re-stringify that, or the hash would diverge from the sent bytes.
 */
export function canonicalBody(data: unknown): string {
  if (data === undefined || data === null) {
    return ''
  }
  if (typeof data === 'string') {
    return data
  }
  return JSON.stringify(data)
}

/**
 * Content-addressed Idempotency-Key: "w2c_" + sha256hex(method + path + body).
 * 68 visible ASCII chars, no comma — satisfies the backend carrier rule
 * (16..128 chars, 0x21..0x7e, no ","). Deterministic, so a naive retry of the
 * same operation reuses the same key and the server dedupes it.
 */
export async function buildIdempotencyKey(config: InternalAxiosRequestConfig): Promise<string> {
  const method = (config.method ?? 'post').toUpperCase()
  const path = config.url ?? ''
  const body = canonicalBody(config.data)
  const fingerprint = await sha256Hex(`${method} ${path}\n${body}`)
  return `w2c_${fingerprint}`
}

// ---------------------------------------------------------------------------
// Request interceptor: attach Authorization, CSRF, Idempotency-Key, step-up.
// ---------------------------------------------------------------------------
apiClient.interceptors.request.use(async (config) => {
  const headers = AxiosHeaders.from(config.headers)

  // 1. Bearer access token (in-memory only; never persisted to storage).
  if (!config.skipAuthHeader) {
    const token = authBridge?.getAccessToken()
    if (token) {
      headers.set('Authorization', `Bearer ${token}`)
    }
  }

  if (isWriteMethod(config.method)) {
    // 2. Double-submit CSRF: echo the token that matches the __Host- cookie.
    const csrf = await ensureCsrfToken()
    headers.set(AdminCsrfHeaderName, csrf)

    // 3. Idempotency-Key on every write; reuse a caller-supplied key verbatim.
    const key = config.idempotencyKey ?? (await buildIdempotencyKey(config))
    config.idempotencyKey = key
    headers.set(AdminIdempotencyHeaderName, key)

    // 4. Step-up proof, when the caller obtained one for a high-risk action.
    if (config.stepUpProof) {
      headers.set(AdminStepUpProofHeaderName, config.stepUpProof)
    }
  }

  config.headers = headers
  return config
})

// ---------------------------------------------------------------------------
// Response interceptor: silent single-flight refresh on 401, then replay once.
// The single-flight guarantee itself lives in the store's refresh(); here we
// only ensure each individual request is replayed at most once (_retried).
// ---------------------------------------------------------------------------
apiClient.interceptors.response.use(
  (response: AxiosResponse) => response,
  async (error: unknown) => {
    if (!axios.isAxiosError(error) || !error.response || !error.config) {
      return Promise.reject(error)
    }

    const config = error.config as InternalAxiosRequestConfig
    const status = error.response.status

    const refreshable =
      status === 401 && !config.skipAuthRefresh && !config._retried && authBridge !== null

    if (!refreshable) {
      return Promise.reject(error)
    }

    config._retried = true
    try {
      const token = await authBridge!.refresh()
      const headers = AxiosHeaders.from(config.headers)
      headers.set('Authorization', `Bearer ${token}`)
      config.headers = headers
      // Replay the ORIGINAL request. Its data is untouched, so a step-up write
      // keeps its byte-identical body and its already-attached Idempotency-Key.
      return apiClient(config)
    } catch (refreshError) {
      // Refresh failed: the session is unrecoverable. Tear it down and surface
      // the original 401 so callers/route guards route back to the login flow.
      authBridge!.onAuthLost()
      return Promise.reject(error)
    }
  },
)
