import { apiClient } from './http'
import type {
  AdminMe,
  LoginResponse,
  MfaVerifyResponse,
  RefreshResponse,
} from './types'

// Thin, typed wrappers over the /auth endpoints. All of them run through the
// shared apiClient so they inherit CSRF + credentials handling, but they opt
// out of the auth-header / refresh machinery where appropriate.

/** POST /auth/login — step 1 of the login loop. Returns a pre-auth token. */
export async function login(identifier: string, password: string): Promise<LoginResponse> {
  const response = await apiClient.post<LoginResponse>(
    '/auth/login',
    { identifier, password },
    { skipAuthHeader: true, skipAuthRefresh: true },
  )
  return response.data
}

/** POST /auth/mfa/verify — step 2. Exchanges pre-auth + TOTP for a session. */
export async function verifyMfa(preauthToken: string, code: string): Promise<MfaVerifyResponse> {
  const response = await apiClient.post<MfaVerifyResponse>(
    '/auth/mfa/verify',
    { preauth_token: preauthToken, code },
    { skipAuthHeader: true, skipAuthRefresh: true },
  )
  return response.data
}

/**
 * POST /auth/refresh — mint a new access token from the __Host- refresh cookie.
 * skipAuthRefresh prevents a failed refresh from recursing through the 401
 * interceptor; skipAuthHeader because the (possibly expired) access token is
 * irrelevant here — the refresh cookie is the credential.
 */
export async function refreshSession(): Promise<RefreshResponse> {
  const response = await apiClient.post<RefreshResponse>('/auth/refresh', null, {
    skipAuthHeader: true,
    skipAuthRefresh: true,
  })
  return response.data
}

/** GET /me — live identity + RBAC. Raw (not enveloped) per the handler. */
export async function fetchMe(): Promise<AdminMe> {
  const response = await apiClient.get<AdminMe>('/me')
  return response.data
}

/** POST /auth/logout — revoke the session server-side (204, empty body). */
export async function logout(): Promise<void> {
  await apiClient.post('/auth/logout', null)
}
