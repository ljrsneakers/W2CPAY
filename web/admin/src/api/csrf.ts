import axios from 'axios'

import type { CsrfBootstrapResponse } from './types'

// Same-origin CSRF: the backend uses a double-submit scheme. The token is
// carried BOTH in a readable (non-HttpOnly) __Host- cookie set by the server
// AND echoed by us in the X-W2CPay-CSRF-Token header; the two must be equal.
export const AdminCsrfCookieName = '__Host-w2cpay_csrf'
export const AdminCsrfHeaderName = 'X-W2CPay-CSRF-Token'

// The token is kept only in memory (never in localStorage) alongside the access
// token. The __Host- cookie half persists across reloads, so after a reload we
// can recover the value from the cookie (see readCsrfCookie) without a bootstrap.
let csrfToken: string | null = null
let inflightBootstrap: Promise<string> | null = null

// A minimal, interceptor-free client used ONLY to bootstrap the CSRF token.
// Kept separate from the main apiClient to avoid an import cycle (the main
// request interceptor calls ensureCsrfToken()). GET /auth/csrf requires
// Sec-Fetch-Site: same-origin, which the browser sets automatically.
const bootstrapClient = axios.create({
  baseURL: '/api/admin/v1',
  withCredentials: true,
  headers: { Accept: 'application/json' },
})

export function setCsrfToken(token: string | null): void {
  csrfToken = token
}

export function getCsrfToken(): string | null {
  return csrfToken
}

export function clearCsrfToken(): void {
  csrfToken = null
}

/**
 * Recover the CSRF token from its readable __Host- cookie. The cookie is
 * intentionally NOT HttpOnly (it is the readable half of the double submit), so
 * after a page reload — where the in-memory token is gone but the cookie the
 * browser still auto-sends survives — we echo exactly that value in the header,
 * keeping header and cookie equal by construction.
 */
function readCsrfCookie(): string | null {
  const prefix = `${AdminCsrfCookieName}=`
  for (const part of document.cookie.split(';')) {
    const cookie = part.trim()
    if (cookie.startsWith(prefix)) {
      return decodeURIComponent(cookie.slice(prefix.length))
    }
  }
  return null
}

/** GET /auth/csrf — mint a fresh token + __Host- cookie and cache the token. */
export async function bootstrapCsrf(): Promise<string> {
  const response = await bootstrapClient.get<CsrfBootstrapResponse>('/auth/csrf')
  csrfToken = response.data.token
  return csrfToken
}

/**
 * Return a usable CSRF token, preferring the in-memory value, then the readable
 * cookie (post-reload), and finally a fresh bootstrap. Concurrent callers share
 * one in-flight bootstrap.
 */
export async function ensureCsrfToken(): Promise<string> {
  if (csrfToken) {
    return csrfToken
  }
  const fromCookie = readCsrfCookie()
  if (fromCookie) {
    csrfToken = fromCookie
    return fromCookie
  }
  if (!inflightBootstrap) {
    inflightBootstrap = bootstrapCsrf().finally(() => {
      inflightBootstrap = null
    })
  }
  return inflightBootstrap
}
