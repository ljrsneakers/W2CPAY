import { defineStore } from 'pinia'

import * as authApi from '@/api/auth'
import { clearCsrfToken, setCsrfToken } from '@/api/csrf'
import { installAuthBridge } from '@/api/http'
import { toApiError } from '@/api/errors'
import type { AdminMe, GrantScope } from '@/api/types'

interface AuthState {
  /** In-memory ONLY. Never written to localStorage/sessionStorage. */
  accessToken: string | null
  /** RFC3339 access-token expiry, informational for the UI. */
  accessTokenExpiresAt: string | null
  /** Live identity + RBAC snapshot from /me. */
  me: AdminMe | null
  /** True once the first bootstrap (refresh + /me) has settled, pass or fail. */
  initialized: boolean
  /** Single-flight guard: the in-flight refresh promise, shared by all callers. */
  refreshInflight: Promise<string> | null
}

export const useAuthStore = defineStore('auth', {
  state: (): AuthState => ({
    accessToken: null,
    accessTokenExpiresAt: null,
    me: null,
    initialized: false,
    refreshInflight: null,
  }),

  getters: {
    isAuthenticated: (state): boolean => state.accessToken !== null && state.me !== null,
    username: (state): string => state.me?.user.username ?? '',
    /** All permission codes granted at any scope. */
    permissionCodes: (state): string[] =>
      state.me?.permissions.map((permission) => permission.code) ?? [],
    /** Whether the operator holds any PLATFORM-scoped grant. */
    hasPlatformScope: (state): boolean =>
      state.me?.permissions.some((permission) => permission.scope === 'PLATFORM') ?? false,
  },

  actions: {
    /** Wire the interceptor bridge exactly once (called from main.ts at startup). */
    connectHttp(): void {
      installAuthBridge({
        getAccessToken: () => this.accessToken,
        refresh: () => this.refresh(),
        onAuthLost: () => this.clearSession(),
      })
    },

    setSession(accessToken: string, expiresAt: string, csrfToken?: string): void {
      this.accessToken = accessToken
      this.accessTokenExpiresAt = expiresAt
      if (csrfToken) {
        setCsrfToken(csrfToken)
      }
    },

    /**
     * Login step 2: verify TOTP, establish the session, and load /me. The
     * mfa/verify response carries the authoritative CSRF token for the session.
     */
    async completeLogin(preauthToken: string, code: string): Promise<void> {
      const result = await authApi.verifyMfa(preauthToken, code)
      this.setSession(result.access_token, result.expires_at, result.csrf_token)
      await this.loadMe()
    },

    async loadMe(): Promise<void> {
      this.me = await authApi.fetchMe()
    },

    /**
     * Single-flight refresh. Concurrent 401s (or a manual call) all await the
     * same promise, so at most one /auth/refresh is in flight — no refresh
     * storm, no racing token overwrites.
     */
    refresh(): Promise<string> {
      if (this.refreshInflight) {
        return this.refreshInflight
      }
      this.refreshInflight = authApi
        .refreshSession()
        .then((result) => {
          this.accessToken = result.access_token
          this.accessTokenExpiresAt = result.expires_at
          return result.access_token
        })
        .finally(() => {
          this.refreshInflight = null
        })
      return this.refreshInflight
    },

    /**
     * Restore a session on app start / hard reload: the access token is gone
     * from memory, but the __Host- refresh cookie may still be valid. Try to
     * refresh, then load /me. Failure is expected when logged out — swallow it.
     */
    async ensureInitialized(): Promise<void> {
      if (this.initialized) {
        return
      }
      try {
        await this.refresh()
        await this.loadMe()
      } catch {
        this.clearSession()
      } finally {
        this.initialized = true
      }
    },

    /** True only if EVERY required permission code is granted (any scope). */
    hasAllPermissions(required: readonly string[]): boolean {
      if (required.length === 0) {
        return true
      }
      const granted = new Set(this.permissionCodes)
      return required.every((code) => granted.has(code))
    },

    /** Whether a specific permission code is granted at a specific scope. */
    hasPermissionAtScope(code: string, scope: GrantScope): boolean {
      return (
        this.me?.permissions.some(
          (permission) => permission.code === code && permission.scope === scope,
        ) ?? false
      )
    },

    /** Drop all in-memory auth state (does NOT call the server). */
    clearSession(): void {
      this.accessToken = null
      this.accessTokenExpiresAt = null
      this.me = null
      clearCsrfToken()
    },

    /** Best-effort server-side logout, then local teardown regardless. */
    async logout(): Promise<void> {
      try {
        await authApi.logout()
      } catch (error) {
        // A failed logout must never trap the operator in the app; log and move on.
        console.warn('logout request failed', toApiError(error).code)
      } finally {
        this.clearSession()
      }
    },
  },
})
