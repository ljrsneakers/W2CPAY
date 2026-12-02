/// <reference types="vite/client" />

declare module '*.vue' {
  import type { DefineComponent } from 'vue'
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const component: DefineComponent<Record<string, unknown>, Record<string, unknown>, any>
  export default component
}

interface ImportMetaEnv {
  /** Local Admin API base the dev proxy forwards /api/admin/v1 to. */
  readonly VITE_API_PROXY_TARGET?: string
  /** HTTPS origin the backend allowlists; forwarded as Origin in dev. */
  readonly VITE_ADMIN_ORIGIN?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
