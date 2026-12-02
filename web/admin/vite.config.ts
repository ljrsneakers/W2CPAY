import { fileURLToPath, URL } from 'node:url'

import vue from '@vitejs/plugin-vue'
import { defineConfig, loadEnv } from 'vite'

// The Admin app is deployed same-origin under /admin/ with the Admin API under
// /api/admin/v1/ on the same host (credentialed cross-origin CORS is not
// supported by the backend). `base` therefore must be '/admin/'.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')

  // Where the local Admin API listens (see W2CPAY_HTTP_ADDR, default :8080).
  const proxyTarget = env.VITE_API_PROXY_TARGET || 'http://localhost:8080'

  // The backend enforces an EXACT HTTPS Origin allowlist on every
  // state-changing Admin request (login / mfa / refresh / logout / step-up /
  // tenant writes). In dev the browser would otherwise send the Vite dev-server
  // origin (http://localhost:5173), which is HTTP and not in the allowlist, so
  // the backend rejects it. We rewrite the forwarded Origin to the HTTPS origin
  // the backend allowlists so CSRF/Origin checks pass locally. This must match
  // one of the backend's configured W2CPAY_ADMIN_AUTH allowed origins.
  const adminOrigin = env.VITE_ADMIN_ORIGIN || 'https://admin.localhost'

  return {
    base: '/admin/',
    plugins: [vue()],
    resolve: {
      alias: {
        '@': fileURLToPath(new URL('./src', import.meta.url)),
      },
    },
    server: {
      port: 5173,
      strictPort: false,
      proxy: {
        '/api/admin/v1': {
          target: proxyTarget,
          changeOrigin: true,
          secure: false,
          configure: (proxy) => {
            proxy.on('proxyReq', (proxyReq) => {
              // Present the backend-allowlisted Origin; the browser-set
              // Sec-Fetch-Site: same-origin header (required by /auth/csrf) is
              // forwarded unchanged because the request is same-origin to Vite.
              proxyReq.setHeader('origin', adminOrigin)
            })
          },
        },
      },
    },
    build: {
      outDir: 'dist',
      sourcemap: false,
      // No third-party external resources are bundled from CDNs; everything is
      // self-hosted to keep parity with the checkout CSP / no-store principles.
      target: 'es2020',
    },
  }
})
