import { fileURLToPath, URL } from 'node:url'

import vue from '@vitejs/plugin-vue'
import { defineConfig } from 'vitest/config'

// 独立的 vitest 配置（不并入 vite.config.ts，避免影响生产构建）。
//   - 用 @vitejs/plugin-vue 编译 .vue 单文件组件；
//   - alias '@' 对齐生产构建与 tsconfig 的 paths；
//   - jsdom 环境提供 DOM，setupFiles 补齐 Web Crypto / ResizeObserver 等浏览器 API。
export default defineConfig({
  plugins: [vue()],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./vitest.setup.ts'],
    include: ['src/**/*.{test,spec}.ts'],
    // 显式从 'vitest' 导入 describe/it/expect/vi，不注入全局，避免污染应用类型。
    globals: false,
  },
})
