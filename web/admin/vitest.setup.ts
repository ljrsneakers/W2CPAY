import { webcrypto } from 'node:crypto'

// jsdom 环境下的浏览器 API 兜底，供被测代码在测试进程内运行：
//   1) Web Crypto（SubtleCrypto）：hash.ts / http.ts / stepUp.ts 依赖 crypto.subtle.digest，
//      而 jsdom 默认不提供 subtle。用 Node 的 webcrypto 补齐（含 getRandomValues）。
//   2) ResizeObserver / matchMedia：部分 Element Plus 组件在挂载时会引用，
//      jsdom 未实现，提供最小 stub 以避免挂载即崩溃。
if (!globalThis.crypto || typeof globalThis.crypto.subtle === 'undefined') {
  Object.defineProperty(globalThis, 'crypto', {
    value: webcrypto,
    configurable: true,
    writable: true,
  })
}

if (typeof globalThis.ResizeObserver === 'undefined') {
  class ResizeObserverStub {
    observe(): void {}
    unobserve(): void {}
    disconnect(): void {}
  }
  globalThis.ResizeObserver = ResizeObserverStub as unknown as typeof ResizeObserver
}

if (typeof window !== 'undefined' && typeof window.matchMedia === 'undefined') {
  Object.defineProperty(window, 'matchMedia', {
    value: (query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addListener: () => {},
      removeListener: () => {},
      addEventListener: () => {},
      removeEventListener: () => {},
      dispatchEvent: () => false,
    }),
    configurable: true,
    writable: true,
  })
}
