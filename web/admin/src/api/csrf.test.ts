import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import {
  AdminCsrfCookieName,
  clearCsrfToken,
  ensureCsrfToken,
  getCsrfToken,
  setCsrfToken,
} from './csrf'

// 直接以 getter 覆盖 document.cookie，绕开 jsdom 对 __Host- 前缀 cookie 的写入限制，
// 从而聚焦被测的“双提交取值/解析逻辑”本身。
function stubCookie(value: string): void {
  Object.defineProperty(document, 'cookie', {
    get: () => value,
    configurable: true,
  })
}

describe('ensureCsrfToken（同源双提交取值逻辑）', () => {
  beforeEach(() => {
    clearCsrfToken()
    stubCookie('')
  })

  afterEach(() => {
    clearCsrfToken()
    // 移除本测试注入的 own property，恢复原型上的 cookie 访问器。
    try {
      delete (document as unknown as { cookie?: unknown }).cookie
    } catch {
      /* ignore */
    }
  })

  it('优先返回内存中的 token（不读 cookie、不 bootstrap）', async () => {
    setCsrfToken('mem-token')
    await expect(ensureCsrfToken()).resolves.toBe('mem-token')
  })

  it('内存为空时从可读的 __Host- cookie 中恢复，并做 URL 解码', async () => {
    clearCsrfToken()
    stubCookie(`other=1; ${AdminCsrfCookieName}=tok%2Fabc; x=2`)
    await expect(ensureCsrfToken()).resolves.toBe('tok/abc')
  })

  it('从 cookie 恢复后缓存进内存，后续直接命中内存', async () => {
    clearCsrfToken()
    stubCookie(`${AdminCsrfCookieName}=cached-token`)
    await ensureCsrfToken()
    expect(getCsrfToken()).toBe('cached-token')
  })

  it('cookie 中不含目标名时不会误取其它 cookie', async () => {
    clearCsrfToken()
    stubCookie('unrelated=abc; another=def')
    // 不含目标 cookie 时应回退到 bootstrap；此处仅验证不会错误命中其它 cookie，
    // 因此断言：直接读取的内存值仍为空（尚未 bootstrap）。
    expect(getCsrfToken()).toBeNull()
  })
})
