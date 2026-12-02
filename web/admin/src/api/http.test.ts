import type { InternalAxiosRequestConfig } from 'axios'
import { describe, expect, it } from 'vitest'

import { buildIdempotencyKey, canonicalBody } from './http'
import { sha256Hex } from './hash'

// 用最小字段构造请求配置（拦截器只读取 method / url / data）。
function config(method: string | undefined, url: string | undefined, data: unknown): InternalAxiosRequestConfig {
  return { method, url, data } as unknown as InternalAxiosRequestConfig
}

describe('canonicalBody', () => {
  it('undefined / null → 空串', () => {
    expect(canonicalBody(undefined)).toBe('')
    expect(canonicalBody(null)).toBe('')
  })

  it('字符串原样透传（step-up 预冻结的 body 不得再次 stringify）', () => {
    expect(canonicalBody('{"frozen":true}')).toBe('{"frozen":true}')
  })

  it('对象走 JSON.stringify', () => {
    expect(canonicalBody({ a: 1, b: 'x' })).toBe('{"a":1,"b":"x"}')
  })
})

describe('buildIdempotencyKey（内容寻址）', () => {
  it('形如 w2c_ + sha256hex(METHOD path\\nbody)，共 68 字符', async () => {
    const key = await buildIdempotencyKey(config('post', '/merchants', { name: 'x' }))
    const expected = `w2c_${await sha256Hex('POST /merchants\n{"name":"x"}')}`
    expect(key).toBe(expected)
    expect(key.startsWith('w2c_')).toBe(true)
    expect(key).toHaveLength(68)
    expect(key).toMatch(/^w2c_[0-9a-f]{64}$/)
  })

  it('确定性：相同 method/path/body → 相同键（天然幂等重放去重）', async () => {
    const a = await buildIdempotencyKey(config('POST', '/x', { v: 1 }))
    const b = await buildIdempotencyKey(config('post', '/x', { v: 1 }))
    expect(a).toBe(b)
  })

  it('body 不同 → 键不同（内容寻址）', async () => {
    const a = await buildIdempotencyKey(config('POST', '/x', { v: 1 }))
    const b = await buildIdempotencyKey(config('POST', '/x', { v: 2 }))
    expect(a).not.toBe(b)
  })

  it('method 缺省回退 POST、url 缺省回退空串', async () => {
    const key = await buildIdempotencyKey(config(undefined, undefined, undefined))
    expect(key).toBe(`w2c_${await sha256Hex('POST \n')}`)
  })

  it('字符串 body 直接参与哈希（不二次 stringify）', async () => {
    const frozen = '{"frozen":true}'
    const key = await buildIdempotencyKey(config('PUT', '/x', frozen))
    expect(key).toBe(`w2c_${await sha256Hex(`PUT /x\n${frozen}`)}`)
  })
})
