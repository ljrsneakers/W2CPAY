import { describe, expect, it } from 'vitest'

import { sha256Hex } from './hash'

// 已知向量校验（NIST/FIPS 180-4 标准测试向量），确认 Web Crypto 兜底可用且实现正确。
describe('sha256Hex', () => {
  it('空串 → 标准 SHA-256 摘要', async () => {
    await expect(sha256Hex('')).resolves.toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    )
  })

  it('"abc" → 标准 SHA-256 摘要', async () => {
    await expect(sha256Hex('abc')).resolves.toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
    )
  })

  it('输出恒为 64 位小写十六进制', async () => {
    const hex = await sha256Hex('W2C Crypto Pay')
    expect(hex).toMatch(/^[0-9a-f]{64}$/)
  })
})
