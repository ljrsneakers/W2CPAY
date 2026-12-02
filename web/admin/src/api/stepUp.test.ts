import { beforeEach, describe, expect, it, vi } from 'vitest'

import { withStepUp } from './stepUp'
import { sha256Hex } from './hash'

// 只 mock http（apiClient），保留真实的 sha256Hex，从而能验证
// “request_body_sha256 与实际发送字节逐字节一致”这一核心安全不变量。
vi.mock('./http', () => ({
  apiClient: {
    post: vi.fn(),
    request: vi.fn(),
  },
}))

// 导入被 mock 的 apiClient 以读取/设置其调用行为。
import { apiClient } from './http'

const mockedPost = apiClient.post as unknown as ReturnType<typeof vi.fn>
const mockedRequest = apiClient.request as unknown as ReturnType<typeof vi.fn>

describe('withStepUp（挑战 → 验证 → 重放）', () => {
  beforeEach(() => {
    mockedPost.mockReset()
    mockedRequest.mockReset()
    // 第 1 次 post = 创建挑战；第 2 次 post = 验证挑战。
    mockedPost
      .mockResolvedValueOnce({ data: { challenge_token: 'ch-tok', expires_at: '2099-01-01T00:00:00Z' } })
      .mockResolvedValueOnce({ data: { proof_token: 'proof-tok', expires_at: '2099-01-01T00:00:00Z' } })
    // 重放：返回信封，withStepUp 解包 data.data。
    mockedRequest.mockResolvedValue({ data: { success: true, data: { ok: true } } })
  })

  it('body 只冻结一次，且哈希与实际发送字节逐字节一致', async () => {
    const body = { name: 'shop', markup_bps: 100, nested: { a: [1, 2, 3] } }
    const promptForCode = vi.fn().mockResolvedValue('123456')

    const result = await withStepUp<typeof body, { ok: boolean }>({
      action: 'store.create',
      resourceType: 'MERCHANT',
      resourceRef: 'm_abc',
      url: '/merchants/m_abc/stores',
      method: 'POST',
      body,
      promptForCode,
    })

    // 1) 解包信封后的数据正确返回。
    expect(result).toEqual({ ok: true })

    // 2) 挑战体：4 字段，request_body_sha256 = sha256(JSON.stringify(body))。
    const [challengeUrl, challengeBody] = mockedPost.mock.calls[0]
    expect(challengeUrl).toBe('/auth/step-up-challenges')
    expect(challengeBody).toMatchObject({
      action: 'store.create',
      resource_type: 'MERCHANT',
      resource_ref: 'm_abc',
    })
    const frozen = JSON.stringify(body)
    expect(challengeBody.request_body_sha256).toBe(await sha256Hex(frozen))

    // 3) 验证调用：challenge_token + code。
    const [verifyUrl, verifyBody] = mockedPost.mock.calls[1]
    expect(verifyUrl).toBe('/auth/step-up-challenges/verify')
    expect(verifyBody).toEqual({ challenge_token: 'ch-tok', code: '123456' })

    // 4) 重放：data 为字符串且逐字节等于被哈希的冻结体；携带 proof 头与正确方法。
    const replayConfig = mockedRequest.mock.calls[0][0]
    expect(typeof replayConfig.data).toBe('string')
    expect(replayConfig.data).toBe(frozen)
    expect(await sha256Hex(replayConfig.data)).toBe(challengeBody.request_body_sha256)
    expect(replayConfig.method).toBe('POST')
    expect(replayConfig.stepUpProof).toBe('proof-tok')

    // 5) 向操作员索取验证码时携带挑战响应。
    expect(promptForCode).toHaveBeenCalledWith({ challenge_token: 'ch-tok', expires_at: '2099-01-01T00:00:00Z' })
  })

  it('method 缺省回退 POST', async () => {
    const promptForCode = vi.fn().mockResolvedValue('000000')
    await withStepUp({
      action: 'merchant.create',
      resourceType: 'MERCHANT_COLLECTION',
      resourceRef: 'merchant_collection',
      url: '/merchants',
      body: { name: 'm' },
      promptForCode,
    })
    expect(mockedRequest.mock.calls[0][0].method).toBe('POST')
  })
})
