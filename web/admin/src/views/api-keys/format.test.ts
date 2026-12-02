import { describe, expect, it } from 'vitest'

import {
  apiKeyPermissionLabel,
  apiKeyStatusMeta,
  formatDateTime,
  isApiKeyExpired,
  isLikelyCidr,
  isLikelyKeyId,
  toCanonicalRfc3339,
} from './format'

describe('apiKeyStatusMeta', () => {
  it('ACTIVE / REVOKED 映射为中文标签', () => {
    expect(apiKeyStatusMeta('ACTIVE')).toEqual({ label: '已启用', type: 'success' })
    expect(apiKeyStatusMeta('REVOKED')).toEqual({ label: '已吊销', type: 'danger' })
    expect(apiKeyStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('apiKeyPermissionLabel', () => {
  it('已知权限码翻译为中文，未知码原样回显', () => {
    expect(apiKeyPermissionLabel('payment_intent.create')).toBe('创建支付意图')
    expect(apiKeyPermissionLabel('fulfillment.ack')).toBe('履约确认')
    expect(apiKeyPermissionLabel('custom.perm')).toBe('custom.perm')
  })
})

describe('isApiKeyExpired', () => {
  it('缺省或空 → 未过期', () => {
    expect(isApiKeyExpired(undefined)).toBe(false)
    expect(isApiKeyExpired(null)).toBe(false)
    expect(isApiKeyExpired('')).toBe(false)
  })

  it('过去时间 → 已过期；未来时间 → 未过期', () => {
    expect(isApiKeyExpired('2000-01-01T00:00:00Z')).toBe(true)
    expect(isApiKeyExpired('2999-01-01T00:00:00Z')).toBe(false)
  })
})

describe('formatDateTime', () => {
  it('空值显示占位符，非法值原样返回', () => {
    expect(formatDateTime(undefined)).toBe('—')
    expect(formatDateTime('')).toBe('—')
    expect(formatDateTime('not-a-date')).toBe('not-a-date')
  })
})

describe('toCanonicalRfc3339', () => {
  it('产出秒级精度、以 Z 结尾（丢弃毫秒段）', () => {
    expect(toCanonicalRfc3339(new Date(Date.UTC(2027, 0, 1, 0, 0, 0)))).toBe('2027-01-01T00:00:00Z')
    expect(toCanonicalRfc3339(new Date('2027-01-01T00:00:00.500Z'))).toBe('2027-01-01T00:00:00Z')
  })
})

describe('isLikelyCidr', () => {
  it('合法 IPv4 / IPv6 CIDR', () => {
    expect(isLikelyCidr('10.0.0.0/8')).toBe(true)
    expect(isLikelyCidr('192.168.1.0/24')).toBe(true)
    expect(isLikelyCidr('2001:db8::/32')).toBe(true)
  })

  it('拒绝缺前缀、含空白、越界与多斜杠', () => {
    expect(isLikelyCidr('10.0.0.0')).toBe(false) // 无前缀长度
    expect(isLikelyCidr(' 10.0.0.0/8')).toBe(false) // 含首尾空白
    expect(isLikelyCidr('10.0.0.0/33')).toBe(false) // IPv4 越界
    expect(isLikelyCidr('2001:db8::/129')).toBe(false) // IPv6 越界
    expect(isLikelyCidr('10.0.0.0/8/9')).toBe(false) // 多斜杠
    expect(isLikelyCidr('notip/8')).toBe(false) // 非 IP
  })
})

describe('isLikelyKeyId', () => {
  it('w2c_pk_live_ + 32 位 base32', () => {
    expect(isLikelyKeyId(`w2c_pk_live_${'a'.repeat(32)}`)).toBe(true)
    expect(isLikelyKeyId(`w2c_pk_live_${'a'.repeat(31)}`)).toBe(false)
    expect(isLikelyKeyId(`w2c_sk_live_${'a'.repeat(32)}`)).toBe(false) // 私钥前缀不接受
    expect(isLikelyKeyId('')).toBe(false)
  })
})
