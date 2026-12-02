import { describe, expect, it } from 'vitest'

import { dash, verificationStatusMeta } from './format'

describe('verificationStatusMeta', () => {
  it('映射后端全部 4 种验证尝试状态为中文标签与标签色', () => {
    expect(verificationStatusMeta('PENDING')).toEqual({ label: '待验证', type: 'primary' })
    expect(verificationStatusMeta('VERIFIED')).toEqual({ label: '已验证', type: 'success' })
    expect(verificationStatusMeta('FAILED')).toEqual({ label: '验证失败', type: 'danger' })
    expect(verificationStatusMeta('CONSUMED')).toEqual({ label: '已消费', type: 'info' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(verificationStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(verificationStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('dash：可空字符串原样回显，空值回退占位符', () => {
  it('非空取证值原样返回（哈希 / IP / 错误码）', () => {
    expect(dash('203.0.113.7')).toBe('203.0.113.7')
    expect(dash('2001:db8::1')).toBe('2001:db8::1')
    expect(dash('a'.repeat(64))).toBe('a'.repeat(64))
    expect(dash('DNS_REBIND_DETECTED')).toBe('DNS_REBIND_DETECTED')
  })

  it('空串或缺省回退占位符“—”', () => {
    expect(dash('')).toBe('—')
    expect(dash(undefined)).toBe('—')
  })
})
