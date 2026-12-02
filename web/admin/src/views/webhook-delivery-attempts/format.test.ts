import { describe, expect, it } from 'vitest'

import { dash, dashNumber, outcomeMeta } from './format'

describe('outcomeMeta', () => {
  it('映射后端全部 5 种尝试结局为中文标签与标签色', () => {
    expect(outcomeMeta('IN_PROGRESS')).toEqual({ label: '进行中', type: 'primary' })
    expect(outcomeMeta('SUCCEEDED')).toEqual({ label: '成功', type: 'success' })
    expect(outcomeMeta('RETRYABLE_FAILURE')).toEqual({ label: '可重试失败', type: 'warning' })
    expect(outcomeMeta('TERMINAL_FAILURE')).toEqual({ label: '终态失败', type: 'danger' })
    expect(outcomeMeta('LEASE_EXPIRED')).toEqual({ label: '租约过期', type: 'info' })
  })

  it('未知结局原样回显并用 info 标签；空串回退“未知”', () => {
    expect(outcomeMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(outcomeMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('dash：可空字符串原样回显，空值回退占位符', () => {
  it('非空取证值原样返回（IP / 哈希 / 错误码）', () => {
    expect(dash('203.0.113.7')).toBe('203.0.113.7')
    expect(dash('2001:db8::1')).toBe('2001:db8::1')
    expect(dash('a'.repeat(64))).toBe('a'.repeat(64))
    expect(dash('TIMEOUT')).toBe('TIMEOUT')
  })

  it('空串或缺省回退占位符“—”', () => {
    expect(dash('')).toBe('—')
    expect(dash(undefined)).toBe('—')
  })
})

describe('dashNumber：可空整型原样回显，缺省回退占位符', () => {
  it('有值（含 0）原样回显为字符串', () => {
    expect(dashNumber(200)).toBe('200')
    expect(dashNumber(0)).toBe('0')
    expect(dashNumber(503)).toBe('503')
  })

  it('缺省（undefined / null）回退占位符“—”', () => {
    expect(dashNumber(undefined)).toBe('—')
    expect(dashNumber(null)).toBe('—')
  })
})
