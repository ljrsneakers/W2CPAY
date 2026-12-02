import { describe, expect, it } from 'vitest'

import { dash, providerTypeMeta, rateSourceStatusMeta } from './format'

describe('rateSourceStatusMeta', () => {
  it('映射后端全部 3 种状态为中文标签与标签色', () => {
    expect(rateSourceStatusMeta('ACTIVE')).toEqual({ label: '启用', type: 'success' })
    expect(rateSourceStatusMeta('DISABLED')).toEqual({ label: '停用', type: 'info' })
    expect(rateSourceStatusMeta('QUARANTINED')).toEqual({ label: '隔离', type: 'danger' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(rateSourceStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(rateSourceStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('providerTypeMeta', () => {
  it('映射后端全部 2 种类型为中文标签与标签色', () => {
    expect(providerTypeMeta('MARKET_API')).toEqual({ label: '市场行情', type: 'primary' })
    expect(providerTypeMeta('MANUAL_FIXED')).toEqual({ label: '手工固定', type: 'info' })
  })

  it('未知类型原样回显并用 info 标签；空串回退“未知”', () => {
    expect(providerTypeMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(providerTypeMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('dash：空值显示破折号，否则原样透传', () => {
  it('空值（undefined / null / 空串）显示破折号', () => {
    expect(dash(undefined)).toBe('—')
    expect(dash(null)).toBe('—')
    expect(dash('')).toBe('—')
  })

  it('非空值原样返回', () => {
    expect(dash('QUOTA_EXCEEDED')).toBe('QUOTA_EXCEEDED')
    expect(dash('MANUAL_QUARANTINE')).toBe('MANUAL_QUARANTINE')
  })
})
