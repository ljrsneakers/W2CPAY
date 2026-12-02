import { describe, expect, it } from 'vitest'

import { dash, ratePairStatusMeta } from './format'

describe('ratePairStatusMeta', () => {
  it('映射后端全部 2 种状态为中文标签与标签色', () => {
    expect(ratePairStatusMeta('ACTIVE')).toEqual({ label: '启用', type: 'success' })
    expect(ratePairStatusMeta('DISABLED')).toEqual({ label: '停用', type: 'info' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(ratePairStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(ratePairStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('dash：空值显示破折号，否则原样透传十进制文本', () => {
  it('空值（undefined / null / 空串）显示破折号', () => {
    expect(dash(undefined)).toBe('—')
    expect(dash(null)).toBe('—')
    expect(dash('')).toBe('—')
  })

  it('非空值原样返回（不解析、不做算术）', () => {
    expect(dash('0')).toBe('0')
    expect(dash('1.23456789')).toBe('1.23456789')
    expect(dash('0.000000000000000001')).toBe('0.000000000000000001')
  })
})
