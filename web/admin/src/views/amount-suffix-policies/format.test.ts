import { describe, expect, it } from 'vitest'

import { dash, suffixPolicyStatusMeta } from './format'

describe('suffixPolicyStatusMeta', () => {
  it('映射后端全部 2 种策略状态为中文标签与标签色', () => {
    expect(suffixPolicyStatusMeta('ACTIVE')).toEqual({ label: '启用', type: 'success' })
    expect(suffixPolicyStatusMeta('DISABLED')).toEqual({ label: '停用', type: 'info' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(suffixPolicyStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(suffixPolicyStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('dash：原子级十进制文本原样回显，空值回退占位符', () => {
  it('非空值原样返回；"0" 与高精度原子值均逐字保留', () => {
    expect(dash('0')).toBe('0')
    expect(dash('1000000')).toBe('1000000')
    expect(dash('0.000000000000000001')).toBe('0.000000000000000001')
  })

  it('空串或缺省回退占位符“—”', () => {
    expect(dash('')).toBe('—')
    expect(dash(undefined)).toBe('—')
  })
})
