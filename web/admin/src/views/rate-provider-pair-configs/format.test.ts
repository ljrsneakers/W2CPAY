import { describe, expect, it } from 'vitest'

import { dash, pairConfigStatusMeta } from './format'

describe('pairConfigStatusMeta', () => {
  it('映射后端全部 2 种配对配置状态为中文标签与标签色', () => {
    expect(pairConfigStatusMeta('ACTIVE')).toEqual({ label: '启用', type: 'success' })
    expect(pairConfigStatusMeta('DISABLED')).toEqual({ label: '停用', type: 'info' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(pairConfigStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(pairConfigStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('dash', () => {
  it('空值回退占位符“—”；非空原样返回', () => {
    expect(dash(undefined)).toBe('—')
    expect(dash('')).toBe('—')
    expect(dash('x')).toBe('x')
  })
})
