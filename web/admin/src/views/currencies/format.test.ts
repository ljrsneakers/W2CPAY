import { describe, expect, it } from 'vitest'

import { currencyKindMeta, currencyStatusMeta, dash } from './format'

describe('currencyKindMeta', () => {
  it('映射后端全部 2 种币种类别为中文标签与标签色', () => {
    expect(currencyKindMeta('FIAT')).toEqual({ label: '法币', type: 'info' })
    expect(currencyKindMeta('CRYPTO')).toEqual({ label: '加密货币', type: 'primary' })
  })

  it('未知类别原样回显并用 info 标签；空串回退“未知”', () => {
    expect(currencyKindMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(currencyKindMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('currencyStatusMeta', () => {
  it('映射后端全部 2 种币种状态为中文标签与标签色', () => {
    expect(currencyStatusMeta('ACTIVE')).toEqual({ label: '启用', type: 'success' })
    expect(currencyStatusMeta('DISABLED')).toEqual({ label: '停用', type: 'info' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(currencyStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(currencyStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('dash', () => {
  it('空值回退占位符“—”；非空原样返回', () => {
    expect(dash(undefined)).toBe('—')
    expect(dash('')).toBe('—')
    expect(dash('x')).toBe('x')
  })
})
