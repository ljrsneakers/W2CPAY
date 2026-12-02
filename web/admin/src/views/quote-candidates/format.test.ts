import { describe, expect, it } from 'vitest'

import { dash, roundingModeMeta, statusMeta } from './format'

describe('roundingModeMeta', () => {
  it('映射后端全部 3 种舍入模式为中文标签与标签色', () => {
    expect(roundingModeMeta('CEILING')).toEqual({ label: '向上取整', type: 'warning' })
    expect(roundingModeMeta('HALF_UP')).toEqual({ label: '四舍五入', type: 'info' })
    expect(roundingModeMeta('HALF_EVEN')).toEqual({ label: '银行家舍入', type: 'info' })
  })

  it('未知模式原样回显并用 info 标签；空串回退“未知”', () => {
    expect(roundingModeMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(roundingModeMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('statusMeta：报价候选生命周期状态', () => {
  it('映射后端全部 2 种状态为中文标签与标签色', () => {
    expect(statusMeta('ACTIVE')).toEqual({ label: '有效', type: 'success' })
    expect(statusMeta('CONSUMED')).toEqual({ label: '已消费', type: 'info' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(statusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(statusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('dash：十进制文本原样回显，空值回退占位符', () => {
  it('非空值原样返回（不解析、不做算术）', () => {
    expect(dash('1.234500000000000000')).toBe('1.234500000000000000')
    expect(dash('0')).toBe('0')
  })

  it('空串或缺省回退占位符“—”', () => {
    expect(dash('')).toBe('—')
    expect(dash(undefined)).toBe('—')
  })
})
