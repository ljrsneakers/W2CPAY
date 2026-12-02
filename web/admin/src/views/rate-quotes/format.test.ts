import { describe, expect, it } from 'vitest'

import { consumedMeta, dash, roundingModeMeta } from './format'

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

describe('consumedMeta：以 consumed_at 是否存在判定消费状态', () => {
  it('有消费时间 → 已消费 / info', () => {
    expect(consumedMeta('2026-09-15T08:00:00Z')).toEqual({ label: '已消费', type: 'info' })
  })

  it('缺省消费时间 → 未消费 / success', () => {
    expect(consumedMeta(undefined)).toEqual({ label: '未消费', type: 'success' })
    expect(consumedMeta('')).toEqual({ label: '未消费', type: 'success' })
  })
})

describe('dash：十进制文本原样回显，空值回退占位符', () => {
  it('非空值原样返回', () => {
    expect(dash('1.234500')).toBe('1.234500')
    expect(dash('0')).toBe('0')
  })

  it('空串或缺省回退占位符“—”', () => {
    expect(dash('')).toBe('—')
    expect(dash(undefined)).toBe('—')
  })
})
