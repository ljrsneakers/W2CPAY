import { describe, expect, it } from 'vitest'

import { dash, ingestionOriginMeta, sourceKindMeta, statusMeta } from './format'

describe('sourceKindMeta：来源种类映射为中文标签与标签色', () => {
  it('映射后端 2 种来源种类', () => {
    expect(sourceKindMeta('MARKET')).toEqual({ label: '市场汇率', type: 'primary' })
    expect(sourceKindMeta('MANUAL_FIXED')).toEqual({ label: '人工固定', type: 'warning' })
  })

  it('未知种类原样回显并用 info 标签；空串回退“未知”', () => {
    expect(sourceKindMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(sourceKindMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('statusMeta：观测生命周期状态映射为中文标签与标签色', () => {
  it('映射后端 2 种状态', () => {
    expect(statusMeta('ACTIVE')).toEqual({ label: '生效中', type: 'success' })
    expect(statusMeta('REVOKED')).toEqual({ label: '已撤销', type: 'info' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(statusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(statusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('ingestionOriginMeta：采集来源映射为中文标签与标签色', () => {
  it('映射后端 2 种采集来源', () => {
    expect(ingestionOriginMeta('LEGACY')).toEqual({ label: '历史遗留', type: 'info' })
    expect(ingestionOriginMeta('REGISTERED_PROVIDER')).toEqual({
      label: '注册来源',
      type: 'success',
    })
  })

  it('未知来源原样回显并用 info 标签；空串回退“未知”', () => {
    expect(ingestionOriginMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(ingestionOriginMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('dash：十进制文本原样回显，空值回退占位符', () => {
  it('非空值原样返回（含高精度十进制文本，绝不做数值转换）', () => {
    expect(dash('1.234500000000000000')).toBe('1.234500000000000000')
    expect(dash('0')).toBe('0')
  })

  it('空串或缺省回退占位符“—”', () => {
    expect(dash('')).toBe('—')
    expect(dash(undefined)).toBe('—')
  })
})
