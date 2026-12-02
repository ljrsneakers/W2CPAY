import { describe, expect, it } from 'vitest'

import { dash, formatHttpStatus, sourceStatusMeta } from './format'

describe('sourceStatusMeta', () => {
  it('映射后端全部 7 种来源运行时状态为中文标签与标签色', () => {
    expect(sourceStatusMeta('READY')).toEqual({ label: '就绪', type: 'success' })
    expect(sourceStatusMeta('HEALTHY')).toEqual({ label: '健康', type: 'success' })
    expect(sourceStatusMeta('DEGRADED')).toEqual({ label: '降级', type: 'warning' })
    expect(sourceStatusMeta('CIRCUIT_OPEN')).toEqual({ label: '熔断', type: 'danger' })
    expect(sourceStatusMeta('PROBING')).toEqual({ label: '探测中', type: 'primary' })
    expect(sourceStatusMeta('DISABLED')).toEqual({ label: '已禁用', type: 'info' })
    expect(sourceStatusMeta('STALE_CONFIG')).toEqual({ label: '配置过期', type: 'warning' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(sourceStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(sourceStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('dash', () => {
  it('空值回退占位符“—”；非空原样返回', () => {
    expect(dash(undefined)).toBe('—')
    expect(dash('')).toBe('—')
    expect(dash('x')).toBe('x')
  })
})

describe('formatHttpStatus', () => {
  it('0 表示无，回退占位符“—”；非 0 原样转字符串', () => {
    expect(formatHttpStatus(0)).toBe('—')
    expect(formatHttpStatus(200)).toBe('200')
    expect(formatHttpStatus(503)).toBe('503')
  })
})
