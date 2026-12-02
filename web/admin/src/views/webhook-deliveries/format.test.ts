import { describe, expect, it } from 'vitest'

import { dash, dashNumber, deliveryStatusMeta } from './format'

describe('deliveryStatusMeta', () => {
  it('映射后端全部 6 种投递状态为中文标签与标签色', () => {
    expect(deliveryStatusMeta('PENDING')).toEqual({ label: '待投递', type: 'info' })
    expect(deliveryStatusMeta('PROCESSING')).toEqual({ label: '投递中', type: 'primary' })
    expect(deliveryStatusMeta('RETRYING')).toEqual({ label: '重试中', type: 'warning' })
    expect(deliveryStatusMeta('DELIVERED')).toEqual({ label: '已送达', type: 'success' })
    expect(deliveryStatusMeta('DEAD_LETTER')).toEqual({ label: '死信', type: 'danger' })
    expect(deliveryStatusMeta('DISABLED')).toEqual({ label: '已停用', type: 'info' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(deliveryStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(deliveryStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('dash：可空字符串原样回显，空值回退占位符', () => {
  it('非空值原样返回', () => {
    expect(dash('TIMEOUT')).toBe('TIMEOUT')
    expect(dash('invoice.paid')).toBe('invoice.paid')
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
