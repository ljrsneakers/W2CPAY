import { describe, expect, it } from 'vitest'

import { chainAssetStatusMeta, dash } from './format'

describe('chainAssetStatusMeta', () => {
  it('映射后端全部 2 种资产状态为中文标签与标签色', () => {
    expect(chainAssetStatusMeta('ACTIVE')).toEqual({ label: '启用', type: 'success' })
    expect(chainAssetStatusMeta('DISABLED')).toEqual({ label: '停用', type: 'info' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(chainAssetStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(chainAssetStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('dash', () => {
  it('空值回退占位符“—”；非空原样返回', () => {
    expect(dash(undefined)).toBe('—')
    expect(dash('')).toBe('—')
    expect(dash('x')).toBe('x')
  })
})
