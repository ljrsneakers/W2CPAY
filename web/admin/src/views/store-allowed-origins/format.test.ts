import { describe, expect, it } from 'vitest'

import { dash, originStatusMeta } from './format'

describe('originStatusMeta', () => {
  it('映射后端全部 3 种来源状态为中文标签与标签色', () => {
    expect(originStatusMeta('PENDING')).toEqual({ label: '待验证', type: 'warning' })
    expect(originStatusMeta('ACTIVE')).toEqual({ label: '已启用', type: 'success' })
    expect(originStatusMeta('DISABLED')).toEqual({ label: '已停用', type: 'info' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(originStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(originStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('dash', () => {
  it('缺省 / 空值显示破折号；有值原样返回', () => {
    expect(dash(undefined)).toBe('—')
    expect(dash('')).toBe('—')
    expect(dash('x')).toBe('x')
  })
})
