import { describe, expect, it } from 'vitest'

import {
  confirmationStatusMeta,
  dash,
  finalityStatusMeta,
  transactionStatusMeta,
  truncateMiddle,
} from './format'

describe('transactionStatusMeta', () => {
  it('映射 SUCCESS / FAILED 为中文标签与标签色', () => {
    expect(transactionStatusMeta('SUCCESS')).toEqual({ label: '成功', type: 'success' })
    expect(transactionStatusMeta('FAILED')).toEqual({ label: '失败', type: 'danger' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(transactionStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(transactionStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('confirmationStatusMeta', () => {
  it('映射后端 4 种确认状态为中文标签与标签色', () => {
    expect(confirmationStatusMeta('OBSERVED')).toEqual({ label: '已观测', type: 'info' })
    expect(confirmationStatusMeta('CONFIRMING')).toEqual({ label: '确认中', type: 'warning' })
    expect(confirmationStatusMeta('CONFIRMED')).toEqual({ label: '已确认', type: 'success' })
    expect(confirmationStatusMeta('REORGED')).toEqual({ label: '已重组', type: 'danger' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(confirmationStatusMeta('X')).toEqual({ label: 'X', type: 'info' })
    expect(confirmationStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('finalityStatusMeta', () => {
  it('映射后端 4 种终局状态为中文标签与标签色', () => {
    expect(finalityStatusMeta('PENDING')).toEqual({ label: '待终局', type: 'info' })
    expect(finalityStatusMeta('SATISFIED')).toEqual({ label: '已终局', type: 'success' })
    expect(finalityStatusMeta('CONFLICT')).toEqual({ label: '冲突', type: 'danger' })
    expect(finalityStatusMeta('REVOKED')).toEqual({ label: '已撤销', type: 'danger' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(finalityStatusMeta('Z')).toEqual({ label: 'Z', type: 'info' })
    expect(finalityStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('truncateMiddle：长 hex 标识中截断，短值 / 空值原样', () => {
  it('超长值保留首尾并折叠中间', () => {
    const txid = '0a1b2c3d4e5f60718293a4b5c6d7e8f900112233445566778899aabbccddeeff'
    expect(truncateMiddle(txid)).toBe('0a1b2c3d4e…ccddeeff')
  })

  it('短于阈值的值原样返回', () => {
    expect(truncateMiddle('TRON')).toBe('TRON')
    expect(truncateMiddle('abcdef')).toBe('abcdef')
  })

  it('空值 / 缺省回退占位符“—”', () => {
    expect(truncateMiddle('')).toBe('—')
    expect(truncateMiddle(undefined)).toBe('—')
    expect(truncateMiddle(null)).toBe('—')
  })

  it('自定义首尾长度', () => {
    expect(truncateMiddle('0123456789abcdef', 4, 4)).toBe('0123…cdef')
  })
})

describe('dash：可空字符串原样回显，空值回退占位符', () => {
  it('非空值原样返回', () => {
    expect(dash('TRON')).toBe('TRON')
  })

  it('空串或缺省回退占位符“—”', () => {
    expect(dash('')).toBe('—')
    expect(dash(undefined)).toBe('—')
  })
})
