import { describe, expect, it } from 'vitest'

import {
  actorTypeLabel,
  causeTypeLabel,
  formatAmount,
  fundingOutcomeMeta,
  invoiceStatusMeta,
  isLikelyInvoiceNo,
} from './format'

describe('invoiceStatusMeta', () => {
  it('映射后端全部 10 种发票状态为中文标签与标签色', () => {
    expect(invoiceStatusMeta('PENDING')).toEqual({ label: '待支付', type: 'info' })
    expect(invoiceStatusMeta('DETECTED')).toEqual({ label: '已探测', type: 'primary' })
    expect(invoiceStatusMeta('PARTIAL')).toEqual({ label: '部分支付', type: 'warning' })
    expect(invoiceStatusMeta('CONFIRMING')).toEqual({ label: '确认中', type: 'primary' })
    expect(invoiceStatusMeta('PAID')).toEqual({ label: '已支付', type: 'success' })
    expect(invoiceStatusMeta('OVERPAID')).toEqual({ label: '超额支付', type: 'success' })
    expect(invoiceStatusMeta('EXPIRED')).toEqual({ label: '已过期', type: 'info' })
    expect(invoiceStatusMeta('CANCELLED')).toEqual({ label: '已取消', type: 'info' })
    expect(invoiceStatusMeta('MANUAL_REVIEW')).toEqual({ label: '人工复核', type: 'danger' })
    expect(invoiceStatusMeta('REFUNDED')).toEqual({ label: '已退款', type: 'warning' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(invoiceStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(invoiceStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('fundingOutcomeMeta', () => {
  it('映射后端 4 种资金结果为中文标签与标签色', () => {
    expect(fundingOutcomeMeta('NONE')).toEqual({ label: '未收款', type: 'info' })
    expect(fundingOutcomeMeta('PARTIAL')).toEqual({ label: '部分收款', type: 'warning' })
    expect(fundingOutcomeMeta('EXACT')).toEqual({ label: '足额收款', type: 'success' })
    expect(fundingOutcomeMeta('OVERPAID')).toEqual({ label: '超额收款', type: 'success' })
  })

  it('未知结果原样回显并用 info 标签；空串回退“未知”', () => {
    expect(fundingOutcomeMeta('X')).toEqual({ label: 'X', type: 'info' })
    expect(fundingOutcomeMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('causeTypeLabel / actorTypeLabel', () => {
  it('causeTypeLabel 映射后端 5 种迁移诱因', () => {
    expect(causeTypeLabel('CHAIN_EVENT')).toBe('链上事件')
    expect(causeTypeLabel('EXPIRY')).toBe('到期')
    expect(causeTypeLabel('ADMIN')).toBe('管理员')
    expect(causeTypeLabel('REORG')).toBe('链重组')
    expect(causeTypeLabel('SYSTEM')).toBe('系统')
    expect(causeTypeLabel('OTHER')).toBe('OTHER')
    expect(causeTypeLabel('')).toBe('未知')
  })

  it('actorTypeLabel 映射后端 2 种执行者', () => {
    expect(actorTypeLabel('SYSTEM')).toBe('系统')
    expect(actorTypeLabel('USER')).toBe('用户')
    expect(actorTypeLabel('BOT')).toBe('BOT')
    expect(actorTypeLabel('')).toBe('未知')
  })
})

describe('formatAmount', () => {
  it('原样回显金额文本，不解析、不做算术（保精度）', () => {
    // 刻意使用超出 JS 安全整数范围的高精度小数，验证原样透传不丢精度。
    expect(formatAmount('12.345678')).toBe('12.345678')
    expect(formatAmount('90071992547409910.000001')).toBe('90071992547409910.000001')
  })

  it('可选携带资产单位；缺省或空串回退占位符', () => {
    expect(formatAmount('12.34', 'USDT')).toBe('12.34 USDT')
    expect(formatAmount('')).toBe('—')
    expect(formatAmount(undefined)).toBe('—')
    expect(formatAmount(null)).toBe('—')
  })
})

describe('isLikelyInvoiceNo：镜像后端 validateInvoiceNo（inv_ 前缀，总长 8..40）', () => {
  it('合法编号', () => {
    expect(isLikelyInvoiceNo('inv_abcd')).toBe(true) // 总长 8（下界）
    expect(isLikelyInvoiceNo(`inv_${'a'.repeat(36)}`)).toBe(true) // 总长 40（上界）
    expect(isLikelyInvoiceNo('inv_A1b2-c3_d')).toBe(true) // 含大小写、数字、下划线、连字符
  })

  it('非法编号', () => {
    expect(isLikelyInvoiceNo('inv_abc')).toBe(false) // 总长 7，太短
    expect(isLikelyInvoiceNo(`inv_${'a'.repeat(37)}`)).toBe(false) // 总长 41，太长
    expect(isLikelyInvoiceNo('INV_abcd')).toBe(false) // 前缀错误（大小写敏感）
    expect(isLikelyInvoiceNo('inv_abc$')).toBe(false) // 含非法字符
    expect(isLikelyInvoiceNo('m_abcdef')).toBe(false) // 前缀错误
    expect(isLikelyInvoiceNo('')).toBe(false)
  })
})
