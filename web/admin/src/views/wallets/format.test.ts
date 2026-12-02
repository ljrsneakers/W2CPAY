import { describe, expect, it } from 'vitest'

import {
  complianceStatusMeta,
  formatAmount,
  healthStatusMeta,
  isLikelyWalletAddress,
  ownershipStatusMeta,
  walletStatusMeta,
} from './format'

describe('walletStatusMeta', () => {
  it('映射后端 4 种钱包状态为中文标签与标签色', () => {
    expect(walletStatusMeta('ACTIVE')).toEqual({ label: '启用中', type: 'success' })
    expect(walletStatusMeta('PAUSED')).toEqual({ label: '已暂停', type: 'warning' })
    expect(walletStatusMeta('QUARANTINED')).toEqual({ label: '已隔离', type: 'danger' })
    expect(walletStatusMeta('DISABLED')).toEqual({ label: '已停用', type: 'info' })
  })

  it('未知状态原样回显并用 info 标签；空串回退“未知”', () => {
    expect(walletStatusMeta('WHATEVER')).toEqual({ label: 'WHATEVER', type: 'info' })
    expect(walletStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('healthStatusMeta', () => {
  it('映射后端 4 种健康状态为中文标签与标签色', () => {
    expect(healthStatusMeta('HEALTHY')).toEqual({ label: '健康', type: 'success' })
    expect(healthStatusMeta('DEGRADED')).toEqual({ label: '降级', type: 'warning' })
    expect(healthStatusMeta('UNHEALTHY')).toEqual({ label: '不健康', type: 'danger' })
    expect(healthStatusMeta('UNKNOWN')).toEqual({ label: '未知', type: 'info' })
  })

  it('未知取值原样回显；空串回退“未知”', () => {
    expect(healthStatusMeta('X')).toEqual({ label: 'X', type: 'info' })
    expect(healthStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('ownershipStatusMeta', () => {
  it('映射后端 4 种归属验证状态为中文标签与标签色', () => {
    expect(ownershipStatusMeta('VERIFIED')).toEqual({ label: '已验证', type: 'success' })
    expect(ownershipStatusMeta('EXEMPTED')).toEqual({ label: '已豁免', type: 'primary' })
    expect(ownershipStatusMeta('PENDING')).toEqual({ label: '待验证', type: 'info' })
    expect(ownershipStatusMeta('FAILED')).toEqual({ label: '验证失败', type: 'danger' })
  })

  it('未知取值原样回显；空串回退“未知”', () => {
    expect(ownershipStatusMeta('Y')).toEqual({ label: 'Y', type: 'info' })
    expect(ownershipStatusMeta('')).toEqual({ label: '未知', type: 'info' })
  })
})

describe('complianceStatusMeta', () => {
  it('映射后端 3 种合规状态为中文标签与标签色', () => {
    expect(complianceStatusMeta('CLEAR')).toEqual({ label: '合规', type: 'success' })
    expect(complianceStatusMeta('BLACKLISTED')).toEqual({ label: '已拉黑', type: 'danger' })
    expect(complianceStatusMeta('UNKNOWN')).toEqual({ label: '未知', type: 'info' })
  })

  it('未知取值原样回显；空串回退“未知”', () => {
    expect(complianceStatusMeta('Z')).toEqual({ label: 'Z', type: 'info' })
    expect(complianceStatusMeta('')).toEqual({ label: '未知', type: 'info' })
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

describe('isLikelyWalletAddress：镜像后端 validateWalletAddress（长度 1..96，ASCII 字母数字）', () => {
  it('合法地址', () => {
    expect(isLikelyWalletAddress('TXn9d1cA9c8b8f4e2a1B3c4d5e6f7a8b9c0d1e2f3')).toBe(true) // TRON base58 形态
    expect(isLikelyWalletAddress('a')).toBe(true) // 下界长度 1
    expect(isLikelyWalletAddress('A'.repeat(96))).toBe(true) // 上界长度 96
  })

  it('非法地址', () => {
    expect(isLikelyWalletAddress('')).toBe(false) // 空
    expect(isLikelyWalletAddress('A'.repeat(97))).toBe(false) // 超长
    expect(isLikelyWalletAddress('0x1234:abcd')).toBe(false) // 含冒号（非字母数字）
    expect(isLikelyWalletAddress('addr-with-dash')).toBe(false) // 含连字符
    expect(isLikelyWalletAddress('has space')).toBe(false) // 含空格
    expect(isLikelyWalletAddress('汉字地址')).toBe(false) // 含非 ASCII
  })
})
