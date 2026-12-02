// Wallet 页面共用的展示、格式化与轻量校验工具。集中在此，避免各视图重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端钱包状态映射为中文标签与标签色。
 * 后端取值（admin_wallet_read.go 的 CHECK 枚举）：ACTIVE / PAUSED / QUARANTINED / DISABLED。
 */
export function walletStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'ACTIVE':
      return { label: '启用中', type: 'success' }
    case 'PAUSED':
      return { label: '已暂停', type: 'warning' }
    case 'QUARANTINED':
      return { label: '已隔离', type: 'danger' }
    case 'DISABLED':
      return { label: '已停用', type: 'info' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 把后端健康状态映射为中文标签与标签色。
 * 后端取值：UNKNOWN / HEALTHY / DEGRADED / UNHEALTHY。
 */
export function healthStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'HEALTHY':
      return { label: '健康', type: 'success' }
    case 'DEGRADED':
      return { label: '降级', type: 'warning' }
    case 'UNHEALTHY':
      return { label: '不健康', type: 'danger' }
    case 'UNKNOWN':
      return { label: '未知', type: 'info' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 把后端归属验证状态映射为中文标签与标签色。
 * 后端取值：PENDING / VERIFIED / EXEMPTED / FAILED。
 */
export function ownershipStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'VERIFIED':
      return { label: '已验证', type: 'success' }
    case 'EXEMPTED':
      return { label: '已豁免', type: 'primary' }
    case 'PENDING':
      return { label: '待验证', type: 'info' }
    case 'FAILED':
      return { label: '验证失败', type: 'danger' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 把后端合规状态映射为中文标签与标签色。
 * 后端取值：CLEAR / BLACKLISTED / UNKNOWN。
 */
export function complianceStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'CLEAR':
      return { label: '合规', type: 'success' }
    case 'BLACKLISTED':
      return { label: '已拉黑', type: 'danger' }
    case 'UNKNOWN':
      return { label: '未知', type: 'info' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 展示金额：后端三金额（daily_limit / minimum_amount / maximum_amount）以
 * numeric::text 原样输出，前端不解析、不做算术，仅原样回显（保精度）。
 * 缺省或空串回退占位符。可选携带资产单位（如 USDT）拼接展示。
 */
export function formatAmount(value: string | undefined | null, unit?: string): string {
  if (!value) {
    return '—'
  }
  return unit ? `${value} ${unit}` : value
}

/**
 * 轻量校验收款地址形态，镜像后端 validateWalletAddress（admin_wallet_read.go）：
 * 长度 1..96，字符集限定为 ASCII 字母与数字（覆盖 TRON base58 与 EVM 十六进制）。
 * 仅用于即时反馈与深链兜底，后端为最终权威。
 */
const WALLET_ADDRESS_RE = /^[A-Za-z0-9]{1,96}$/

export function isLikelyWalletAddress(value: string): boolean {
  return WALLET_ADDRESS_RE.test(value)
}

/**
 * 把后端合规检查类型映射为中文标签与标签色。
 * 后端取值（admin_wallet_compliance_read.go 的 CHECK 枚举，validWalletComplianceCheck）：
 * TETHER_BLACKLIST（USDT 官方黑名单核验）。
 * 合规检查的结果字段（result：CLEAR / BLACKLISTED / UNKNOWN）与钱包合规状态同域，
 * 直接复用既有的 complianceStatusMeta，不再重复定义。
 */
export function walletCheckTypeMeta(checkType: string): { label: string; type: TagType } {
  switch (checkType) {
    case 'TETHER_BLACKLIST':
      return { label: 'USDT 黑名单核验', type: 'warning' }
    default:
      return { label: checkType || '未知', type: 'info' }
  }
}
