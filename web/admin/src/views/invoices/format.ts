// Invoice 页面共用的展示、格式化与轻量校验工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端发票状态映射为中文标签与标签色。
 * 后端取值见 internal/tenant/admin_invoice_read.go 的 invoiceStatusValues：
 *   PENDING / DETECTED / PARTIAL / CONFIRMING / PAID / OVERPAID /
 *   EXPIRED / CANCELLED / MANUAL_REVIEW / REFUNDED。
 */
export function invoiceStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'PENDING':
      return { label: '待支付', type: 'info' }
    case 'DETECTED':
      return { label: '已探测', type: 'primary' }
    case 'PARTIAL':
      return { label: '部分支付', type: 'warning' }
    case 'CONFIRMING':
      return { label: '确认中', type: 'primary' }
    case 'PAID':
      return { label: '已支付', type: 'success' }
    case 'OVERPAID':
      return { label: '超额支付', type: 'success' }
    case 'EXPIRED':
      return { label: '已过期', type: 'info' }
    case 'CANCELLED':
      return { label: '已取消', type: 'info' }
    case 'MANUAL_REVIEW':
      return { label: '人工复核', type: 'danger' }
    case 'REFUNDED':
      return { label: '已退款', type: 'warning' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 把后端资金结果（funding_outcome）映射为中文标签与标签色。
 * 后端取值：NONE / PARTIAL / EXACT / OVERPAID。
 */
export function fundingOutcomeMeta(outcome: string): { label: string; type: TagType } {
  switch (outcome) {
    case 'NONE':
      return { label: '未收款', type: 'info' }
    case 'PARTIAL':
      return { label: '部分收款', type: 'warning' }
    case 'EXACT':
      return { label: '足额收款', type: 'success' }
    case 'OVERPAID':
      return { label: '超额收款', type: 'success' }
    default:
      return { label: outcome || '未知', type: 'info' }
  }
}

/**
 * 把状态历史的 cause_type 映射为中文标签。
 * 后端取值：CHAIN_EVENT / EXPIRY / ADMIN / REORG / SYSTEM。
 */
export function causeTypeLabel(causeType: string): string {
  switch (causeType) {
    case 'CHAIN_EVENT':
      return '链上事件'
    case 'EXPIRY':
      return '到期'
    case 'ADMIN':
      return '管理员'
    case 'REORG':
      return '链重组'
    case 'SYSTEM':
      return '系统'
    default:
      return causeType || '未知'
  }
}

/**
 * 把状态历史的 actor_type 映射为中文标签。
 * 后端取值：SYSTEM / USER。
 */
export function actorTypeLabel(actorType: string): string {
  switch (actorType) {
    case 'SYSTEM':
      return '系统'
    case 'USER':
      return '用户'
    default:
      return actorType || '未知'
  }
}

/**
 * 展示金额：后端以 numeric::text 原样输出，前端不解析、不做算术，仅原样回显。
 * 缺省或空串回退占位符。可选携带资产单位（如 USDT）拼接展示。
 */
export function formatAmount(value: string | undefined | null, unit?: string): string {
  if (!value) {
    return '—'
  }
  return unit ? `${value} ${unit}` : value
}

/**
 * 轻量校验发票编号形态，镜像后端 validateInvoiceNo（admin_invoice_read.go）：
 * 前缀 inv_，总长度 8..40，字符集 [A-Za-z0-9_-]。
 * 即前缀后再跟 4..36 个合法字符。仅用于即时反馈与深链兜底，后端为最终权威。
 */
const INVOICE_NO_RE = /^inv_[A-Za-z0-9_-]{4,36}$/

export function isLikelyInvoiceNo(value: string): boolean {
  return INVOICE_NO_RE.test(value)
}

// ---------------------------------------------------------------------------
// 发票子资源（金额分配 / 汇率报价）枚举的中文标签与标签色映射。
// 纯追加，不改动上方任何既有导出（InvoiceListView / PaymentIntentListView 依赖之）。
// ---------------------------------------------------------------------------

/**
 * 把支付分配的 match_method 映射为中文标签。
 * 后端取值见 internal/tenant/admin_allocation_read.go 的 validAllocation：
 *   EXACT_AMOUNT / EXCLUSIVE_ADDRESS / MANUAL_VERIFIED。
 */
export function matchMethodLabel(method: string): string {
  switch (method) {
    case 'EXACT_AMOUNT':
      return '精确金额'
    case 'EXCLUSIVE_ADDRESS':
      return '专属地址'
    case 'MANUAL_VERIFIED':
      return '人工核验'
    default:
      return method || '未知'
  }
}

/**
 * 把支付分配状态映射为中文标签与标签色。
 * 后端取值：PROVISIONAL / CONFIRMED / REJECTED / REVOKED。
 */
export function allocationStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'PROVISIONAL':
      return { label: '临时', type: 'warning' }
    case 'CONFIRMED':
      return { label: '已确认', type: 'success' }
    case 'REJECTED':
      return { label: '已拒绝', type: 'danger' }
    case 'REVOKED':
      return { label: '已撤销', type: 'info' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 把分配所关联链上交易的确认状态映射为中文标签与标签色。
 * 后端取值：OBSERVED / CONFIRMING / CONFIRMED / REORGED。
 */
export function confirmationStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'OBSERVED':
      return { label: '已观测', type: 'info' }
    case 'CONFIRMING':
      return { label: '确认中', type: 'primary' }
    case 'CONFIRMED':
      return { label: '已确认', type: 'success' }
    case 'REORGED':
      return { label: '已重组', type: 'danger' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 把分配的终局状态映射为中文标签与标签色。
 * 后端取值：PENDING / SATISFIED / CONFLICT / REVOKED。
 */
export function finalityStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'PENDING':
      return { label: '待定', type: 'info' }
    case 'SATISFIED':
      return { label: '已终局', type: 'success' }
    case 'CONFLICT':
      return { label: '冲突', type: 'danger' }
    case 'REVOKED':
      return { label: '已撤销', type: 'info' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 把汇率报价的取整模式映射为中文标签。
 * 后端取值见 internal/tenant/admin_quote_read.go 的 validInvoiceExchangeRateQuote：
 *   CEILING / HALF_UP / HALF_EVEN。
 */
export function roundingModeLabel(mode: string): string {
  switch (mode) {
    case 'CEILING':
      return '向上取整'
    case 'HALF_UP':
      return '四舍五入'
    case 'HALF_EVEN':
      return '银行家舍入'
    default:
      return mode || '未知'
  }
}
