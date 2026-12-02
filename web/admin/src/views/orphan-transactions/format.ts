// 孤儿链上交易台账页面共用的展示、格式化与轻量工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 交易状态映射（ck_blockchain_transactions_status 背书）：SUCCESS | FAILED。
 * SUCCESS 为成功（success）；FAILED 为失败（danger）。未知值原样回显、info 标签。
 */
export function transactionStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'SUCCESS':
      return { label: '成功', type: 'success' }
    case 'FAILED':
      return { label: '失败', type: 'danger' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 确认状态映射（ck_blockchain_transactions_status 背书）：
 *   OBSERVED | CONFIRMING | CONFIRMED | REORGED。
 * CONFIRMED 为成功（success）；REORGED（重组）为危险（danger）。
 */
export function confirmationStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'OBSERVED':
      return { label: '已观测', type: 'info' }
    case 'CONFIRMING':
      return { label: '确认中', type: 'warning' }
    case 'CONFIRMED':
      return { label: '已确认', type: 'success' }
    case 'REORGED':
      return { label: '已重组', type: 'danger' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 终局状态映射（ck_blockchain_transactions_status 背书）：
 *   PENDING | SATISFIED | CONFLICT | REVOKED。
 * SATISFIED 为达成终局（success）；CONFLICT / REVOKED 为危险（danger）。
 */
export function finalityStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'PENDING':
      return { label: '待终局', type: 'info' }
    case 'SATISFIED':
      return { label: '已终局', type: 'success' }
    case 'CONFLICT':
      return { label: '冲突', type: 'danger' }
    case 'REVOKED':
      return { label: '已撤销', type: 'danger' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 中截断长十六进制标识（txid / block_hash / 地址）用于表格窄列展示：保留首尾各若干字符，
 * 中间以省略号折叠。完整值仍经 tooltip 展示，不丢信息。绝不对其做任何数值转换。
 * 空值回退占位符“—”。
 */
export function truncateMiddle(value: string | undefined | null, head = 10, tail = 8): string {
  if (!value) {
    return '—'
  }
  if (value.length <= head + tail + 1) {
    return value
  }
  return `${value.slice(0, head)}…${value.slice(value.length - tail)}`
}

/**
 * 展示可空字符串字段：原样回显，缺省或空串回退占位符。绝不做 Number() 或算术转换。
 */
export function dash(v?: string): string {
  return v || '—'
}
