// webhook 投递尝试台账页面共用的展示、格式化与轻量工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端尝试结局映射为中文标签与标签色。
 * 后端取值（ck_webhook_attempt_outcome 背书，与 completion 状态机一致）：
 *   IN_PROGRESS / SUCCEEDED / RETRYABLE_FAILURE / TERMINAL_FAILURE / LEASE_EXPIRED。
 * SUCCEEDED 为成功终态（success）；TERMINAL_FAILURE 为不可重试失败终态（danger）；
 * RETRYABLE_FAILURE 尚可重试（warning）；LEASE_EXPIRED 为租约过期终态（info）。
 * 未知值原样回显（空串回退“未知”），统一用 info 标签。
 */
export function outcomeMeta(outcome: string): { label: string; type: TagType } {
  switch (outcome) {
    case 'IN_PROGRESS':
      return { label: '进行中', type: 'primary' }
    case 'SUCCEEDED':
      return { label: '成功', type: 'success' }
    case 'RETRYABLE_FAILURE':
      return { label: '可重试失败', type: 'warning' }
    case 'TERMINAL_FAILURE':
      return { label: '终态失败', type: 'danger' }
    case 'LEASE_EXPIRED':
      return { label: '租约过期', type: 'info' }
    default:
      return { label: outcome || '未知', type: 'info' }
  }
}

/**
 * 展示可空字符串字段（如 resolved_ip / remote_ip / response_body_sha256 / error_code）：
 * 原样回显，缺省或空串回退占位符。这些是取证值（IP / 哈希 / 错误码），
 * 绝不对其做 Number() 或任何算术转换。
 */
export function dash(v?: string): string {
  return v || '—'
}

/**
 * 展示可空整型字段（如 response_status、duration_ms）：有值原样回显数字，
 * 缺省（undefined / null）回退占位符。注意 0 是合法值（如 duration_ms=0），须原样
 * 显示，故用显式判空。
 */
export function dashNumber(v?: number | null): string {
  return v == null ? '—' : String(v)
}
