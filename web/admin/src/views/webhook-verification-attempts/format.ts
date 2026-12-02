// webhook 验证尝试台账页面共用的展示、格式化与轻量工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端验证尝试状态映射为中文标签与标签色。
 * 后端取值（ck_webhook_verification_status 背书，与 lifecycle 状态机一致）：
 *   PENDING / VERIFIED / FAILED / CONSUMED。
 * PENDING 尚在等待验证（primary）；VERIFIED 为验证通过（success）；FAILED 为验证失败终态
 * （danger）；CONSUMED 为挑战已消费终态（info）。
 * 未知值原样回显（空串回退“未知”），统一用 info 标签。
 */
export function verificationStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'PENDING':
      return { label: '待验证', type: 'primary' }
    case 'VERIFIED':
      return { label: '已验证', type: 'success' }
    case 'FAILED':
      return { label: '验证失败', type: 'danger' }
    case 'CONSUMED':
      return { label: '已消费', type: 'info' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 展示可空字符串字段（如 evidence_sha256 / resolved_ip / remote_ip / failure_code）：
 * 原样回显，缺省或空串回退占位符。这些是取证值（哈希 / IP / 错误码），
 * 绝不对其做 Number() 或任何算术转换。
 */
export function dash(v?: string): string {
  return v || '—'
}
