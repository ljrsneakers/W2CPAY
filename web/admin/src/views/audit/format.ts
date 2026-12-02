// Audit 页面共用的展示与格式化工具。集中在此，便于单测（纯函数，不触网）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把审计执行者类型映射为中文标签与标签色。
 * 后端取值仅 USER / SYSTEM（admin_audit_read.go：由 user_id 是否存在派生，
 * 只暴露“是否由某个用户发起”，绝不回传用户身份）。
 */
export function actorTypeMeta(actorType: string): { label: string; type: TagType } {
  switch (actorType) {
    case 'USER':
      return { label: '用户', type: 'primary' }
    case 'SYSTEM':
      return { label: '系统', type: 'info' }
    default:
      return { label: actorType || '未知', type: 'info' }
  }
}
