// webhook 投递台账页面共用的展示、格式化与轻量工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端投递状态映射为中文标签与标签色。
 * 后端取值（ck_delivery_status 背书）：
 *   PENDING / PROCESSING / RETRYING / DELIVERED / DEAD_LETTER / DISABLED。
 * DELIVERED 为成功终态（success）；DEAD_LETTER 为失败终态（danger）。
 * 未知值原样回显（空串回退“未知”），统一用 info 标签。
 */
export function deliveryStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'PENDING':
      return { label: '待投递', type: 'info' }
    case 'PROCESSING':
      return { label: '投递中', type: 'primary' }
    case 'RETRYING':
      return { label: '重试中', type: 'warning' }
    case 'DELIVERED':
      return { label: '已送达', type: 'success' }
    case 'DEAD_LETTER':
      return { label: '死信', type: 'danger' }
    case 'DISABLED':
      return { label: '已停用', type: 'info' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 展示可空字符串字段（如 last_error_code）：原样回显，缺省或空串回退占位符。
 * 绝不对其做 Number() 或任何算术转换。
 */
export function dash(v?: string): string {
  return v || '—'
}

/**
 * 展示可空整型字段（如 last_http_status、attempt_count）：有值原样回显数字，
 * 缺省（undefined / null）回退占位符。注意 0 是合法值，须原样显示，故用显式判空。
 */
export function dashNumber(v?: number | null): string {
  return v == null ? '—' : String(v)
}
