// 店铺允许来源页面共用的展示、格式化与轻量校验工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端店铺允许来源状态映射为中文标签与标签色。
 * 后端取值：PENDING / ACTIVE / DISABLED。
 */
export function originStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'PENDING':
      return { label: '待验证', type: 'warning' }
    case 'ACTIVE':
      return { label: '已启用', type: 'success' }
    case 'DISABLED':
      return { label: '已停用', type: 'info' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/** 把可空字符串格式化为展示值；空值统一显示为破折号。 */
export function dash(value?: string): string {
  return value ? value : '—'
}
