// 汇率对配置页面共用的展示、格式化工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端汇率对配置状态映射为中文标签与标签色。
 * 后端取值：ACTIVE / DISABLED。
 */
export function ratePairStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'ACTIVE':
      return { label: '启用', type: 'success' }
    case 'DISABLED':
      return { label: '停用', type: 'info' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 十进制文本展示助手：空值（undefined / null / 空串）显示为破折号，
 * 否则原样返回后端下发的十进制文本（绝不解析为 number 或做算术）。
 */
export function dash(v?: string | null): string {
  return v ? v : '—'
}
