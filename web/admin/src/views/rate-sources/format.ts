// 汇率来源页面共用的展示、格式化工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端汇率来源状态映射为中文标签与标签色。
 * 后端取值：ACTIVE / DISABLED / QUARANTINED。
 */
export function rateSourceStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'ACTIVE':
      return { label: '启用', type: 'success' }
    case 'DISABLED':
      return { label: '停用', type: 'info' }
    case 'QUARANTINED':
      return { label: '隔离', type: 'danger' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 把后端汇率来源类型映射为中文标签与标签色。
 * 后端取值：MARKET_API / MANUAL_FIXED。
 */
export function providerTypeMeta(providerType: string): { label: string; type: TagType } {
  switch (providerType) {
    case 'MARKET_API':
      return { label: '市场行情', type: 'primary' }
    case 'MANUAL_FIXED':
      return { label: '手工固定', type: 'info' }
    default:
      return { label: providerType || '未知', type: 'info' }
  }
}

/** 文本展示助手：空值（undefined / null / 空串）显示破折号，否则原样返回。 */
export function dash(v?: string | null): string {
  return v ? v : '—'
}
