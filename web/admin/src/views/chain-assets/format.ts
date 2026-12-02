// 链上资产页面共用的展示、格式化工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端链上资产状态映射为中文标签与标签色。
 * 后端取值：ACTIVE / DISABLED。
 */
export function chainAssetStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'ACTIVE':
      return { label: '启用', type: 'success' }
    case 'DISABLED':
      return { label: '停用', type: 'info' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/** 把可空字符串格式化为展示文本；空值回退为占位符“—”（如原生资产的合约地址）。 */
export function dash(v?: string): string {
  return v || '—'
}
