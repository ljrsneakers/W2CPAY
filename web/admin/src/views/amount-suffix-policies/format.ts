// 金额后缀策略页面共用的展示、格式化工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端金额后缀策略状态映射为中文标签与标签色。
 * 后端取值：ACTIVE / DISABLED。
 */
export function suffixPolicyStatusMeta(status: string): { label: string; type: TagType } {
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
 * 展示原子级十进制文本字段（后缀区间 / 步长）：后端以 numeric::text 原样输出，
 * 前端不解析、不做算术，仅原样回显。缺省或空串回退占位符“—”。
 * 注意 "0" 为合法值且原样保留（字符串 "0" 非空）。
 */
export function dash(v?: string): string {
  return v || '—'
}
