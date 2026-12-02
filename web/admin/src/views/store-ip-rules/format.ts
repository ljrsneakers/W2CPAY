// 店铺 IP 规则页面共用的展示、格式化与轻量校验工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端店铺 IP 规则动作映射为中文标签与标签色。
 * 后端确认动作形如 ALLOW；此处对 DENY / BLOCK 做防御式映射，
 * 未知动作原样回显并用 info 标签。
 */
export function ipRuleActionMeta(action: string): { label: string; type: TagType } {
  switch (action) {
    case 'ALLOW':
      return { label: '允许', type: 'success' }
    case 'DENY':
      return { label: '拒绝', type: 'danger' }
    case 'BLOCK':
      return { label: '拒绝', type: 'danger' }
    default:
      return { label: action || '原样', type: 'info' }
  }
}

/** 把可空字符串格式化为展示值；空值统一显示为破折号。 */
export function dash(value?: string): string {
  return value ? value : '—'
}
