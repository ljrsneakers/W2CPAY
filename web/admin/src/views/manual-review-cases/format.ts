// 人工复核案件页面共用的展示、格式化与轻量校验工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端人工复核案件状态映射为中文标签与标签色。
 * 后端取值：OPEN / IN_PROGRESS / RESOLVED / CANCELLED。
 */
export function manualReviewStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'OPEN':
      return { label: '待处理', type: 'warning' }
    case 'IN_PROGRESS':
      return { label: '处理中', type: 'primary' }
    case 'RESOLVED':
      return { label: '已解决', type: 'success' }
    case 'CANCELLED':
      return { label: '已取消', type: 'info' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 轻量校验案件编号形态，镜像后端 validateCaseNo：
 * 前缀 case_ 后紧跟恰好 32 个小写十六进制字符。
 * 仅用于即时反馈与深链兜底，后端为最终权威。
 */
const CASE_NO_RE = /^case_[0-9a-f]{32}$/

export function isLikelyCaseNo(value: string): boolean {
  return CASE_NO_RE.test(value)
}

/** 把布尔值格式化为中文“是 / 否”（用于原取消有效 / 待链上处理等展示）。 */
export function yesNoLabel(value: boolean): string {
  return value ? '是' : '否'
}
