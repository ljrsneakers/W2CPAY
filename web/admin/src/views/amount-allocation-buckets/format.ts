// 金额分配桶页面共用的展示、格式化工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 展示原子级十进制文本字段（基础金额 / 后缀区间 / 步长）：后端以 numeric::text
 * 原样输出，前端不解析、不做算术，仅原样回显。缺省或空串回退占位符“—”。
 * 注意 "0" 为合法值且原样保留（字符串 "0" 非空）。
 */
export function dash(v?: string): string {
  return v || '—'
}

/**
 * 展示整型计数字段（理论容量 / 活跃预留数 / 分配游标等）：原样转为文本。
 * 独立成函数以便统一右对齐列的渲染并便于单测。
 */
export function formatCount(n: number): string {
  return String(n)
}
