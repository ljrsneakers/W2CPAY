// 采集器运行时状态页面共用的展示、格式化工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端采集器来源运行时状态映射为中文标签与标签色。
 * 后端取值：READY / HEALTHY / DEGRADED / CIRCUIT_OPEN / PROBING / DISABLED / STALE_CONFIG。
 */
export function sourceStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'READY':
      return { label: '就绪', type: 'success' }
    case 'HEALTHY':
      return { label: '健康', type: 'success' }
    case 'DEGRADED':
      return { label: '降级', type: 'warning' }
    case 'CIRCUIT_OPEN':
      return { label: '熔断', type: 'danger' }
    case 'PROBING':
      return { label: '探测中', type: 'primary' }
    case 'DISABLED':
      return { label: '已禁用', type: 'info' }
    case 'STALE_CONFIG':
      return { label: '配置过期', type: 'warning' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/** 把可空字符串格式化为展示文本；空值回退为占位符“—”。 */
export function dash(v?: string): string {
  return v || '—'
}

/** 把上次 HTTP 状态码格式化为展示文本；0 表示“无”，回退占位符“—”。 */
export function formatHttpStatus(n: number): string {
  return n === 0 ? '—' : String(n)
}
