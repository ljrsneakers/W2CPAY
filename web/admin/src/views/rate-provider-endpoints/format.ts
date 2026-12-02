// 采集器端点页面共用的展示、格式化工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端采集器端点状态映射为中文标签与标签色。
 * 后端取值：ACTIVE / DISABLED。
 */
export function endpointStatusMeta(status: string): { label: string; type: TagType } {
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
 * 把后端采集器端点类型映射为中文标签与标签色。
 * 后端取值：HTTPS_JSON / INTERNAL_FIXED。
 */
export function endpointKindMeta(kind: string): { label: string; type: TagType } {
  switch (kind) {
    case 'HTTPS_JSON':
      return { label: 'HTTPS JSON', type: 'primary' }
    case 'INTERNAL_FIXED':
      return { label: '内部固定', type: 'info' }
    default:
      return { label: kind || '原样', type: 'info' }
  }
}

/**
 * 把后端采集器端点鉴权方案映射为中文标签与标签色。
 * 后端取值：NONE / API_KEY_HEADER / BEARER_TOKEN / HMAC_SHA256。
 */
export function authSchemeMeta(scheme: string): { label: string; type: TagType } {
  switch (scheme) {
    case 'NONE':
      return { label: '无', type: 'info' }
    case 'API_KEY_HEADER':
      return { label: 'API Key 头', type: 'warning' }
    case 'BEARER_TOKEN':
      return { label: 'Bearer', type: 'warning' }
    case 'HMAC_SHA256':
      return { label: 'HMAC-SHA256', type: 'warning' }
    default:
      return { label: scheme || '原样', type: 'info' }
  }
}

/** 把可空字符串格式化为展示文本；空值回退为占位符“—”。 */
export function dash(v?: string): string {
  return v || '—'
}
