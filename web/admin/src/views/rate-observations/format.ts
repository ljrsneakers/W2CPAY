// 原始汇率观测台账页面共用的展示、格式化与轻量工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端来源种类映射为中文标签与标签色。
 * 后端取值（ck_exchange_rate_observation_* 背书）：MARKET / MANUAL_FIXED。
 * 未知值原样回显（空串回退“未知”），统一用 info 标签。
 */
export function sourceKindMeta(kind: string): { label: string; type: TagType } {
  switch (kind) {
    case 'MARKET':
      return { label: '市场汇率', type: 'primary' }
    case 'MANUAL_FIXED':
      return { label: '人工固定', type: 'warning' }
    default:
      return { label: kind || '未知', type: 'info' }
  }
}

/**
 * 把观测生命周期状态映射为中文标签与标签色。
 * 后端取值（ck_exchange_rate_observation_status 背书）：ACTIVE / REVOKED。
 * 未知值原样回显（空串回退“未知”），统一用 info 标签。
 */
export function statusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'ACTIVE':
      return { label: '生效中', type: 'success' }
    case 'REVOKED':
      return { label: '已撤销', type: 'info' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 把采集来源映射为中文标签与标签色。
 * 后端取值（migrations/000024 ingestion_origin CHECK 背书）：
 * LEGACY / REGISTERED_PROVIDER。未知值原样回显（空串回退“未知”），统一用 info 标签。
 */
export function ingestionOriginMeta(origin: string): { label: string; type: TagType } {
  switch (origin) {
    case 'LEGACY':
      return { label: '历史遗留', type: 'info' }
    case 'REGISTERED_PROVIDER':
      return { label: '注册来源', type: 'success' }
    default:
      return { label: origin || '未知', type: 'info' }
  }
}

/**
 * 展示十进制文本字段：后端以 numeric::text 原样输出，前端不解析、不做算术，
 * 仅原样回显。缺省或空串回退占位符。
 */
export function dash(v?: string): string {
  return v || '—'
}
