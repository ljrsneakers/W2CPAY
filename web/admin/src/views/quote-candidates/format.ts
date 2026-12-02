// 定价快照 / 报价候选取证台账页面共用的展示、格式化与轻量工具。集中在此，避免视图内
// 重复，同时便于单测（不依赖后端、不触网的纯函数）。
// 时间格式化直接复用 Merchant 的实现，避免重复。
import { formatDateTime } from '../merchants/format'
import type { TagType } from '../merchants/format'

export { formatDateTime }
export type { TagType }

/**
 * 把后端舍入模式映射为中文标签与标签色。
 * 后端取值：CEILING / HALF_UP / HALF_EVEN。
 * 未知值原样回显（空串回退“未知”），统一用 info 标签。
 */
export function roundingModeMeta(mode: string): { label: string; type: TagType } {
  switch (mode) {
    case 'CEILING':
      return { label: '向上取整', type: 'warning' }
    case 'HALF_UP':
      return { label: '四舍五入', type: 'info' }
    case 'HALF_EVEN':
      return { label: '银行家舍入', type: 'info' }
    default:
      return { label: mode || '未知', type: 'info' }
  }
}

/**
 * 把报价候选生命周期状态映射为中文标签与标签色。
 * 后端取值：ACTIVE（有效、未消费）/ CONSUMED（已消费）。消费事实由 status 表达，
 * 不含任何内部 UUID；consumed_at 仅为消费时刻。未知值原样回显（空串回退“未知”）。
 */
export function statusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'ACTIVE':
      return { label: '有效', type: 'success' }
    case 'CONSUMED':
      return { label: '已消费', type: 'info' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/**
 * 展示十进制文本字段：后端以 numeric::text 原样输出，前端不解析、不做算术，
 * 仅原样回显。缺省或空串回退占位符。
 */
export function dash(v?: string): string {
  return v || '—'
}
