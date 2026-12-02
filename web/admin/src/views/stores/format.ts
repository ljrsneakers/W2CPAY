// Store 页面共用的展示与格式化工具。时间与 bps 格式化直接复用 Merchant 的实现，
// 避免重复；此处仅补充店铺特有的状态、匹配模式与时长展示。
import type { TagType } from '../merchants/format'
export { formatDateTime, formatMarkupBps } from '../merchants/format'
export type { TagType }

/** 把后端店铺状态映射为中文标签与标签色（与 Merchant 状态取值一致）。 */
export function storeStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'ACTIVE':
      return { label: '已激活', type: 'success' }
    case 'SUSPENDED':
      return { label: '已暂停', type: 'warning' }
    case 'DISABLED':
      return { label: '已停用', type: 'info' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/** 匹配模式候选（对齐后端 SHARED_EXACT / EXCLUSIVE_ADDRESS）。 */
export const MATCHING_MODES: readonly { value: string; label: string }[] = [
  { value: 'SHARED_EXACT', label: '共享精确金额（SHARED_EXACT）' },
  { value: 'EXCLUSIVE_ADDRESS', label: '独占地址（EXCLUSIVE_ADDRESS）' },
]

/** 把匹配模式代码格式化为中文标签。 */
export function matchingModeLabel(mode: string): string {
  return MATCHING_MODES.find((item) => item.value === mode)?.label ?? mode ?? '—'
}

/** 把秒数格式化为 “N 秒（≈X 小时/分钟/天）”，便于阅读 TTL 与迟付窗口。 */
export function formatSeconds(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) {
    return '—'
  }
  if (seconds === 0) {
    return '0 秒'
  }
  const parts: string[] = []
  const day = Math.floor(seconds / 86400)
  const hour = Math.floor((seconds % 86400) / 3600)
  const minute = Math.floor((seconds % 3600) / 60)
  const second = seconds % 60
  if (day) {
    parts.push(`${day} 天`)
  }
  if (hour) {
    parts.push(`${hour} 小时`)
  }
  if (minute) {
    parts.push(`${minute} 分`)
  }
  if (second) {
    parts.push(`${second} 秒`)
  }
  return `${seconds} 秒（${parts.join('')}）`
}
