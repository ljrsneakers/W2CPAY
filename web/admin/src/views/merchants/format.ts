// Merchant 页面共用的展示与格式化工具。集中在此，避免各视图重复。

/** el-tag 的 type 取值（与 Element Plus 对齐）。 */
export type TagType = 'success' | 'warning' | 'info' | 'danger' | 'primary'

/** 把后端商户状态映射为中文标签与标签色。 */
export function merchantStatusMeta(status: string): { label: string; type: TagType } {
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

/** 把加价基点（bps）格式化为 “X bps（Y%）”。 */
export function formatMarkupBps(bps: number): string {
  const percent = (bps / 100).toFixed(2)
  return `${bps} bps（${percent}%）`
}

/** 把 RFC3339 时间字符串格式化为本地可读时间；无效时原样返回。 */
export function formatDateTime(value: string | undefined | null): string {
  if (!value) {
    return '—'
  }
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) {
    return value
  }
  return date.toLocaleString('zh-CN', { hour12: false })
}

/**
 * 常用 IANA 时区候选。后端以 time.LoadLocation 校验，允许任意合法时区，
 * 因此选择器同时允许自定义输入（allow-create）。
 */
export const COMMON_TIMEZONES: readonly string[] = [
  'UTC',
  'Asia/Shanghai',
  'Asia/Hong_Kong',
  'Asia/Singapore',
  'Asia/Tokyo',
  'Asia/Seoul',
  'Asia/Dubai',
  'Europe/London',
  'Europe/Paris',
  'Europe/Berlin',
  'America/New_York',
  'America/Chicago',
  'America/Los_Angeles',
  'Australia/Sydney',
]
