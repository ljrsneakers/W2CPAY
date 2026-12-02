// API Key 页面共用的展示、格式化与轻量校验工具。集中在此，避免各视图重复。

/** el-tag 的 type 取值（与 Element Plus 对齐）。 */
export type TagType = 'success' | 'warning' | 'info' | 'danger' | 'primary'

/** 把后端 API Key 状态映射为中文标签与标签色（后端仅 ACTIVE / REVOKED）。 */
export function apiKeyStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'ACTIVE':
      return { label: '已启用', type: 'success' }
    case 'REVOKED':
      return { label: '已吊销', type: 'danger' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

/** 把密钥被授予的业务权限码映射为中文标签。 */
export function apiKeyPermissionLabel(code: string): string {
  switch (code) {
    case 'payment_intent.create':
      return '创建支付意图'
    case 'fulfillment.ack':
      return '履约确认'
    default:
      return code
  }
}

/** 判断某个（status=ACTIVE 的）密钥是否已过期：expires_at 存在且早于当前时刻。 */
export function isApiKeyExpired(expiresAt: string | undefined | null): boolean {
  if (!expiresAt) {
    return false
  }
  const expiry = new Date(expiresAt)
  return !Number.isNaN(expiry.getTime()) && expiry.getTime() <= Date.now()
}

/** 把 RFC3339 时间字符串格式化为本地可读时间；无效时原样返回，缺省显示占位符。 */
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
 * 把 JS Date 序列化为后端可接受的“规范 RFC3339（UTC、秒级精度、以 Z 结尾）”。
 * 后端要求 request 值经 time.Parse(RFC3339Nano) 往返后逐字节相等，而 Go 会裁掉
 * 末尾的 0 毫秒；因此这里丢弃毫秒段，产出形如 2027-01-01T00:00:00Z，确保往返一致。
 */
export function toCanonicalRfc3339(date: Date): string {
  return date.toISOString().replace(/\.\d{3}Z$/, 'Z')
}

// 公开引用的轻量前端校验（后端 internal/tenant/validation.go 为最终权威，
// 这里只做即时反馈，避免明显错误的请求）。
const MERCHANT_NO_RE = /^m_[A-Za-z0-9](?:[A-Za-z0-9_]{1,29})?[A-Za-z0-9]$/
const STORE_NO_RE = /^s_[A-Za-z0-9](?:[A-Za-z0-9_]{1,29})?[A-Za-z0-9]$/
const KEY_ID_RE = /^w2c_pk_live_[a-z2-7]{32}$/

export function isLikelyMerchantNo(value: string): boolean {
  return MERCHANT_NO_RE.test(value)
}

export function isLikelyStoreNo(value: string): boolean {
  return STORE_NO_RE.test(value)
}

export function isLikelyKeyId(value: string): boolean {
  return KEY_ID_RE.test(value)
}

/**
 * 轻量校验单个 allowed_ip 条目是否形似 CIDR（必须带前缀长度）。后端会做严格
 * 规范化（掩码、去重、拒绝 IPv4-mapped/compatible IPv6 等），此处仅拦截明显格式错误。
 */
export function isLikelyCidr(value: string): boolean {
  const trimmed = value.trim()
  if (trimmed !== value || !trimmed.includes('/')) {
    return false
  }
  const [addr, bitsRaw, ...rest] = trimmed.split('/')
  if (rest.length > 0 || !addr || !bitsRaw) {
    return false
  }
  if (!/^\d{1,3}$/.test(bitsRaw)) {
    return false
  }
  const bits = Number(bitsRaw)
  const isV6 = addr.includes(':')
  const isV4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(addr)
  if (!isV6 && !isV4) {
    return false
  }
  return isV6 ? bits >= 0 && bits <= 128 : bits >= 0 && bits <= 32
}

export const MAX_ALLOWED_IPS = 64

// 常用过期时长快捷选项（相对当前时间的天数；0 表示自定义/不选=永不过期）。
export const EXPIRY_PRESETS: readonly { label: string; days: number }[] = [
  { label: '永不过期', days: 0 },
  { label: '30 天后', days: 30 },
  { label: '90 天后', days: 90 },
  { label: '180 天后', days: 180 },
  { label: '365 天后', days: 365 },
]
