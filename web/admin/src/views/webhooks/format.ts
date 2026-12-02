// Webhook 端点页面共用的展示、格式化与轻量校验工具。集中在此，避免视图内重复，
// 同时便于单测（不依赖后端的纯函数）。

/** el-tag 的 type 取值（与 Element Plus 对齐）。 */
export type TagType = 'success' | 'warning' | 'info' | 'danger' | 'primary'

/**
 * 把后端 Webhook 端点状态映射为中文标签与标签色。
 * 后端取值见 internal/webhookendpoint/types.go：
 *   PENDING_VERIFY（待验证）/ ACTIVE（已启用）/ DISABLED（已停用）。
 */
export function webhookStatusMeta(status: string): { label: string; type: TagType } {
  switch (status) {
    case 'ACTIVE':
      return { label: '已启用', type: 'success' }
    case 'PENDING_VERIFY':
      return { label: '待验证', type: 'warning' }
    case 'DISABLED':
      return { label: '已停用', type: 'info' }
    default:
      return { label: status || '未知', type: 'info' }
  }
}

// 公开引用的轻量前端校验（后端 internal/tenant 为最终权威，这里只做即时反馈，
// 避免明显非法的请求打到后端）。merchant_no / store_no 复用与 API Key 页一致的形态。
const MERCHANT_NO_RE = /^m_[A-Za-z0-9](?:[A-Za-z0-9_]{1,29})?[A-Za-z0-9]$/
const STORE_NO_RE = /^s_[A-Za-z0-9](?:[A-Za-z0-9_]{1,29})?[A-Za-z0-9]$/
// endpoint_no 形态镜像后端 validAdminWebhookEndpointNo：前缀 whep_ + 16..64 位字母数字
// （即总长度 21..69）。
const ENDPOINT_NO_RE = /^whep_[A-Za-z0-9]{16,64}$/

export function isLikelyMerchantNo(value: string): boolean {
  return MERCHANT_NO_RE.test(value)
}

export function isLikelyStoreNo(value: string): boolean {
  return STORE_NO_RE.test(value)
}

export function isLikelyEndpointNo(value: string): boolean {
  return ENDPOINT_NO_RE.test(value)
}

// verification_id 为 UUID（后端 validAdminWebhookUUID：8-4-4-4-12 的小写十六进制）。
// activate 时必须回传，故做一致的轻量校验。
const VERIFICATION_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

export function isLikelyVerificationId(value: string): boolean {
  return VERIFICATION_ID_RE.test(value)
}

/**
 * 回调 URL 的轻量前端校验（后端 internal/webhookendpoint/url.go 的 NormalizeURL 为最终权威：
 * 仅允许 https、无用户信息/片段、端口为空或 443、host 为多段 DNS 名且非 IP）。此处只拦明显错误。
 */
export function isLikelyWebhookUrl(value: string): boolean {
  const trimmed = value.trim()
  if (trimmed !== value || trimmed.length === 0 || trimmed.length > 2048) {
    return false
  }
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    return false
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.hash) {
    return false
  }
  if (parsed.port !== '' && parsed.port !== '443') {
    return false
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '')
  // 至少两段的 DNS 名，且不是纯 IP（含冒号的 IPv6 直接排除）。
  if (host.includes(':') || /^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    return false
  }
  const labels = host.split('.')
  if (labels.length < 2) {
    return false
  }
  return labels.every((label) => /^[a-z0-9-]{1,63}$/.test(label) && !label.startsWith('-') && !label.endsWith('-'))
}

// rotate-secret 的旧密钥宽限期快捷选项（秒；对齐后端 60..86400 的边界）。
export const GRACE_SECONDS_PRESETS: readonly { label: string; seconds: number }[] = [
  { label: '5 分钟（最小 60 秒起，取 5 分钟更稳妥）', seconds: 300 },
  { label: '1 小时', seconds: 3600 },
  { label: '6 小时', seconds: 21600 },
  { label: '24 小时（最大）', seconds: 86400 },
]
