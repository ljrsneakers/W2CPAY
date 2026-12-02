export const TOKEN_RE = /^w2c_ck_[A-Za-z0-9_-]{43}$/;
export const STATES = new Set([
  "PENDING",
  "DETECTED",
  "PARTIAL",
  "CONFIRMING",
  "PAID",
  "OVERPAID",
  "EXPIRED",
  "CANCELLED",
  "MANUAL_REVIEW",
  "REFUNDED",
]);
const DECIMAL = /^(0|[1-9]\d*)(\.\d+)?$/;
export function tokenFromPath(pathname) {
  const match = pathname.match(/^\/checkout\/(w2c_ck_[A-Za-z0-9_-]{43})$/);
  return match?.[1] || null;
}
export function isHttpsURL(value) {
  if (value === null) return true;
  try {
    const u = new URL(value);
    return (
      u.protocol === "https:" &&
      u.username === "" &&
      u.password === "" &&
      !u.hash
    );
  } catch {
    return false;
  }
}
export function validateSnapshot(value) {
  const d = value?.success === true ? value.data : null;
  if (!d || typeof d !== "object" || !STATES.has(d.status)) return null;
  const strings = [
    "invoice_no",
    "order_id",
    "network",
    "network_label",
    "asset",
    "address",
    "expected_amount",
    "received_amount",
    "pricing_amount",
    "pricing_currency",
    "expires_at",
  ];
  if (
    strings.some((k) => typeof d[k] !== "string" || !d[k]) ||
    !DECIMAL.test(d.expected_amount) ||
    !DECIMAL.test(d.received_amount) ||
    !DECIMAL.test(d.pricing_amount) ||
    Number.isNaN(Date.parse(d.expires_at))
  )
    return null;
  if (
    d.network !== "TRON" ||
    d.asset !== "USDT" ||
    d.network_label !== "TRON (TRC20)" ||
    typeof d.payment_success !== "boolean" ||
    d.fulfillment_confirmed !== false
  )
    return null;
  if (
    d.payment_success !== (d.status === "PAID") ||
    !isHttpsURL(d.return_url) ||
    typeof d.merchant?.name !== "string" ||
    typeof d.store?.name !== "string" ||
    !isHttpsURL(d.store.logo_url)
  )
    return null;
  if (
    !Array.isArray(d.transactions) ||
    d.transactions.some(
      (t) =>
        typeof t?.txid !== "string" ||
        !t.txid ||
        typeof t.amount !== "string" ||
        !DECIMAL.test(t.amount),
    )
  )
    return null;
  if (
    d.paid_at !== null &&
    (typeof d.paid_at !== "string" || Number.isNaN(Date.parse(d.paid_at)))
  )
    return null;
  return d;
}
export const STATUS_COPY = {
  PENDING: ["等待付款", "请按页面显示的精确金额完成转账。"],
  DETECTED: ["已检测到交易", "交易已进入链上确认流程，请勿重复付款。"],
  PARTIAL: ["付款金额不足", "已收到部分款项，请按商户指引处理剩余金额。"],
  CONFIRMING: ["链上确认中", "已检测到付款，达到安全确认数后会更新结果。"],
  PAID: ["链上付款成功", "付款已确认；这不表示商户已经发货或完成履约。"],
  OVERPAID: ["检测到超额付款", "该账单需要商户核查，当前不表示订单已履约。"],
  EXPIRED: ["账单已过期", "请勿继续向本页面地址付款，请返回商户重新下单。"],
  CANCELLED: ["账单已取消", "请勿继续付款。"],
  MANUAL_REVIEW: [
    "正在人工核查",
    "付款存在异常，需要商户人工处理，当前不表示付款成功或已履约。",
  ],
  REFUNDED: ["已标记退款", "退款处理状态请以商户通知和链上交易为准。"],
};
export function statusClass(status) {
  return status.toLowerCase();
}
export function remainingSeconds(expiresAt, now = Date.now()) {
  return Math.max(0, Math.ceil((Date.parse(expiresAt) - now) / 1000));
}
export function formatClock(seconds) {
  const h = Math.floor(seconds / 3600),
    m = Math.floor((seconds % 3600) / 60),
    s = seconds % 60;
  return [h, m, s].map((n) => String(n).padStart(2, "0")).join(":");
}
