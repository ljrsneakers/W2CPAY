import QRCode from "qrcode";
import {
  TOKEN_RE,
  tokenFromPath,
  validateSnapshot,
  STATUS_COPY,
  statusClass,
  remainingSeconds,
  formatClock,
} from "./core.js";
const root = document.querySelector("#app");
let timer = null,
  poller = null,
  current = null,
  busy = false;
const esc = (v) =>
  String(v).replace(
    /[&<>'"]/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", '"': "&quot;" })[
        c
      ],
  );
const displayLogo = (value) => {
  if (!value) return null;
  try {
    const u = new URL(value);
    return u.origin === location.origin ? u.href : null;
  } catch {
    return null;
  }
};
function fatal(title, message, retry = false) {
  clear();
  root.innerHTML = `<main class="fatal"><div><span class="eyebrow">W2C Crypto Pay</span><h1>${esc(title)}</h1><p>${esc(message)}</p>${retry ? '<button class="retry" type="button">重新加载</button>' : ""}</div></main>`;
  root.querySelector(".retry")?.addEventListener("click", load);
}
function clear() {
  if (timer) clearInterval(timer);
  if (poller) clearTimeout(poller);
  timer = poller = null;
}
function progress(d) {
  return remainingSeconds(d.expires_at) > 0 ? 100 : 0;
}
async function copy(value, button) {
  try {
    await navigator.clipboard.writeText(value);
    const old = button.textContent;
    button.textContent = "已复制";
    setTimeout(() => (button.textContent = old), 1500);
  } catch {
    button.textContent = "复制失败";
  }
}
async function render(d) {
  current = d;
  const [headline, detail] = STATUS_COPY[d.status];
  const left = remainingSeconds(d.expires_at);
  root.innerHTML = `<div class="page"><header class="top"><div class="brand">${d.store.logo_url ? `<img src="${esc(d.store.logo_url)}" alt="">` : ""}<span>${esc(d.merchant.name)}</span></div><span class="seal">Encrypted · Non-custodial</span></header><section class="layout"><article class="main"><span class="eyebrow">${esc(d.store.name)} · ${esc(d.order_id)}</span><h1>${esc(d.expected_amount)} <small>USDT</small></h1><p class="pricing">订单金额 ${esc(d.pricing_amount)} ${esc(d.pricing_currency)}</p><div class="status ${statusClass(d.status)}"><i class="dot"></i><div><strong>${esc(headline)}</strong><span>${esc(detail)}</span></div></div><div class="payment-grid"><div id="qr" class="qr" aria-label="TRON 收款地址二维码"></div><div><div class="label">精确付款金额</div><div class="amount">${esc(d.expected_amount)}</div><div class="copy-row"><button class="copy" data-copy="amount" type="button">复制金额</button></div><div class="label">TRON 收款地址</div><div class="address">${esc(d.address)}</div><div class="copy-row"><button class="copy" data-copy="address" type="button">复制地址</button></div></div></div><div class="warning"><strong>仅支持 TRON（TRC20）网络。</strong> 请勿使用 ERC20、BEP20 或其他网络；必须准确支付显示金额，网络手续费由付款方承担。账单过期后请勿付款。</div></article><aside class="side"><div class="label">剩余支付时间</div><div id="clock" class="clock">${formatClock(left)}</div><div class="progress"><i id="progress" style="width:${progress(d)}%"></i></div><div class="meta"><div><div class="label">网络</div><div class="meta-value">${esc(d.network_label)}</div></div><div><div class="label">账单号</div><div class="meta-value">${esc(d.invoice_no)}</div></div><div><div class="label">已检测金额</div><div class="meta-value">${esc(d.received_amount)} USDT</div></div></div>${d.transactions.length ? `<div class="txs"><div class="label">链上交易</div>${d.transactions.map((t) => `<span class="tx" title="${esc(t.txid)}">${esc(t.txid)} · ${esc(t.amount)} USDT</span>`).join("")}</div>` : ""}${d.return_url ? `<a class="return" href="${esc(d.return_url)}" rel="noreferrer">返回商户网站</a>` : ""}</aside></section></div>`;
  try {
    await QRCode.toCanvas(d.address, {
      errorCorrectionLevel: "M",
      margin: 1,
      width: 280,
      color: { dark: "#12241d", light: "#ffffff" },
    }).then((canvas) => root.querySelector("#qr")?.append(canvas));
  } catch {
    root.querySelector("#qr").textContent = "二维码生成失败，请复制地址";
  }
  root
    .querySelector("[data-copy=amount]")
    .addEventListener("click", (e) => copy(d.expected_amount, e.currentTarget));
  root
    .querySelector("[data-copy=address]")
    .addEventListener("click", (e) => copy(d.address, e.currentTarget));
  if (timer) clearInterval(timer);
  timer = setInterval(() => {
    if (!current) return;
    const seconds = remainingSeconds(current.expires_at);
    const clock = root.querySelector("#clock");
    if (clock) clock.textContent = formatClock(seconds);
    const bar = root.querySelector("#progress");
    if (bar) bar.style.width = `${progress(current)}%`;
  }, 1000);
}
async function fetchSnapshot(token) {
  const response = await fetch(
    `/api/public/v1/checkout/${encodeURIComponent(token)}`,
    {
      headers: { Accept: "application/json" },
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
    },
  );
  if (response.status === 404)
    throw Object.assign(new Error("not-found"), { kind: "not-found" });
  if (response.status === 429)
    throw Object.assign(new Error("rate-limited"), { kind: "rate-limited" });
  if (!response.ok) throw new Error("upstream");
  const contentType = response.headers.get("content-type") || "";
  if (!contentType.toLowerCase().startsWith("application/json"))
    throw new Error("content-type");
  const d = validateSnapshot(await response.json());
  if (!d) throw new Error("contract");
  // The production CSP intentionally permits only same-origin images. Never
  // widen it from tenant-controlled data; cross-origin logos degrade safely.
  d.store.logo_url = displayLogo(d.store.logo_url);
  return d;
}
async function load() {
  const token = tokenFromPath(location.pathname);
  if (!token || !TOKEN_RE.test(token)) {
    fatal("无效的支付链接", "请从商户订单页面重新进入收银台。");
    return;
  }
  if (busy) return;
  busy = true;
  try {
    const d = await fetchSnapshot(token);
    await render(d);
    schedule(
      d.status === "PAID" ||
        d.status === "EXPIRED" ||
        d.status === "CANCELLED" ||
        d.status === "REFUNDED"
        ? 15000
        : 5000,
    );
  } catch (e) {
    if (!current) {
      if (e.kind === "not-found")
        fatal("账单不存在", "支付链接无效、已撤销或不可访问。");
      else if (e.kind === "rate-limited")
        fatal("请求过于频繁", "请稍后再试。", true);
      else
        fatal("暂时无法读取账单", "网络或服务暂时不可用，请稍后重试。", true);
    } else schedule(10000);
  } finally {
    busy = false;
  }
}
function schedule(ms) {
  if (poller) clearTimeout(poller);
  poller = setTimeout(load, ms);
}
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible") load();
});
window.addEventListener("pagehide", clear);
load();
