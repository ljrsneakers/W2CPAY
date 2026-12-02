import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

const API_PATH = "/api/v1/payment-intents";
const REQUIRED_WEBHOOK_HEADERS = ["x-w2cpay-event", "x-w2cpay-delivery", "x-w2cpay-timestamp", "x-w2cpay-signature", "x-w2cpay-webhook-version", "x-w2cpay-secret-version"];
const MAX_WEBHOOK_BODY_BYTES = 131072;
const MAX_SAFE_INVOICE_VERSION = 9007199254740991;
const MAX_WEBHOOK_SECRET_VERSION = 4294967295;
const MAX_WEBHOOK_JSON_DEPTH = 32;
const WEBHOOK_TOP_LEVEL_KEYS = ["created_at", "data", "id", "type"];
const decimal = /^(0|[1-9][0-9]*)(\.[0-9]+)?$/;

function decodeWebhookSecret(encoded) {
  if (typeof encoded !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(encoded)) throw new Error("unknown secret version");
  const decoded = Buffer.from(encoded, "base64url");
  if (decoded.length !== 32 || decoded.toString("base64url") !== encoded) {
    decoded.fill(0);
    throw new Error("unknown secret version");
  }
  return decoded;
}

function scanWebhookJSON(rawBody) {
  let offset = 0;
  const length = rawBody.length;
  const fail = () => { throw new Error("invalid webhook JSON"); };
  const whitespace = character => character === " " || character === "\t" || character === "\r" || character === "\n";
  const digit = character => character >= "0" && character <= "9";
  const skipWhitespace = () => { while (offset < length && whitespace(rawBody[offset])) offset++; };

  const scanString = () => {
    if (rawBody[offset] !== '"') fail();
    const start = offset++;
    while (offset < length) {
      const character = rawBody[offset++];
      if (character === '"') return rawBody.slice(start, offset);
      if (character.charCodeAt(0) < 0x20) fail();
      if (character !== "\\") continue;
      if (offset >= length) fail();
      const escape = rawBody[offset++];
      if ('"\\/bfnrt'.includes(escape)) continue;
      if (escape !== "u" || offset + 4 > length || !/^[0-9a-fA-F]{4}$/.test(rawBody.slice(offset, offset + 4))) fail();
      offset += 4;
    }
    fail();
  };

  const scanNumber = () => {
    if (rawBody[offset] === "-") offset++;
    if (rawBody[offset] === "0") {
      offset++;
      if (digit(rawBody[offset])) fail();
    } else {
      if (rawBody[offset] < "1" || rawBody[offset] > "9") fail();
      while (digit(rawBody[offset])) offset++;
    }
    if (rawBody[offset] === ".") {
      offset++;
      if (!digit(rawBody[offset])) fail();
      while (digit(rawBody[offset])) offset++;
    }
    if (rawBody[offset] === "e" || rawBody[offset] === "E") {
      offset++;
      if (rawBody[offset] === "+" || rawBody[offset] === "-") offset++;
      if (!digit(rawBody[offset])) fail();
      while (digit(rawBody[offset])) offset++;
    }
  };

  const scanValue = depth => {
    skipWhitespace();
    const character = rawBody[offset];
    if (character === "{") {
      if (depth > MAX_WEBHOOK_JSON_DEPTH) fail();
      offset++;
      skipWhitespace();
      const keys = new Set();
      if (rawBody[offset] === "}") { offset++; return; }
      while (offset < length) {
        const encodedKey = scanString();
        let key;
        try { key = JSON.parse(encodedKey); } catch { fail(); }
        if (keys.has(key)) throw new Error("duplicate webhook JSON key");
        keys.add(key);
        skipWhitespace();
        if (rawBody[offset++] !== ":") fail();
        scanValue(depth + 1);
        skipWhitespace();
        if (rawBody[offset] === "}") { offset++; return; }
        if (rawBody[offset++] !== ",") fail();
        skipWhitespace();
      }
      fail();
    }
    if (character === "[") {
      if (depth > MAX_WEBHOOK_JSON_DEPTH) fail();
      offset++;
      skipWhitespace();
      if (rawBody[offset] === "]") { offset++; return; }
      while (offset < length) {
        scanValue(depth + 1);
        skipWhitespace();
        if (rawBody[offset] === "]") { offset++; return; }
        if (rawBody[offset++] !== ",") fail();
      }
      fail();
    }
    if (character === '"') { scanString(); return; }
    for (const literal of ["true", "false", "null"]) {
      if (rawBody.startsWith(literal, offset)) { offset += literal.length; return; }
    }
    scanNumber();
  };

  skipWhitespace();
  scanValue(1);
  skipWhitespace();
  if (offset !== length) fail();
}

function validWebhookCreatedAt(value) {
  if (typeof value !== "string") return false;
  const match = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d{1,6})Z$/.exec(value);
  if (!match) return false;
  const [, yearText, monthText, dayText, hourText, minuteText, secondText] = match;
  const year = Number(yearText), month = Number(monthText), day = Number(dayText);
  const hour = Number(hourText), minute = Number(minuteText), second = Number(secondText);
  if (year < 1 || month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) return false;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return day >= 1 && day <= days[month - 1];
}

export function signApiRequest({ method, path, timestamp, nonce, rawBody, secret }) {
  if (typeof rawBody !== "string" || !/^[0-9]{10}$/.test(timestamp) || !/^[A-Za-z0-9_-]{22,128}$/.test(nonce)) throw new TypeError("invalid signing input");
  const bodyHash = createHash("sha256").update(rawBody, "utf8").digest("hex");
  const signingString = `${method}\n${path}\n${timestamp}\n${nonce}\n${bodyHash}`;
  return `v1=${createHmac("sha256", secret).update(signingString, "utf8").digest("hex")}`;
}

export class W2CPayClient {
  constructor({ baseUrl, apiKey, apiSecret, fetch: fetchImpl = globalThis.fetch }) {
    const url = new URL(baseUrl);
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash || apiSecret.length < 32 || typeof fetchImpl !== "function") throw new TypeError("HTTPS baseUrl, strong secret and fetch are required");
    this.baseUrl = url.href.replace(/\/$/, ""); this.apiKey = apiKey; this.apiSecret = apiSecret; this.fetch = fetchImpl;
  }
  async createPaymentIntent(payload, { idempotencyKey, signal } = {}) {
    if (!payload || typeof payload.order_id !== "string" || typeof payload.pricing?.currency !== "string" || typeof payload.pricing?.amount !== "string" || !decimal.test(payload.pricing.amount)) throw new TypeError("order_id, pricing.currency and decimal-string pricing.amount are required");
    if (!/^[\x21-\x7e]{16,128}$/.test(idempotencyKey ?? "") || idempotencyKey.includes(",")) throw new TypeError("Idempotency-Key must be 16-128 unambiguous visible ASCII characters");
    const rawBody = JSON.stringify(payload); // This exact byte sequence is sent and signed.
    const timestamp = String(Math.floor(Date.now() / 1000));
    const nonce = randomBytes(32).toString("base64url");
    const signature = signApiRequest({ method: "POST", path: API_PATH, timestamp, nonce, rawBody, secret: this.apiSecret });
    const response = await this.fetch(this.baseUrl + API_PATH, { method: "POST", redirect: "error", signal, headers: { "content-type": "application/json", "x-api-key": this.apiKey, "x-timestamp": timestamp, "x-nonce": nonce, "x-signature": signature, "idempotency-key": idempotencyKey }, body: rawBody });
    const text = await response.text();
    if (!response.ok) throw new Error(`W2C payment intent failed with HTTP ${response.status}`);
    let result; try { result = JSON.parse(text); } catch { throw new Error("W2C payment intent response is invalid JSON"); }
    if (!result || result.success !== true || typeof result.data !== "object") throw new Error("W2C payment intent response is invalid");
    return result;
  }
}

export function verifyWebhook({ headers, rawBody, secretForVersion, now = Math.floor(Date.now() / 1000) }) {
  if (typeof rawBody !== "string" || Buffer.byteLength(rawBody, "utf8") > MAX_WEBHOOK_BODY_BYTES) throw new Error("invalid webhook body");
  const normalized = Object.create(null);
  for (const [name, value] of Object.entries(headers)) {
    const key = name.toLowerCase(); if (!REQUIRED_WEBHOOK_HEADERS.includes(key)) continue;
    if (key in normalized || Array.isArray(value) && value.length !== 1) throw new Error("duplicate webhook header");
    const scalar = Array.isArray(value) ? value[0] : value;
    if (typeof scalar !== "string" || !scalar || scalar.trim() !== scalar || scalar.includes(",") || /[\x00-\x1f\x7f]/.test(scalar)) throw new Error("invalid webhook header");
    normalized[key] = scalar;
  }
  for (const key of REQUIRED_WEBHOOK_HEADERS) if (!(key in normalized)) throw new Error("missing webhook header");
  if (normalized["x-w2cpay-webhook-version"] !== "2026-07-28" || !/^[0-9]{10}$/.test(normalized["x-w2cpay-timestamp"])) throw new Error("unsupported webhook version or timestamp");
  const timestamp = Number(normalized["x-w2cpay-timestamp"]); if (!Number.isSafeInteger(now) || Math.abs(now - timestamp) > 300) throw new Error("stale webhook");
  const versionText = normalized["x-w2cpay-secret-version"];
  if (!/^[1-9][0-9]{0,9}$/.test(versionText) || Number(versionText) > MAX_WEBHOOK_SECRET_VERSION) throw new Error("invalid secret version");
  const secretVersion = Number(versionText), encodedSecret = secretForVersion(secretVersion);
  const secret = decodeWebhookSecret(encodedSecret);
  const actual = normalized["x-w2cpay-signature"];
  let expected;
  try {
    expected = `v1=${createHmac("sha256", secret).update(`${normalized["x-w2cpay-timestamp"]}.${rawBody}`, "utf8").digest("hex")}`;
  } finally {
    secret.fill(0);
  }
  if (!/^v1=[0-9a-f]{64}$/.test(actual) || actual.length !== expected.length || !timingSafeEqual(Buffer.from(actual), Buffer.from(expected))) throw new Error("invalid webhook signature");
  scanWebhookJSON(rawBody);
  let payload; try { payload = JSON.parse(rawBody); } catch { throw new Error("invalid webhook JSON"); }
  const topLevelKeys = payload && !Array.isArray(payload) ? Object.keys(payload).sort() : [];
  const data = payload?.data;
  if (!payload || Array.isArray(payload) || topLevelKeys.length !== WEBHOOK_TOP_LEVEL_KEYS.length ||
      !topLevelKeys.every((key, index) => key === WEBHOOK_TOP_LEVEL_KEYS[index]) ||
      !validWebhookCreatedAt(payload.created_at) || !data || Array.isArray(data) || typeof data !== "object" ||
      Object.hasOwn(data, "delivery_id") || Object.hasOwn(data, "cumulative_funding_contract_version") ||
      !/^evt_[0-9a-f]{32}$/.test(payload.id) || !/^whd_[0-9a-f]{32}$/.test(normalized["x-w2cpay-delivery"]) ||
      typeof payload.type !== "string" || payload.type !== normalized["x-w2cpay-event"] ||
      !Number.isSafeInteger(data.invoice_version) || data.invoice_version < 1 || data.invoice_version > MAX_SAFE_INVOICE_VERSION) {
    throw new Error("webhook header/payload mismatch");
  }
  return { event: payload.type, deliveryId: normalized["x-w2cpay-delivery"], eventId: payload.id, invoiceVersion: payload.data.invoice_version, secretVersion, rawBodySha256: createHash("sha256").update(rawBody).digest("hex"), payload };
}
