import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createHmac } from "node:crypto";
import { W2CPayClient, signApiRequest, verifyWebhook } from "../dist/index.js";

const webhookRawSecret = Buffer.from("0123456789abcdef0123456789abcdef", "utf8");
const webhookSecret = webhookRawSecret.toString("base64url");
const webhookTimestamp = "1785232800";
const webhookDeliveryId = "whd_00000000000000000000000000000001";
const webhookCreatedAt = "2026-07-28T15:20:00.000000Z";

function webhookHeaders(rawBody, event = "payment.paid", secretVersion = "3") {
  return {
    "X-W2CPay-Event": event,
    "X-W2CPay-Delivery": webhookDeliveryId,
    "X-W2CPay-Timestamp": webhookTimestamp,
    "X-W2CPay-Signature": `v1=${createHmac("sha256", webhookRawSecret).update(`${webhookTimestamp}.${rawBody}`).digest("hex")}`,
    "X-W2CPay-Webhook-Version": "2026-07-28",
    "X-W2CPay-Secret-Version": secretVersion,
  };
}

function webhookBody(id, data = { invoice_version: 1 }, createdAt = webhookCreatedAt) {
  return JSON.stringify({ id, type: "payment.paid", created_at: createdAt, data });
}

function webhookBodyWithExactBytes(byteLength) {
  const prefix = `{"id":"evt_0000000000000000000000000000000a","type":"payment.paid","created_at":"${webhookCreatedAt}","data":{"invoice_version":1,"padding":"`;
  const suffix = '"}}';
  const paddingLength = byteLength - Buffer.byteLength(prefix + suffix, "utf8");
  assert.ok(paddingLength >= 0);
  const rawBody = prefix + "a".repeat(paddingLength) + suffix;
  assert.equal(Buffer.byteLength(rawBody, "utf8"), byteLength);
  return rawBody;
}

test("shared API golden signature", async () => {
  const vector = JSON.parse(await readFile(new URL("../../../docs/examples/golden/api-signatures.json", import.meta.url)));
  assert.equal(signApiRequest({ method: vector.method, path: vector.raw_request_target, timestamp: vector.timestamp, nonce: vector.nonce, rawBody: vector.raw_body_utf8, secret: vector.secret_utf8 }), vector.signature);
});

test("shared webhook golden signature", async () => {
  const vector = JSON.parse(await readFile(new URL("../../../docs/examples/golden/webhook-signatures.json", import.meta.url)));
  const rawSecret = Buffer.from(vector.secret_base64url, "base64url");
  assert.equal(rawSecret.length, 32);
  assert.equal(rawSecret.toString("base64url"), vector.secret_base64url);
  assert.equal(vector.signed_payload_utf8, `${vector.timestamp}.${vector.raw_body_utf8}`);
  assert.equal(`v1=${createHmac("sha256", rawSecret).update(vector.signed_payload_utf8, "utf8").digest("hex")}`, vector.signature);
  const verified = verifyWebhook({ headers: vector.headers, rawBody: vector.raw_body_utf8, secretForVersion: version => version === 3 ? vector.secret_base64url : undefined, now: Number(vector.timestamp) });
  assert.equal(verified.eventId, vector.event_id);
  assert.deepEqual({ order_id: verified.payload.data.order_id, status: verified.payload.data.status, funding_outcome: verified.payload.data.funding_outcome },
    { order_id: "ORDER-GOLDEN-1001", status: "PAID", funding_outcome: "EXACT" });
});

test("create signs the exact sent body and keeps monetary strings", async () => {
  let captured;
  const fetch = async (url, init) => { captured = { url, init }; return new Response('{"success":true,"data":{"amount":"0.00125"}}', { status: 201 }); };
  const client = new W2CPayClient({ baseUrl: "https://api.example.test", apiKey: "w2c_pk_live_test", apiSecret: "0123456789abcdef0123456789abcdef", fetch });
  await client.createPaymentIntent({ order_id: "ORDER-1001", pricing: { currency: "BTC", amount: "0.00125" }, payment_method: { network: "TRON", asset: "USDT" } }, { idempotencyKey: "order-1001-payment-create" });
  assert.equal(JSON.parse(captured.init.body).pricing.amount, "0.00125");
  assert.equal(captured.init.headers["x-signature"], signApiRequest({ method: "POST", path: "/api/v1/payment-intents", timestamp: captured.init.headers["x-timestamp"], nonce: captured.init.headers["x-nonce"], rawBody: captured.init.body, secret: "0123456789abcdef0123456789abcdef" }));
  await assert.rejects(() => client.createPaymentIntent({ order_id: "x", pricing: { currency: "USD", amount: 1.25 }, payment_method: { network: "TRON", asset: "USDT" } }, { idempotencyKey: "order-1001-payment-create" }));
});

test("webhook uses raw body and rejects duplicate headers", () => {
  const timestamp = webhookTimestamp;
  const rawBody = `{"id":"evt_00000000000000000000000000000001","type":"payment.paid","created_at":"${webhookCreatedAt}","data":{"invoice_version":4,"amount":"1.00"}}`;
  const signature = `v1=${createHmac("sha256", webhookRawSecret).update(`${timestamp}.${rawBody}`).digest("hex")}`;
  const headers = { "X-W2CPay-Event":"payment.paid", "X-W2CPay-Delivery":webhookDeliveryId, "X-W2CPay-Timestamp":timestamp, "X-W2CPay-Signature":signature, "X-W2CPay-Webhook-Version":"2026-07-28", "X-W2CPay-Secret-Version":"3" };
  assert.equal(verifyWebhook({ headers, rawBody, secretForVersion:v=>v===3?webhookSecret:undefined, now:Number(timestamp) }).invoiceVersion, 4);
  assert.throws(() => verifyWebhook({ headers:{...headers,"X-W2CPay-Event":["payment.paid","payment.paid"]}, rawBody, secretForVersion:()=>webhookSecret, now:Number(timestamp) }));
  assert.throws(() => verifyWebhook({ headers, rawBody:rawBody+" ", secretForVersion:()=>webhookSecret, now:Number(timestamp) }));
});

test("webhook secret is canonical 43-character base64url for exactly 32 raw bytes", () => {
  const rawBody = webhookBody("evt_00000000000000000000000000000002");
  const headers = webhookHeaders(rawBody);
  assert.equal(verifyWebhook({ headers, rawBody, secretForVersion: () => webhookSecret, now: Number(webhookTimestamp) }).eventId, "evt_00000000000000000000000000000002");
  for (const invalid of [webhookRawSecret.toString("utf8"), webhookSecret.slice(0, 42), `${webhookSecret}=`, `${webhookSecret}A`, `!${webhookSecret.slice(1)}`, `${webhookSecret.slice(0, -1)}Z`]) {
    assert.throws(() => verifyWebhook({ headers, rawBody, secretForVersion: () => invalid, now: Number(webhookTimestamp) }));
  }
});

test("webhook wire IDs are exact and delivery_id is header-only", () => {
  const invalidEventBody = webhookBody("evt_0000000000000000000000000000000A");
  assert.throws(() => verifyWebhook({ headers: webhookHeaders(invalidEventBody), rawBody: invalidEventBody, secretForVersion: () => webhookSecret, now: Number(webhookTimestamp) }));
  const validBody = webhookBody("evt_00000000000000000000000000000003");
  assert.throws(() => verifyWebhook({ headers: { ...webhookHeaders(validBody), "X-W2CPay-Delivery": "dlv_00000000000000000000000000000003" }, rawBody: validBody, secretForVersion: () => webhookSecret, now: Number(webhookTimestamp) }));
  const bodyWithDelivery = `{"id":"evt_00000000000000000000000000000003","type":"payment.paid","created_at":"${webhookCreatedAt}","delivery_id":"whd_00000000000000000000000000000001","data":{"invoice_version":1}}`;
  assert.throws(() => verifyWebhook({ headers: webhookHeaders(bodyWithDelivery), rawBody: bodyWithDelivery, secretForVersion: () => webhookSecret, now: Number(webhookTimestamp) }));
});

test("webhook invoice_version stays inside the JavaScript safe-integer boundary", () => {
  const maximumBody = webhookBody("evt_00000000000000000000000000000004", { invoice_version: 9007199254740991 });
  assert.equal(verifyWebhook({ headers: webhookHeaders(maximumBody), rawBody: maximumBody, secretForVersion: version => version === 3 ? webhookSecret : undefined, now: Number(webhookTimestamp) }).invoiceVersion, Number.MAX_SAFE_INTEGER);

  const aboveMaximumBody = `{"id":"evt_00000000000000000000000000000005","type":"payment.paid","created_at":"${webhookCreatedAt}","data":{"invoice_version":9007199254740992}}`;
  assert.throws(() => verifyWebhook({ headers: webhookHeaders(aboveMaximumBody), rawBody: aboveMaximumBody, secretForVersion: () => webhookSecret, now: Number(webhookTimestamp) }));
});

test("webhook raw body accepts 131072 bytes and rejects 131073 bytes", () => {
  const maximumBody = webhookBodyWithExactBytes(131072);
  assert.equal(verifyWebhook({ headers: webhookHeaders(maximumBody), rawBody: maximumBody, secretForVersion: () => webhookSecret, now: Number(webhookTimestamp) }).invoiceVersion, 1);

  const oversizedBody = webhookBodyWithExactBytes(131073);
  assert.throws(() => verifyWebhook({ headers: webhookHeaders(oversizedBody), rawBody: oversizedBody, secretForVersion: () => webhookSecret, now: Number(webhookTimestamp) }));
});

test("webhook enforces the exact dated V1 envelope and canonical UTC created_at", () => {
  const eventId = "evt_00000000000000000000000000000006";
  const rejectsBody = rawBody => assert.throws(() => verifyWebhook({ headers: webhookHeaders(rawBody), rawBody, secretForVersion: () => webhookSecret, now: Number(webhookTimestamp) }));
  assert.equal(verifyWebhook({ headers: webhookHeaders(webhookBody(eventId, { invoice_version: 1 }, "2026-07-28T15:20:00.1Z")), rawBody: webhookBody(eventId, { invoice_version: 1 }, "2026-07-28T15:20:00.1Z"), secretForVersion: () => webhookSecret, now: Number(webhookTimestamp) }).eventId, eventId);
  rejectsBody(`{"id":"${eventId}","type":"payment.paid","data":{"invoice_version":1}}`);
  rejectsBody(`{"id":"${eventId}","type":"payment.paid","created_at":"${webhookCreatedAt}","extra":true,"data":{"invoice_version":1}}`);
  rejectsBody(`{"id":"${eventId}","type":"payment.paid","created_at":"${webhookCreatedAt}","data":{"invoice_version":1,"delivery_id":"${webhookDeliveryId}"}}`);
  rejectsBody(`{"id":"${eventId}","type":"payment.paid","created_at":"${webhookCreatedAt}","data":{"invoice_version":1,"cumulative_funding_contract_version":2}}`);
  for (const invalidCreatedAt of ["2026-07-28T15:20:00Z", "2026-07-28T15:20:00.1234567Z", "2026-07-28T15:20:00.1+00:00", "2026-02-30T15:20:00.1Z", "0000-01-01T00:00:00.1Z"]) {
    rejectsBody(webhookBody(eventId, { invoice_version: 1 }, invalidCreatedAt));
  }
});

test("webhook rejects duplicate JSON names recursively after escape decoding", () => {
  const eventId = "evt_00000000000000000000000000000007";
  const prefix = `{"id":"${eventId}","type":"payment.paid","created_at":"${webhookCreatedAt}",`;
  const duplicates = [
    `{"id":"${eventId}","id":"${eventId}","type":"payment.paid","created_at":"${webhookCreatedAt}","data":{"invoice_version":1}}`,
    `${prefix}"data":{"invoice_version":1,"invoice_version":1}}`,
    `{"id":"${eventId}","\\u0069d":"${eventId}","type":"payment.paid","created_at":"${webhookCreatedAt}","data":{"invoice_version":1}}`,
    `${prefix}"data":{"invoice_version":1,"nested":{"name":"a","\\u006eame":"b"}}}`,
  ];
  for (const rawBody of duplicates) {
    assert.throws(() => verifyWebhook({ headers: webhookHeaders(rawBody), rawBody, secretForVersion: () => webhookSecret, now: Number(webhookTimestamp) }));
  }
});

test("webhook JSON nesting and Secret Version use bounded platform contracts", () => {
  const eventId = "evt_00000000000000000000000000000008";
  let maximumDepthValue = 0;
  for (let index = 0; index < 30; index++) maximumDepthValue = { next: maximumDepthValue };
  const maximumDepthBody = webhookBody(eventId, { invoice_version: 1, nested: maximumDepthValue });
  assert.equal(verifyWebhook({ headers: webhookHeaders(maximumDepthBody, "payment.paid", "4294967295"), rawBody: maximumDepthBody, secretForVersion: version => version === 4294967295 ? webhookSecret : undefined, now: Number(webhookTimestamp) }).secretVersion, 4294967295);

  const tooDeepBody = webhookBody(eventId, { invoice_version: 1, nested: { next: maximumDepthValue } });
  assert.throws(() => verifyWebhook({ headers: webhookHeaders(tooDeepBody), rawBody: tooDeepBody, secretForVersion: () => webhookSecret, now: Number(webhookTimestamp) }));
  assert.throws(() => verifyWebhook({ headers: webhookHeaders(maximumDepthBody, "payment.paid", "4294967296"), rawBody: maximumDepthBody, secretForVersion: () => webhookSecret, now: Number(webhookTimestamp) }));
});
