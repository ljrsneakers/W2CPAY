import test from "node:test";
import assert from "node:assert/strict";
import {
  tokenFromPath,
  validateSnapshot,
  remainingSeconds,
  formatClock,
  STATUS_COPY,
} from "../src/core.js";
const token = "w2c_ck_" + "A".repeat(43);
const snapshot = {
  success: true,
  data: {
    invoice_no: "inv_public",
    order_id: "ORDER-1",
    status: "PENDING",
    payment_success: false,
    fulfillment_confirmed: false,
    network: "TRON",
    network_label: "TRON (TRC20)",
    asset: "USDT",
    address: "TAddress",
    expected_amount: "100.0001",
    received_amount: "0",
    pricing_amount: "99.99",
    pricing_currency: "EUR",
    expires_at: "2026-08-02T10:00:00Z",
    paid_at: null,
    merchant: { name: "Merchant" },
    store: { name: "Store", logo_url: null },
    return_url: "https://shop.example/order",
    transactions: [],
  },
};
test("accepts only canonical token path", () => {
  assert.equal(tokenFromPath("/checkout/" + token), token);
  for (const p of [
    "/checkout/" + token + "/",
    "/checkout/" + token + "?x=1",
    "/checkout/nope",
  ])
    assert.equal(tokenFromPath(p), null);
});
test("strictly validates checkout snapshot and payment semantics", () => {
  assert.ok(validateSnapshot(snapshot));
  assert.equal(
    validateSnapshot({
      ...snapshot,
      data: { ...snapshot.data, expected_amount: "NaN" },
    }),
    null,
  );
  assert.equal(
    validateSnapshot({
      ...snapshot,
      data: { ...snapshot.data, status: "OVERPAID", payment_success: true },
    }),
    null,
  );
  assert.equal(
    validateSnapshot({
      ...snapshot,
      data: { ...snapshot.data, status: "PAID", payment_success: false },
    }),
    null,
  );
  assert.equal(
    validateSnapshot({
      ...snapshot,
      data: { ...snapshot.data, return_url: "javascript:alert(1)" },
    }),
    null,
  );
});
test("countdown never becomes negative", () => {
  assert.equal(
    remainingSeconds(
      "2026-08-02T10:00:00Z",
      Date.parse("2026-08-02T09:59:00Z"),
    ),
    60,
  );
  assert.equal(
    remainingSeconds(
      "2026-08-02T10:00:00Z",
      Date.parse("2026-08-02T10:01:00Z"),
    ),
    0,
  );
  assert.equal(formatClock(3661), "01:01:01");
});
test("paid and exception copy never claims fulfillment", () => {
  assert.match(STATUS_COPY.PAID.join(" "), /不表示.*发货|不表示.*履约/);
  for (const s of ["OVERPAID", "MANUAL_REVIEW"])
    assert.doesNotMatch(STATUS_COPY[s][0], /成功|已完成/);
});
