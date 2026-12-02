# W2C Crypto Pay for WooCommerce

Minimum secure integration for WooCommerce 8+ and PHP 8.1+.

Install the directory as a plugin, activate it, then configure the gateway under
WooCommerce payment settings. Register the HTTPS webhook URL
`https://STORE/wp-json/w2cpay/v1/webhook` as a W2C Pay Endpoint and copy its
canonical 43-character unpadded base64url Webhook Secret into the plugin
settings exactly as disclosed once by the W2C Pay admin API.

Security properties:

- Payment Intent creation uses the canonical nested `pricing` and
  `payment_method` contract; the plugin never sends the rejected legacy
  top-level `amount/currency/network/asset` shape;
- the plugin omits WooCommerce's per-order return URL because the gateway only
  accepts the Store's preconfigured exact HTTPS success URL;
- checkout return URLs never mark an order paid;
- the exact webhook body is authenticated before JSON parsing;
- timestamp, protocol version and single-value security headers are enforced;
- webhook Secret Version selects exactly the configured current or grace secret;
- the configured Webhook Secret must be canonical 43-character unpadded
  base64url encoding of exactly 32 raw bytes; the plugin decodes those raw bytes
  for HMAC and rejects padding, wrong length, alphabet and non-canonical forms;
- API Secret keeps its separate existing string-HMAC semantics and is never
  base64url-decoded by the Webhook verifier;
- endpoint-specific Delivery ID is authenticated in its header, while Invoice
  Version is read from the immutable Event data snapshot;
- Event ID is exactly `evt_[0-9a-f]{32}`, Delivery ID is exactly
  `whd_[0-9a-f]{32}`, and the Event JSON top level cannot contain `delivery_id`;
- Invoice Version must be a JSON integer in `1..9007199254740991`; numeric
  strings and values outside the cross-language safe range are rejected;
- a Delivery Inbox and separate immutable Event registry distinguish exact
  Delivery replay from the same Event delivered under a new Delivery ID;
- the locally generated external order ID is persisted with the Invoice binding
  and must exactly equal signed `data.order_id` at both receive and worker time;
- Invoice Version is monotonic; a lower stale event is durably recorded and
  ACKed but cannot fence a newer applied PAID command;
- a same-version paid Event fork or higher-version `payment.paid` with invalid
  paid facts atomically blocks only unclaimed READY/PENDING fulfillment work;
  claimed, running, completed and failed work is never rewritten;
- `payment.paid` creates a durable once-only command; the HTTP webhook handler
  does not directly run merchant fulfillment;
- confirmed payment leaves the WooCommerce order `on-hold` and records
  `_w2cpay_payment_confirmed` / `_w2cpay_fulfillment_ready`; this avoids
  third-party plugins treating `processing` or `completed` as an automatic
  fulfillment instruction;
- only a newer applied non-paid snapshot can fence an unclaimed PAID command;
  manual review, overpayment, refund and cancellation create a separate hold
  command;
- the worker rechecks Invoice, external order ID, projection, facts and current
  local state; cancelled, refunded, failed, processing and completed orders are
  never resurrected to `on-hold` and never gain a fulfillment-ready marker;
- only `payment.paid` creates a Fulfillment ACK; it uses a durable outbox and
  the same Merchant HMAC protocol;
- ACK jobs use leased, token-fenced claims and a recurring queue sweep so a
  crash between database commit and task scheduling is recoverable;
- paid eligibility requires authenticated `status=PAID` and
  `funding_outcome=EXACT`, rechecked by the asynchronous command claim.

Use separate API keys during rollout if operational policy separates
`payment_intent.create` and `fulfillment.ack` permissions.

## Isolated HTTP/E2E

The repository suite at `tests/e2e/woocommerce/run.ps1` provisions disposable
MariaDB, WordPress, WP-CLI and WooCommerce containers and drives the real REST
endpoint. It covers Delivery/Event replay, stale-version isolation, order binding,
worker terminal-state fences and transactional rollback under missing persistence
tables. See the repository fixture README for its exact-label cleanup contract.
