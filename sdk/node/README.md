# W2C Crypto Pay Node.js / TypeScript SDK

Node.js 20+、运行时零第三方依赖。提供 `createPaymentIntent`、API HMAC 签名和严格 Webhook raw-body 验签；金额必须传字符串。

```js
import { W2CPayClient } from "@w2cpay/sdk";
const client = new W2CPayClient({ baseUrl: process.env.W2CPAY_URL, apiKey: process.env.W2CPAY_API_KEY, apiSecret: process.env.W2CPAY_API_SECRET });
const result = await client.createPaymentIntent({ order_id: "ORDER-1001", pricing: { currency: "BTC", amount: "0.00125" }, payment_method: { network: "TRON", asset: "USDT" } }, { idempotencyKey: "order-1001-create-payment" });
```

失败重试必须保留相同业务 body 和 Idempotency-Key；SDK 每次调用会生成新的 timestamp、nonce 和签名。Webhook 必须将 HTTP 原始字节按 UTF-8 字符串传入，禁止先 JSON parse/re-serialize；原始 body 上限与平台一致为 131072 bytes。`data.invoice_version` 必须是 `1..9007199254740991` 的 JSON safe integer，Secret Version 必须在平台 `uint32` 范围 `1..4294967295`。

`secretForVersion` 必须返回管理 API 创建或轮换 Endpoint 时一次性披露的 canonical 43 字符无填充 base64url Webhook Secret。它编码恰好 32 个随机原始字节；SDK 会严格解码并使用原始字节计算 HMAC。42/44 字符、`=` padding、非 base64url alphabet 和非 canonical 编码均 fail closed。这个规则只适用于 Webhook Secret，不改变 API Secret 的字符串签名语义。

Event ID 必须是 `evt_` 加 32 个小写十六进制字符，Delivery ID 必须是 `whd_` 加 32 个小写十六进制字符。当前 `2026-07-28` V1 JSON 顶层必须恰好是 `id/type/created_at/data`；`created_at` 只能是 UTC `Z` 的 RFC3339，且必须带 1 到 6 位小数秒。Delivery ID 只存在于 `X-W2CPay-Delivery`，顶层和 `data` 均不得包含 `delivery_id`。当前 V1 一旦看到 `data.cumulative_funding_contract_version` 会 fail closed，不能把未来 V2 当作 V1。

验签器在 JSON decode 前以有界语法解析器递归检查所有对象，最大嵌套 32 层；同层重复键以及转义后等价的键（例如 `id` 与 `\u0069d`）全部拒绝。反向代理仍必须在进入 Node 前拒绝重复/合并 Header。Secret 只从 Secret Manager 或环境注入，禁止记录。

运行 `npm test && npm run pack:check`。
