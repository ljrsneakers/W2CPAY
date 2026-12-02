# API 清单、协议约束与账单状态机

实现状态：除本文明确标为“已接通”的八个管理员认证/当前用户/Step-up 端点、
六个 Merchant/Store/API Key metadata GET、六个 Merchant/Store 受控写、两个
API Key 生命周期 POST 端点、商户 `POST /api/v1/auth/probe` 安全边界探针和
`POST /api/v1/payment-intents` 首张待支付账单创建切片外，本文件描述的是目标
契约。当前已接通
`GET /api/admin/v1/auth/csrf` 以及 login、MFA verify、refresh、logout 四个
POST 路由、`/me`、两个 Step-up POST 路由和 5.2 节列出的十四个租户路由；
认证、`/me`、租户只读路径与八个受控写端点的真实 PostgreSQL/Redis HTTP E2E
已通过，Step-up 的数据库、服务和 HTTP 安全测试已通过。仅初始 Super Admin 的 bootstrap-only
离线 TOTP enrollment 已落地；常规/后续 enrollment、恢复码、离线重置、
PaymentIntent 查询/取消/reissue、Checkout 公共查询与页面及 Webhook 投递尚未
实现。v27 已接通受限 Watcher 的双 upstream shadow TRON 交易扫描，它自身只生成
source-neutral 候选与 finality probe。v28 已接通独立 DB-only Matcher：
`w2cpay_matcher_login` 只能调用 finality batch 和 finalized exact-match 两个窄
函数；符合全部证据 Guard 的单笔足额 Transfer 会建立 `CONFIRMED` Allocation，
并在同一匹配事务写 `DETECTED→CONFIRMING→PAID`、History 与 Outbox。该切片没有
增加商户/公开 API，也没有实现少付、多付、分次、迟付/取消后付款、reorg/额外
付款 reconciliation 或 Webhook 网络投递。v25 已建立 fail-closed 的 finality
协议/数据库证据边界；单进程 `finality-attestor` binary、严格配置、采集 runner
和 readiness 也已实现并测试。Readiness 不把启动成功或空 claim 当作 Provider
健康；Provider failure 后的空队列不能恢复绿色，必须由后续成功持久化的真实
observation 恢复。没有 due probe 的新/长期空闲实例因此可能保持 not-ready；
这属于保守可用性限制，不是 Provider 健康证据。默认关闭的 Compose A/B profile
只提供两个容器槽位、不同命名 DSN Secret 和分开的 outward-facing bridge；
真实 Provider Group/LOGIN/DSN、宿主机目的地址限制与独立性证明尚未接线，不能
形成双来源付款证明。创建接口只产生初始
`PENDING` Invoice，不代表付款成功。不得把其他目标路由理解为当前可用 API。

## 1. API 设计原则

- 当前 PaymentIntent 契约源为 OpenAPI 3.1.0，SDK、示例、Mock 和契约测试应从
  同一文件生成或校验。
- 公共 API 版本前缀固定 `/api/v1`；Admin 使用 `/api/admin/v1`。
- 金额只能是普通十进制字符串。
- 订单计价使用 `pricing`，且 Pricing Currency Registry 同时允许 `FIAT` 与
  `CRYPTO`；链上 settlement asset 使用独立的 `payment`/`payment_method`，
  禁止用一个含糊的 `amount/currency` 同时表达两者。
- Merchant/Checkout/Webhook 对外只使用 `payment_id`、`invoice_no`、
  `event_id`、`delivery_id`，不暴露数据库 UUID。受认证的 Admin `/me` 当前将
  user/session/merchant UUIDv7 作为不透明管理标识返回，但它们绝不是授权
  scope；服务端仍从实时 binding 解析 scope。
- 所有时间返回 RFC 3339 UTC；Store UI 可按 Merchant IANA 时区展示。
- 创建类接口接受 `Idempotency-Key`；高风险 Admin 命令接受资源版本和 MFA step-up。
- 列表使用 opaque cursor，不使用高 offset 扫描大表。
- 错误返回稳定机器码、可读信息和 `request_id`，不泄露 Secret、SQL 或 Provider 响应。
- Store API 无浏览器 CORS；Checkout API 同源；当前 Admin 浏览器流程也只支持
  同源。Admin 状态修改请求校验精确后台 Origin，但 credentialed 跨域 CORS
  尚未实现。

当前契约文件使用 OpenAPI 3.1.0：
[OpenAPI Specification 3.1.0](https://spec.openapis.org/oas/v3.1.0.html)。

## 2. 资源模型

### 2.1 创建 Payment Intent

`POST /api/v1/payment-intents`

请求头：

```http
X-API-Key: w2c_pk_live_abcdefghijklmnopqrstuvwxyz234567
X-Timestamp: 1785231600
X-Nonce: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
X-Signature: v1=0000000000000000000000000000000000000000000000000000000000000000
Idempotency-Key: idem_01K4M7Z6Y2A3B4C5D6E7F8G9
Content-Type: application/json
```

上面的全零 Nonce/Signature 只用于展示字段形状，不能作为真实凭据；生产 Nonce
必须来自 32-byte CSPRNG，Signature 必须使用 Store API Secret 计算。

请求：

```json
{
  "order_id": "W2C-20260728-10001",
  "pricing": {
    "currency": "USD",
    "amount": "129.99"
  },
  "payment_method": {
    "network": "TRON",
    "asset": "USDT"
  },
  "description": "Order W2C-20260728-10001",
  "return_url": "https://shop.example.com/order/success",
  "expires_in": 900,
  "metadata": {
    "customer_id": "10028"
  }
}
```

`pricing.currency` 是 Currency Registry 中任意已启用计价币种，其 `kind` 可以
是 `FIAT` 或 `CRYPTO`，例如 USD、EUR、CNY、USDT、BTC、ETH。它只表达订单
计价单位，不等于 settlement asset；后者由独立的 `payment_method` 选择。
是否可用取决于两者之间的有效报价路径。V1 的实际收款方式只启用 TRON +
USDT。

若订单本身以 USDT 计价：

```json
{
  "order_id": "W2C-USDT-10002",
  "pricing": {
    "currency": "USDT",
    "amount": "100"
  },
  "payment_method": {
    "network": "TRON",
    "asset": "USDT"
  }
}
```

系统使用受信的 `USDT/USDT = 1` 报价快照，再应用配置加价和唯一尾数。

成功响应：

```json
{
  "success": true,
  "data": {
    "payment_id": "pi_01K4M7Z6Y2A3B4C5D6E7F8G9HJ",
    "invoice_no": "inv_01K4M7Z6Y2A3B4C5D6E7F8G9HK",
    "attempt_no": 1,
    "order_id": "W2C-20260728-10001",
    "status": "PENDING",
    "invoice_version": 1,
    "pricing": {
      "currency": "USD",
      "amount": "129.99"
    },
    "payment": {
      "network": "TRON",
      "standard": "TRC20",
      "asset": "USDT",
      "contract": "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
      "address": "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE",
      "base_amount": "130.0000",
      "expected_amount": "130.0007",
      "received_amount": "0",
      "confirmed_amount": "0"
    },
    "quote": {
      "rate": "0.99992308",
      "rate_direction": "pricing_units_per_payment_unit",
      "source": "composite",
      "expires_at": "2026-07-28T15:20:00Z",
      "locked_at": "2026-07-28T15:18:00Z",
      "amount_locked": true
    },
    "expires_at": "2026-07-28T15:30:00Z",
    "checkout_url": "https://pay.example.com/checkout/w2c_ck_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
  },
  "request_id": "req_0123456789abcdef0123456789abcdef"
}
```

这里的示例 rate 仅展示字段方向，不代表实际市场报价。`quote.expires_at` 是该报价最晚可被创建事务消费的历史截止时间；`amount_locked=true` 后，Invoice 金额锁定到其自身 `expires_at`，Checkout 不重新报价。
示例中的 `return_url` 必须已经与 Store 的 `success_url` 精确配置一致。当前尚未
部署 Webhook Endpoint 管理聚合，所以创建请求不得提交非空
`webhook_endpoint_id`，也不接受任意 `callback_url`。

### 2.2 兼容性

如果后续需要兼容早期调用方的顶层 `amount/currency/network/asset`，应在独立兼容路由或 SDK adapter 中映射到上述模型，不能让核心领域同时维护两套语义。OpenAPI V1 的规范模型以 `pricing` 和 `payment_method` 为准。

## 3. 商户签名 API 清单

v23 当前接通以下两个 Store HMAC 路由。两者都要求五个严格单值 Header，
成功认证会先在独立数据库事务中持久化消费 Nonce：

| Method | Path | 权限 | 幂等 | 状态/说明 |
|---|---|---|---|---|
| POST | `/api/v1/auth/probe` | `payment_intent.create` | Header 必填但不创建业务资源 | 只返回认证事实；不创建 PaymentIntent/Invoice，也不是付款查询 |
| POST | `/api/v1/payment-intents` | `payment_intent.create` | 强制 | 创建或重放首个 `PENDING` Intent/Invoice、Quote 快照、钱包/金额 reservation、History 和 Outbox |

五个 Header 是 `X-API-Key`、`X-Timestamp`、`X-Nonce`、`X-Signature` 和
`Idempotency-Key`。认证事务提交后，PaymentIntent Tx-A 和 Tx-B 都重新校验
API Key、Merchant、Store 的 UUID/version/status 绑定；认证后被撤销或停用会在
数据库重检处 fail closed。业务失败不会回滚已经消费的 Nonce，客户端应保留
原 `Idempotency-Key`，换用新的 Timestamp 和 Nonce 重试。

下表是后续商户业务 API 的目标契约，当前尚未接通：

| Method | Path | 权限 | 幂等 | 说明 |
|---|---|---|---|---|
| GET | `/api/v1/payment-intents/{payment_id}` | `invoice.read` | 否 | 查询当前 Invoice 快照 |
| GET | `/api/v1/payment-intents/by-order/{order_id}` | `invoice.read` | 否 | 按 Store 外部订单号查询 |
| POST | `/api/v1/payment-intents/{payment_id}/cancel` | `invoice.cancel` | 强制 | 仅无资金 PENDING 可取消 |
| POST | `/api/v1/payment-intents/{payment_id}/reissue` | `payment_intent.create` | 强制 | EXPIRED/CANCELLED 且安全 Guard 下创建下一 Invoice attempt |
| GET | `/api/v1/payment-intents/{payment_id}/invoices` | `invoice.read` | 否 | 查询全部 attempt；当前 attempt 明确标记 |
| GET | `/api/v1/invoices/{invoice_no}` | `invoice.read` | 否 | 查询计价、支付、状态和时间 |
| GET | `/api/v1/invoices/{invoice_no}/transactions` | `invoice.read` | 否 | 只返回已绑定链事件 |
| GET | `/api/v1/capabilities` | `capability.read` | 否 | 可用计价币种、收款资产、网络和限制 |

当前 Webhook Endpoint 聚合尚未部署，因此非空 `webhook_endpoint_id` 返回
`422 WEBHOOK_ENDPOINT_NOT_ALLOWED`，未知字段 `callback_url` 由严格 JSON
Schema 返回 `400 INVALID_REQUEST`。未来启用 Endpoint 后，
`webhook_endpoint_id` 必须属于当前 Store；若兼容层保留 `callback_url`，它也
只能与 Store 已启用 endpoint 的规范化 URL 精确匹配，不能只做域名后缀匹配。

取消命令必须带 `expected_invoice_version`，避免与刚检测到的转账竞态。普通创建遇到同一 external order 的 EXPIRED/CANCELLED 账单返回现有资源及 `REISSUE_REQUIRED` 提示，不隐式重开；reissue 使用新的 Idempotency-Key、新 Quote、Checkout、地址/尾数并保留同一 payment_id/order_id。

## 4. Checkout API

| Method | Path | 说明 |
|---|---|---|
| GET | `/checkout/{checkout_token}` | 返回 Checkout SPA/HTML |
| GET | `/api/v1/checkout/{checkout_token}` | 最小账单快照 |
| GET | `/api/v1/checkout/{checkout_token}/status` | 短轮询状态、金额和 tx 摘要 |
| GET | `/api/v1/checkout/{checkout_token}/events` | 可选 SSE；V1.1 启用 |

Checkout 返回字段：

- Store 品牌、订单号；
- `pricing.currency/amount`；
- `payment.network/standard/asset/contract`；
- 地址、base/expected/received/confirmed amount；
- status、funding_outcome、`attempt_no/invoice_version`、expires_at；
- 已公开交易的 txid、金额和 confirmation status；
- 成功后的 allowlisted return URL。

Checkout 不返回：

- Merchant/Store/API Key 内部 ID；
- metadata、客户 IP、Webhook URL、Secret；
- Provider URL、扫描 cursor、后台备注；
- 任何允许客户端“确认已支付”的写接口。

响应头：

```http
Cache-Control: no-store, private
Referrer-Policy: no-referrer
Content-Security-Policy: default-src 'self'; img-src 'self' data:; ...
X-Content-Type-Options: nosniff
```

页面不加载第三方二维码、统计脚本或商户自定义 JavaScript。Token/IP 双维度限流；Token 不进入 access log。Checkout 倒计时只使用 Invoice `expires_at`，绝不能因 Quote 到期重新计算金额。

## 5. 管理 API

本节同时列出当前已接通的认证端点和后续目标 HTTP 契约，须以表内状态为准。
当前已实现
`000008`–`000020` 的 Session/refresh、管理员密码阶段、TOTP challenge、
hash-only pre-auth/refresh/logout、初始管理员离线 TOTP 激活与专用
Auth/bootstrap principal、credential-version-bound Session 与 API-only
access validator、hash-only Step-up challenge/一次性 grant、API Key
create-once/revoke 数据库边界，以及
纯 Go access token、refresh carrier、Argon2id/TOTP/AEAD、Cookie/Origin/CSRF、
组合 MFA/refresh state-change validator、RBAC evaluator、实时 PostgreSQL
grant resolver 和 Redis fail-closed 限流器。这里完成的 enrollment 仅限初始
Super Admin、bootstrap-only、本地交互式的一次性操作；常规 enrollment、恢复码
和离线重置尚未实现。八个认证/当前用户/Step-up handler 已在
`cmd/api/main.go` 接通：access middleware 每次使用 API pool 复核实时 Session
并读取当前 RBAC/角色快照，Auth pool 仅用于 login/MFA/refresh/logout 及
Step-up credential 操作。普通 `/me` 不需额外 permission；六个租户只读路由
分别要求 `merchant.read`、`store.read` 或 `api_key.read`，八个受控写路由
要求精确的 `merchant.write`、`store.write`、`api_key.create` 或
`api_key.revoke`。基础认证、`/me`、租户只读路径与八个受控写端点的完整真实
HTTP E2E 已通过；Step-up 的数据库、服务和 HTTP 安全测试已通过。当前
Merchant/Store create、核心配置 PUT、activate 和 API Key
create/revoke 会在同一数据库事务中消费 grant；签发 proof 本身仍不修改业务
状态，也不能授权其他 mutation。`000021` 和
`internal/merchantauth` 属于独立的 Store API HMAC 边界，不使用管理员
Session/CSRF；当前仅保护 3 节列出的 probe。

### 5.1 认证与当前用户

| Method | Path | 状态 | 说明 |
|---|---|---|---|
| GET | `/api/admin/v1/auth/csrf` | 已接通 | 同源浏览器 CSRF bootstrap |
| POST | `/api/admin/v1/auth/login` | 已接通 | 密码验证、失败限制 |
| POST | `/api/admin/v1/auth/mfa/verify` | 已接通 | 完成绑定 challenge 的 TOTP；成功 time step 一次性消费 |
| POST | `/api/admin/v1/auth/refresh` | 已接通 | 轮换 refresh token |
| POST | `/api/admin/v1/auth/logout` | 已接通 | 撤销当前会话 |
| POST | `/api/admin/v1/auth/step-up-challenges` | 已接通 | Bearer + 实时 Session/RBAC；创建绑定 action/resource/body hash 的一次性 challenge |
| POST | `/api/admin/v1/auth/step-up-challenges/verify` | 已接通 | Bearer + 实时 Session/RBAC + 独立 binding Cookie；验证 TOTP 并签发短期一次性 proof |
| GET | `/api/admin/v1/me` | 已接通 | Bearer + 实时 Session/RBAC；返回当前用户、Session、角色和权限，无额外 permission |
| GET | `/api/admin/v1/me/sessions` | 目标 | 活跃会话 |
| DELETE | `/api/admin/v1/me/sessions/{session_no}` | 目标 | 撤销会话 |

密码阶段需要 TOTP 时，只返回一次性 256-bit pre-auth carrier，并设置另一个
独立 256-bit client-binding carrier 的 `Secure; HttpOnly; SameSite=Strict`
`__Host-` Cookie；不得向客户端暴露数据库 challenge UUID。pre-auth carrier
只允许出现在 no-store 响应和 MFA verify 请求体/单值认证头，不得进入 URL、
Cookie、访问日志或 referrer；binding carrier 不进入 JSON。MFA verify 必须
同时提交二者，数据库仅保存 SHA-256 摘要，并由专用 Auth principal 原子消费
challenge、TOTP timestep 和创建 Session。错误响应不区分 carrier、binding、
账号或 TOTP 哪一项错误。

当前 refresh handler 只把 presented carrier 计算为 SHA-256 摘要，并调用
已落地的 hash-only 数据库边界；不会从客户端或 access token 向函数传入
Session/Family scope。PostgreSQL 根据摘要解析并按 Session→token 顺序锁定，
成功轮换后返回 user/session/family 和受 Session 绝对期限约束的实际 refresh
expiry；该 expiry 规范为 UTC 整秒，Cookie 必须使用数据库返回值，不能使用
调用方请求期限。USED、已 replacement 或 REVOKED carrier 再出现都会原子
撤销 active family、标记 Session `COMPROMISED`、写安全事件并要求重新登录。
该路由已接通；完整真实 HTTP E2E 已通过。

当前 logout handler 同样只散列 presented refresh carrier，并调用
`000013` 已落地的
`auth.revoke_admin_session_by_refresh_hash(bytea, inet, bytea)`；客户端不能传入
user/session/family/reason。函数固定使用 `LOGOUT`，按 Session→token 锁序复核
scope，并且只返回状态、不返回身份。已知 ACTIVE、USED、REVOKED 或 EXPIRED
carrier 均只能撤销所属 Session；重复 logout 必须保持幂等，不能触发 refresh
reuse compromise 或重复终态事件。该 Gin 路由已接通；完整真实 HTTP E2E
已通过。

Step-up challenge 请求不得携带内部数据库 ID。当前 action registry 精确接受
九个 action：尚无最终业务 handler 的
`invoice.resolve_no_valid_payment + INVOICE + invoice_no`；Merchant/Store 的
create、configuration update、activate；以及 API Key create/revoke。资源引用
分别使用固定 collection reference、`merchant_no`、`merchant_no/store_no` 或
`merchant_no/store_no/key_id`。服务端解析固定 collection UUID 或目标
Merchant/Store/API Key/Invoice 内部 UUID 与当前 scoped permission，再对最终
高风险请求的精确 raw body SHA-256 构建域隔离摘要。前两个 Tenant create
action 的 challenge 请求为：

```json
{
  "action": "merchant.create",
  "resource_type": "MERCHANT_COLLECTION",
  "resource_ref": "merchant_collection",
  "request_body_sha256": "64-lowercase-hex-characters"
}
```

```json
{
  "action": "store.create",
  "resource_type": "MERCHANT",
  "resource_ref": "m_01KXXXXXXXX",
  "request_body_sha256": "64-lowercase-hex-characters"
}
```

成功创建返回一次性 `challenge_token` 和数据库权威 `expires_at`，并设置独立的
`Secure; HttpOnly; SameSite=Strict`、host-only
`__Host-w2cpay_step_up_binding` Cookie。challenge token 只放 JSON body，不放
URL/Cookie；数据库只保存 token 与 binding 的 SHA-256。challenge 最长 5 分钟、
最多 5 次 TOTP 尝试。验证接口 body 为
`{"challenge_token":"...","code":"123456"}`；成功 TOTP timestep、
challenge 消费和最长 2 分钟的一次性 grant 在 PostgreSQL 中原子提交，响应只
显示一次 proof carrier。错误不区分未知、过期、错误 binding、错误 TOTP 或
已消费 challenge；畸形 carrier 也走统一数据库拒绝路径。

`000016` 的 grant 绑定 user、Session、来源 IP、浏览器 binding、action、内部
resource UUID 和最终请求摘要。runtime 不能直接读取 grant 表，也不能调用
owner-only `auth.consume_admin_step_up_grant`。`000018` 的两个 create-only
函数、`000019` 的四个配置/激活函数和 `000020` 的 API Key create/revoke 已在各自
owner-owned `SECURITY DEFINER` 业务函数内先消费 grant，并与业务状态变更、
当前 scoped permission 复核、哈希幂等 claim 和审计在同一个 PostgreSQL 事务
中提交；challenge 创建时的 RBAC 快照不能替代消费时授权。未来其他命令仍须
采用相同模式，并按领域加入状态历史及 Outbox。
仅在 middleware 预检查 proof 再另起事务修改业务数据是不合格的。旧
`payments.resolve_manual_review_no_valid_payment(...)` 的 API EXECUTE 已撤销，
且仍无替代的 Invoice handler。

`GET /api/admin/v1/me` 只接受严格单值 Bearer access token。middleware 使用
业务 API pool 调用 `000015` 的窄
`auth.validate_admin_access_session(user_id, session_id)`，验证 Session 仍
ACTIVE、未撤销/compromise/过期、MFA 仍有效、账号仍 ACTIVE/未锁定且
`credential_version` 未变化；随后从 PostgreSQL 读取该请求的当前
Platform/Merchant 角色与 permission 快照。角色和权限不从 token、query、
header 或 body 恢复。账号、Session、MFA、角色、binding、Merchant 状态或 grant
撤销会在下一请求生效。普通 `/me` 仅需认证，不额外要求某个 permission；业务
资源必须在同一 middleware 上声明精确 permission 和服务端解析的 Merchant
scope，不能信任客户端传入 scope。Auth pool 不能执行 access validator，也不
用于 RBAC 查询。

原八个认证/会话/Step-up endpoint 已接入浏览器安全边界。CSRF bootstrap 要求
`Sec-Fetch-Site: same-origin`；login、MFA、refresh 和 logout 把 POST、精确
Origin、双提交 CSRF 与相应 carrier 约束收敛到对应入口；Step-up challenge/
verify 还要求有效 Bearer、实时 Session/RBAC，并使用独立 browser binding
Cookie。当前没有 credentialed
跨域 CORS，因此必须同源部署 Admin 前端与 Admin API。登录和 MFA 已接入使用
独立 32-byte 密钥的 Redis 原子多维限流，Step-up 也已接入 challenge/user/
Session/IP/global 多维限流，依赖不可用时 fail closed；refresh、device policy、
指标/容量与浏览器 CORS/CSP 测试仍是后续任务。全部 MFA
操作默认使用 10 秒 deadline；Access TTL 最多 15 分钟，Session TTL 最多 31 天。

### 5.2 Dashboard 和业务资源

当前已接通的租户 metadata 只读 API：

| Method | Path | Permission | 状态 |
|---|---|---|---|
| GET | `/api/admin/v1/merchants` | `merchant.read` | 已接通 |
| GET | `/api/admin/v1/merchants/{merchant_no}` | `merchant.read` | 已接通 |
| GET | `/api/admin/v1/merchants/{merchant_no}/stores` | `store.read` | 已接通 |
| GET | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}` | `store.read` | 已接通 |
| GET | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys` | `api_key.read` | 已接通 |
| GET | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}` | `api_key.read` | 已接通 |

当前接通两个 create-only API：

| Method | Path | Permission | 状态 |
|---|---|---|---|
| POST | `/api/admin/v1/merchants` | Platform `merchant.write` | 已接通；只创建 `DISABLED` |
| POST | `/api/admin/v1/merchants/{merchant_no}/stores` | scoped `store.write` | 已接通；只创建 `DISABLED` |

当前还接通四个版本化配置/激活 API：

| Method | Path | Permission | 状态 |
|---|---|---|---|
| PUT | `/api/admin/v1/merchants/{merchant_no}` | Platform 或目标 Merchant `merchant.write` | 仅完整替换 `DISABLED` 核心配置 |
| POST | `/api/admin/v1/merchants/{merchant_no}/actions/activate` | Platform `merchant.write` | 仅 `DISABLED → ACTIVE` |
| PUT | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}` | Platform 或父 Merchant `store.write` | 仅完整替换 `DISABLED` 核心配置 |
| POST | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/actions/activate` | Platform 或父 Merchant `store.write` | 父 Merchant 必须 `ACTIVE`；仅 `DISABLED → ACTIVE` |

当前接通两个 API Key 生命周期 API：

| Method | Path | Permission | 状态 |
|---|---|---|---|
| POST | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys` | Platform 或父 Merchant `api_key.create` | 父 Merchant/Store 均须 `ACTIVE`；首次 `201` 只显示一次 Secret |
| POST | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}/actions/revoke` | Platform 或父 Merchant `api_key.revoke` | 不依赖父状态；`expected_version` CAS |

这些 GET 使用 Bearer access token 和实时 Session/RBAC，但没有状态修改，因此不
使用 CSRF 写请求校验。授权 scope 只从服务端 authorization snapshot 产生并在
选择资源的同一 SQL 中应用；客户端 query/header/body 不能扩大 scope。合法格式
下的不存在与跨 Merchant 访问统一 `404`。列表 `limit` 默认 50、最大 100，
`cursor` 是上一页最后一个公开 `merchant_no`、`store_no` 或 `key_id`，不暴露
UUID。API Key 响应仅含 metadata，不包含 Secret ciphertext、nonce、hash、
encryption key version；未定义强类型 allow-list 前也不返回任意
`checkout_settings` JSON。pricing currency 返回 `code` 与
`kind: FIAT | CRYPTO`，它独立于 V1 USDT-TRC20 settlement asset。

两个 POST 都只接受 `application/json` UTF-8、最大 8 KiB、无 query 或
content-encoding，并拒绝未知/重复字段、尾随 JSON、重复 carrier header/cookie
和非规范值。Merchant body 恰为：

```json
{
  "name": "Example Merchant",
  "timezone": "Asia/Shanghai",
  "default_pricing_currency": "USDT",
  "default_markup_bps": 0,
  "reason": "Initial tenant provisioning"
}
```

Store body 恰为：

```json
{
  "name": "Example Store",
  "domain": "shop.example.com",
  "default_pricing_currency": "USD",
  "matching_mode": "SHARED_EXACT",
  "invoice_ttl_seconds": 900,
  "late_payment_window_seconds": 86400,
  "markup_bps": 0,
  "reason": "Initial store provisioning"
}
```

`default_pricing_currency` 可引用启用的 `FIAT` 或 `CRYPTO` code；它不选择
settlement network/asset。最终 POST 除 Bearer 外还必须携带精确 Origin、双提交
CSRF、唯一 `X-W2CPay-Step-Up` proof、唯一 Step-up binding Cookie 和
16–128 printable-ASCII 的单值 `Idempotency-Key`。首次成功返回 `201`；同
scope/route/key 与相同 raw-body fingerprint 返回原资源、`200` 和
`X-W2CPay-Idempotent-Replayed: true`；不同 fingerprint 返回 `409`。

两个 PUT 是完整核心配置替换，不是通用 PATCH。Merchant PUT body 恰为：

```json
{
  "expected_version": 1,
  "name": "Example Merchant",
  "timezone": "Asia/Shanghai",
  "default_pricing_currency": "USDT",
  "default_markup_bps": 0,
  "reason": "Replace reviewed disabled configuration"
}
```

Store PUT body 恰为：

```json
{
  "expected_version": 1,
  "name": "Example Store",
  "domain": "shop.example.com",
  "default_pricing_currency": "USD",
  "matching_mode": "SHARED_EXACT",
  "invoice_ttl_seconds": 900,
  "late_payment_window_seconds": 86400,
  "markup_bps": 0,
  "reason": "Replace reviewed disabled configuration"
}
```

两个 activate body 恰为
`{"expected_version":2,"reason":"Activate reviewed configuration"}`。四个端点都
要求与 create 相同的 Bearer、同源 Origin、CSRF、Step-up proof/binding 和
`Idempotency-Key`。首次成功与相同原始 body 的重放均返回 `200`，重放另带
`X-W2CPay-Idempotent-Replayed: true`。`expected_version` 使用 bigint CAS；
版本冲突、非法状态、激活前置条件不足、计价币种不可用和幂等冲突使用不同的
稳定 `409` 错误码。请求体不能携带 `status`、URL、Logo、Origin/IP、API Key、
Webhook、checkout、network、asset 或 settlement 字段；这些安全域必须由未来
独立命令处理。

`ACTIVE` 只表示 Tenant 行政生命周期已启用，不表示 Store 已可收款。当前
PaymentIntent admission 会在 Tx-A/Tx-B 数据库边界重新检查 API credential 与
Tenant version/status，并在核心事务检查 pricing path、钱包实时资格和
network/asset；任一条件不足都会 fail closed。不得把上述 activate 响应当作
支付就绪证明。

API Key create/revoke 的精确请求、首次披露、幂等和 KEK/envelope 契约见
[08-api-key-lifecycle.md](08-api-key-lifecycle.md)。create body 固定包含
`permissions: ["payment_intent.create"]`、规范 `allowed_ips`、可选未来
`expires_at` 和 `reason`；首次返回 `201` 与 `api_secret`，精确 replay 返回
`200` metadata-only。revoke body 恰为 `expected_version` 和 `reason`。
v21 已实现商户 HMAC/IP/Timestamp/permission 与 PostgreSQL 权威 Nonce；v23
已把同一认证边界接到 `POST /api/v1/payment-intents`。认证事务先提交 Nonce，
随后 Tx-A/Tx-B 分别重验 API Key/Merchant/Store 的 version/status，从而闭合
认证后撤销竞态；业务失败不回滚 Nonce。同一行 grace rotation 仍未实现；轮换
必须新建 Key、切换调用方后 CAS 吊销旧 Key。

下表是完整后台的后续目标能力；其中只有上表六个 GET 和八个受控写端点已接通：

| 资源前缀 | 主要能力 |
|---|---|
| `/dashboard` | 指标摘要、趋势、最近到账和异常 |
| `/merchants` | Merchant CRUD、启停、额度和成员 |
| `/stores` | Store CRUD、品牌、支付配置、域名/IP |
| `/stores/{store_no}/webhook-endpoints` | 注册、验证、启停、Secret 轮换 |
| `/merchants/{merchant_no}/stores/{store_no}/api-keys` | 当前 metadata GET、create-once/CAS revoke；后续 HMAC、grace rotation 和更多权限 |
| `/currencies` | 计价币种注册与启停 |
| `/chain-assets` | 只读受信资产；Platform 变更需 step-up |
| `/rate-sources` | 报价源、固定价、优先级、健康 |
| `/rate-pairs` | Platform 绝对 min/max、来源数/偏差、markup、commit margin 和配置版本 |
| `/rate-quotes` | 行情和 Invoice 报价快照 |
| `/wallets` | 地址、Store 授权、控制权 challenge、Tether blacklist、隔离、限额、容量和健康 |
| `/payment-intents` | 查询和导出 |
| `/invoices` | 查询、状态历史、allocation、Review |
| `/blockchain-transactions` | 链事件、确认、匹配和原始证据摘要 |
| `/manual-review-cases` | 歧义/迟付/异常处理及“无有效付款”受控结案 |
| `/recovery` | Recovery Mode、RPO orphan transfer、receipt 证据和对账报告 |
| `/webhook-events` | 不可变事件 |
| `/webhook-deliveries` | Delivery 和 Attempt |
| `/notifications/telegram` | Channel、订阅和测试 |
| `/risk-rules` | 限额、异常规则 |
| `/users`、`/roles` | 用户、角色和权限 |
| `/audit-logs` | 只读审计 |
| `/settings` | 分 scope 设置 |
| `/health/components` | 受保护详细健康 |

所有列表默认从当前用户 scope 构造查询；Platform 全局查询也必须显式权限，不能靠前端筛选实现隔离。

### 5.3 高风险命令

不存在通用 `PATCH /invoices/{id}` 修改 status。使用明确命令：

| Method | Path | 额外要求 |
|---|---|---|
| POST | `/invoices/{invoice_no}/actions/cancel` | 无 allocation、reason、版本 |
| POST | `/invoices/{invoice_no}/actions/bind-transaction` | txid、链复验、step-up、reason |
| POST | `/invoices/{invoice_no}/actions/accept-overpayment` | 已确认金额充足、step-up、reason |
| POST | `/invoices/{invoice_no}/actions/continue-partial` | 延长允许补款窗口、step-up、reason |
| POST | `/invoices/{invoice_no}/actions/record-refund` | 退款 txid 完整复验、step-up、reason |
| POST | `/invoices/{invoice_no}/actions/resolve-no-valid-payment` | 无 allocation/金额、Watcher 追平、step-up、reason；只到 PENDING/EXPIRED/原 CANCELLED |
| POST | `/webhook-deliveries/{delivery_id}/actions/retry` | 沿用 delivery_id、权限、审计 |
| POST | `/api-keys/{key_id}/actions/revoke` | step-up、reason |
| POST | `/webhook-endpoints/{endpoint_no}/actions/rotate-secret` | step-up、一次显示 |
| POST | `/wallets/{wallet_no}/verification-challenges` | 创建域隔离、一次性控制权 challenge |
| POST | `/wallets/{wallet_no}/actions/recheck-compliance` | 双来源 blacklist 复查、step-up |
| POST | `/wallets/{wallet_no}/actions/enable` | VERIFIED/受控 EXEMPTED + 未过期 CLEAR、step-up |
| POST | `/wallets/{wallet_no}/actions/quarantine` | 停止新分配，处理开放 Invoice，step-up、reason |
| POST | `/wallets/{wallet_no}/actions/disable` | 不影响历史匹配窗口 |

真实高风险命令的请求头为：

```http
X-W2CPay-Step-Up: short-lived-one-use-proof
```

请求体包括：

```json
{
  "expected_invoice_version": 7,
  "reason": "Customer supplied verified txid after late payment"
}
```

服务端不能信任前端提交的 amount、address、contract、transaction success、finality 或 blacklist 状态；必须自行从独立 ChainAdapter 来源和数据库证明重算。`X-W2CPay-Step-Up` proof 绑定 user/session/IP/browser/action/resource/request-body hash，且必须与目标变更同事务单次消费。当前只有本节列出的 Merchant/Store create、配置替换和 activate 路由接受并消费该 header；上表其他命令仍是后续目标。

## 6. 健康 API

| Endpoint | 可见性 | 语义 |
|---|---|---|
| `GET /health` | 公共 | 兼容入口，只返回总体 live 状态 |
| `GET /health/live` | 公共 | 进程能服务，不探测外部依赖 |
| `GET /health/ready` | 内部/LB | 启动完成、DB 可用、必要配置有效 |
| `GET /health/database` | 内部/Admin | DB latency/version/connection 摘要 |
| `GET /health/redis` | 内部/Admin | Redis/queue 摘要 |
| `GET /health/tron`（目标，未接通） | 内部/Admin | discovery、独立 trust-domain 数、finality quorum/conflict、head/solidified/lag、blacklist check |
| `GET /health/worker`（目标，未接通） | 内部/Admin | heartbeat、Outbox、queue age、运行时证据维护 freshness |

Liveness 不因 TRON Provider 临时失败而让 Docker 无限重启；Readiness 和业务健康可以显示 degraded。公共接口不返回 DSN、Provider URL、API Key、版本细节或错误堆栈。
当前 HTTP runtime 只注册 `/health`、`/health/live`、`/health/ready`、
`/health/database` 和 `/health/redis`。Worker 本身没有 HTTP Server；其 Compose
健康检查读取本地 heartbeat marker；该机制不代表存在
`GET /health/worker` HTTP 端点。

## 7. API HMAC 签名

### 7.1 Canonical string

V1 精确定义：

```text
UPPERCASE_HTTP_METHOD + "\n" +
RAW_REQUEST_TARGET + "\n" +
UNIX_TIMESTAMP_SECONDS + "\n" +
NONCE + "\n" +
LOWERCASE_HEX_SHA256(RAW_BODY)
```

`RAW_REQUEST_TARGET` 是客户端实际发送的 percent-encoded path，加上存在时的原始 query，例如：

```text
/api/v1/invoices/inv_01K...?expand=transactions
```

不包含 scheme、host 或 fragment。SDK 必须在签名前先固定最终 query 顺序和编码；Nginx 不得重写签名路由，并把原始 request URI 传给应用。

空 body 的哈希是 SHA-256 空字节串。签名：

```text
signature = HMAC-SHA256(api_secret, signing_string)
X-Signature = "v1=" + lowercase_hex(signature)
```

### 7.2 单值 Header 与验证

认证标量 Header `X-API-Key/X-Timestamp/X-Nonce/X-Signature/Idempotency-Key` 必须恰好各一个。缺失、重复同值/异值、大小写变体重复、逗号合并、首尾空白、obs-fold 或非法语法都在 Key 查询前返回统一 `400 INVALID_AUTH_HEADERS`。应用同时检查 `Header.Values` 数量和值语法；Nginx 只作第一层防护。

验证流程：

1. 限制 request line、header/body 数量和大小，读取 raw body 并计算 hash；
2. 从可信代理链取得真实 IP，解析格式正确的 key id、timestamp、nonce、signature；
3. 查询 Key/Store。未知、撤销、过期、禁用、IP/timestamp 不合格时选择进程启动生成的、与真实 Secret carrier 同长度的 dummy secret；只有 eligible Key 解密真实 Secret；
4. 对 real/dummy 都执行一次同长度 HMAC；非法 hex 转成固定 32-byte 失败缓冲后也完成 constant-time compare；
5. 只有 real + eligible + signature valid 才调用 PostgreSQL Nonce 函数；函数
   按 Merchant→Store→Key 锁序重新检查 version/status/expiry/IP/Timestamp，
   再以唯一约束插入 Nonce。失败签名不写 Nonce；
6. 权限检查在有效签名后完成；权限不足也消费 Nonce，再返回 `403`。Redis
   只能读取或镜像 PostgreSQL 已持久化的 replay 事实，不能替代唯一约束放行；
   随后才进入业务限流、Schema 和幂等。

未知 Key 路径不得调用 KMS/Vault，防止放大攻击。普通认证失败统一 `401 AUTHENTICATION_FAILED` 且响应体一致；数据库、KEK/KMS 等系统依赖故障返回 `503 AUTH_DEPENDENCY_UNAVAILABLE` 并告警，不能伪装成错误签名。Dummy HMAC 只降低明显的 Key 枚举时序差异，不宣称整个处理严格恒定时间，仍要按 IP/Key 形状限流。

V1 Nonce 固定使用 32 个随机字节的 canonical Base64URL 无 padding 表现，
保留 `2 × timestamp_window + 60s`（默认 11 分钟）。客户端 HTTP 重试必须换
Timestamp/Nonce，但保留 Idempotency-Key。

当前实现位置与部署约束见
[09-merchant-api-authentication.md](09-merchant-api-authentication.md)。probe
同样完整执行上述五头校验、raw request target/raw body 签名、dummy/real HMAC、
PostgreSQL Nonce 与 Redis 缓存流程；其成功响应不能用于判断订单或链上付款。
数据库边界由 `000021` 落地，ACL、资格复核、Nonce/permission 与 down/up 回环
由 `SQL019` 覆盖。Worker 已接入有界 purge 调度：每批先尝试 transaction-scoped
advisory lock，取得锁后由数据库函数使用 `FOR UPDATE SKIP LOCKED` 删除；未取
得锁只记录 peer observation 并短抖动重试，不刷新成功时间。显式事务使用由
context deadline 派生的本地 `statement_timeout`，取消时通过独立 cleanup
context rollback。首次尝试结束后才启动 heartbeat，且只有 PostgreSQL、Redis
和调度器 freshness 都健康才刷新 marker。Redis 启动或运行故障不停止这项
PostgreSQL 清理，但 marker 停止刷新并在 Redis 恢复后自动恢复。短暂错误使用
full-jitter 指数退避；SQLSTATE class `42`（含 `42501`）等权限/schema/结果
契约错误 fail fast。调度器不创建 PaymentIntent，也不改变任何付款状态。

## 8. Idempotency

### 8.1 请求指纹

在认证后先完成 Schema、默认值、币种/URL 规范化和确定性 4xx 校验，再对规范化业务命令生成 canonical JSON SHA-256。空格/对象字段顺序不影响指纹；会改变金额、attempt、端点或窗口的字段全部进入指纹，Timestamp/Nonce/Signature/request id 不进入。

### 8.2 Claim/Complete 状态机

```text
ABSENT -> IN_PROGRESS(owner=A, generation=1, lease)
IN_PROGRESS + lease valid -> 409 REQUEST_IN_PROGRESS + Retry-After: 1
IN_PROGRESS + lease expired -> CAS owner=B, generation+1
RETRYABLE -> CAS 新 owner, generation+1
IN_PROGRESS -> COMPLETED（与业务资源和响应同事务）
COMPLETED -> immutable replay
```

所有状态的 fingerprint 不同都返回 `409 IDEMPOTENCY_CONFLICT`。Claim 是独立
短事务；claim 后只从 PostgreSQL 已保存的 ACTIVE、新鲜、独立 trust-domain
observations 准备 QuoteCandidate，不在 API 请求路径调用外部 Rate Provider。
Provider 网络 I/O 属于独立 Rate Ingestor。Coinbase Exchange、Kraken Spot 和
Manual Fixed adapter 已通过离线测试，`cmd/rate-ingestor` 已接通 DB
repository/scheduler；尚未完成的是生产注册/审批、真实网络联调，以及认证型
Provider 所需的 Secret resolver。
所有 heartbeat/retryable/complete 都匹配 `lease_owner + lease_generation`；
被接管的旧请求不能完成。

核心事务先锁 claim 并验证 fencing，再锁 candidate，并通过窄 helper 按确定
顺序对 Pair、Chain Asset、Currency、Observation 取得 `FOR SHARE`。Tx-B 在依赖
锁后、进入核心 mutation 前、核心函数返回后三次刷新 `clock_timestamp()` 校验
candidate 期限与 commit margin；最后一关过期以 `40001` 回滚整笔事务。随后才
分配钱包与尾数，原子写 Intent、Invoice attempt、History、
`payment.created` Outbox、`COMPLETED` 和加密响应。当前尚不创建 Webhook
Delivery。Worker-only 数据库函数以 `SKIP LOCKED` 有界删除过期、未消费的
`ACTIVE` candidate，保留已消费 candidate 和 Quote provenance。崩溃语义：

- claim 后或 quote 后崩溃：lease 到期后接管，不存在半张 Invoice；
- 核心事务内崩溃：全部回滚；
- commit 后响应丢失：重试精确重放同一 Checkout；
- 汇率证据不足/过期/冲突、容量或 DB 临时 5xx：标 `RETRYABLE` 或安全释放，
  绝不永久 COMPLETED；API 不直接尝试 Provider failover。

### 8.3 External order 与 Reissue

`UNIQUE(store_id, external_order_id)` 永久指向同一 PaymentIntent。普通重复创建：相同 fingerprint 返回当前 attempt，不同关键订单字段返回 `409 EXTERNAL_ORDER_CONFLICT`；即使当前 Invoice 已过期也不隐式新建。

显式 `POST /payment-intents/{payment_id}/reissue` 需要新的 Idempotency-Key，且当前 attempt 只能是 EXPIRED/CANCELLED、received/confirmed 为零、无 active Allocation/Review、Watcher/双来源健康已追平、平台不在 Recovery Mode、未超过次数上限。新 attempt 获得新 invoice_no、Quote、Checkout、地址/尾数；旧 Reservation 隔离不变。旧 attempt 迟付时旧/当前 attempt 和 PaymentIntent 一起转人工复核，禁止自动发货。

## 9. 统一响应与错误

成功：

```json
{
  "success": true,
  "data": {},
  "request_id": "req_0123456789abcdef0123456789abcdef"
}
```

错误：

```json
{
  "success": false,
  "error": {
    "code": "CAPACITY_UNAVAILABLE",
    "message": "receiving capacity is temporarily unavailable"
  },
  "request_id": "req_0123456789abcdef0123456789abcdef"
}
```

业务 handler 生成 request id 后，成功和业务错误都在顶层返回同一个
`request_id`，响应头另带 `X-Request-ID`。认证层可能在进入 PaymentIntent
handler 前拒绝请求，因此认证错误的 body 可以没有 `request_id`。

关键状态：

| HTTP | 示例 |
|---|---|
| 400 | `INVALID_REQUEST`, `INVALID_AUTH_HEADERS`, `INVALID_AUTH_REQUEST` |
| 401 | `AUTHENTICATION_FAILED` |
| 403 | `PERMISSION_DENIED`, `STORE_INELIGIBLE` |
| 409 | `IDEMPOTENCY_CONFLICT`, `EXTERNAL_ORDER_CONFLICT`, `REQUEST_IN_PROGRESS` |
| 413 | `REQUEST_TOO_LARGE` |
| 422 | `PRICING_CURRENCY_UNSUPPORTED`, `PAYMENT_METHOD_UNSUPPORTED`, `RETURN_URL_NOT_ALLOWED`, `WEBHOOK_ENDPOINT_NOT_ALLOWED` |
| 503 | `CAPACITY_UNAVAILABLE`, `QUOTE_UNAVAILABLE`, `SERVICE_UNAVAILABLE`, `AUTH_DEPENDENCY_UNAVAILABLE` |

上表只描述当前两个 Store HMAC 路由。后续查询、取消、reissue、限流、链终局性
和 Webhook 路由可以增加新状态码，但不能在当前 SDK 契约中伪装成已实现。
金额空间/钱包耗尽是可重试容量错误，不应降级生成冲突 Invoice。

## 10. Webhook 契约

### 10.1 事件

- `payment.created`
- `payment.detected`
- `payment.partial`
- `payment.confirming`
- `payment.paid`
- `payment.overpaid`
- `payment.expired`
- `payment.cancelled`
- `payment.manual_review`
- `payment.refunded`

只有 `payment.paid` 表示独立站可以进入自己的发货判断。`payment.detected`、`partial`、`confirming`、`overpaid` 都不是发货信号。

### 10.2 请求头

```http
X-W2CPay-Event: payment.paid
X-W2CPay-Delivery: whd_0123456789abcdef0123456789abcdef
X-W2CPay-Timestamp: 1785232800
X-W2CPay-Signature: v1=lowercase_hex_hmac
X-W2CPay-Webhook-Version: 2026-07-28
X-W2CPay-Secret-Version: 3
Content-Type: application/json
```

签名：

```text
signed_payload = decimal_timestamp + "." + raw_request_body_bytes
signature = HMAC-SHA256(webhook_secret_selected_by_delivery, signed_payload)
```

管理 API 在 Endpoint 创建或轮换时只披露一次 canonical 43 字符无填充
base64url 文本，它编码恰好 32 个随机原始字节。Receiver 必须先严格校验长度、
alphabet 和 canonical roundtrip，再解码，并以这 32 个原始字节作为上述 HMAC key；
不得直接把 43 字符展示文本当 key。此编码规则只属于 Webhook Secret，不改变 API
Secret 的既有字符串签名语义。

`X-W2CPay-Webhook-Version` 是协议版本，`X-W2CPay-Secret-Version` 是密钥版本，二者不得混用。Delivery 创建时固定密钥版本，所有重试不切换；Receiver 只按 header 选择当前或明确 grace 版本，不遍历全部历史 Secret，且在验签前不信任该 header。

Receiver 应先拒绝任何重复/逗号合并的 `X-W2CPay-*` 头，在读取 JSON 前保留 raw bytes，校验 Timestamp 和 HMAC，再开启本地事务：

```text
INSERT delivery_id ON CONFLICT DO NOTHING
→ 若首次且 invoice_version > last_invoice_version：应用新快照
→ invoice_version <= last_invoice_version：记录 delivery 但不回退快照
→ 发货使用独立 once-only guard；更高版本的 MANUAL_REVIEW/REFUNDED 仍需接收
→ COMMIT
→ 返回 2xx
```

### 10.3 Payload

```json
{
  "id": "evt_0123456789abcdef0123456789abcdef",
  "type": "payment.paid",
  "created_at": "2026-07-28T15:20:00Z",
  "data": {
    "payment_id": "pi_01KXXXXXXXX",
    "invoice_no": "inv_01KXXXXXXXX",
    "invoice_version": 4,
    "attempt_no": 1,
    "order_id": "W2C-20260728-10001",
    "status": "PAID",
    "funding_outcome": "EXACT",
    "pricing": {
      "currency": "USD",
      "amount": "129.99"
    },
    "payment": {
      "network": "TRON",
      "standard": "TRC20",
      "asset": "USDT",
      "contract": "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t",
      "expected_amount": "130.0007",
      "received_amount": "130.0007",
      "confirmed_amount": "130.0007",
      "address": "TXXXXXXXXXXXXXXXXXXXXXXXX"
    },
    "transactions": [
      {
        "txid": "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "event_index": 0,
        "amount": "130.0007",
        "confirmation_status": "SOLIDIFIED",
        "finality_quorum": 2,
        "block_timestamp": "2026-07-28T15:19:40Z"
      }
    ],
    "paid_at": "2026-07-28T15:19:40Z"
  }
}
```

Event ID 必须匹配 `^evt_[0-9a-f]{32}$`，Delivery ID 必须匹配
`^whd_[0-9a-f]{32}$`。`delivery_id` 只存在于经签名的
`X-W2CPay-Delivery` Header，Event JSON 顶层不得包含它。

`invoice_version` 是整个外部 Invoice Aggregate 的单调版本：状态、金额、Allocation、review flag、时间和公开交易摘要变化都递增。`delivery_id` 用于去重；接收方允许版本跳跃，不能假设顺序，也不能因已经 PAID 而吞掉更高版本的 MANUAL_REVIEW/REFUNDED。

### 10.4 重试

发送计划是相对事件创建时间的绝对偏移：

```text
0m, 1m, 5m, 15m, 1h, 6h, 24h
```

- 200–299 成功；
- 其他 HTTP、网络、TLS、SSRF 拒绝和超时均失败；
- `delivery_id` 在自动与人工重发中保持不变；
- 每次 attempt 使用当前 Timestamp 重新签名，但沿用 Delivery 固定的 Secret Version；
- 已成功 Delivery 默认不自动再发；
- 24 小时后进入 `DEAD_LETTER`；
- 商户连续失败超过阈值可自动禁用 endpoint，但不能改变 Invoice 状态；
- 响应体最多保存脱敏后的 64 KiB。

## 11. 账单状态与正交维度

### 11.1 三个维度

`status` 不是金额和确认信息的全部：

1. `status`：面向外部流程的公共十状态；
2. `funding_outcome`：`NONE/PARTIAL/EXACT/OVERPAID`；
3. 每笔交易的 `confirmation_status/finality_status`，以及 Invoice 的 `received_amount/confirmed_amount`；只有引用双独立信任域 `SATISFIED` decision 的 Allocation 才计入 confirmed。

因此一张 `PARTIAL` Invoice 可以包含已确认和未确认的多笔交易；一张 `OVERPAID` Invoice 可能仍有一笔额外交易未最终确认。独立站只以 `payment.paid` 为自动履约信号。

当前 V28 只实现上述模型的 exact-only 子集：一个完整链事件必须已经满足独立
finality，且在链资产、收款地址、区块时间和原子金额上唯一命中当前 Invoice
及未释放 reservation；钱包还须具有新鲜唯一的 `CLEAR` 证据。Matcher 不读取
订单 `FIAT/CRYPTO` pricing currency 或计价金额。成功时
`received=confirmed=expected`、`funding_outcome=EXACT`，不产生
`PARTIAL/OVERPAID`。`DETECTED` 与 `CONFIRMING` 只作为同一事务内连续的
History/Outbox 版本，外部数据库快照在 commit 后直接看到最终 `PAID`；当前没有
跨事务等待确认的可观察中间阶段。其他金额分类仍只是目标契约。

### 11.2 状态定义

| 状态 | 定义 |
|---|---|
| `PENDING` | 无有效 allocation，仍在付款窗口 |
| `DETECTED` | 已唯一匹配成功 Transfer，状态机正在进行金额/确认分类 |
| `PARTIAL` | `0 < received < expected` |
| `CONFIRMING` | 目标语义为 observed 已达到期望且尚待放行；V28 exact-only 路径只把它记录为已满足 finality 后、同一事务内的中间 History/Outbox 版本 |
| `PAID` | confirmed 满足期望，所有 contributing event 均有两个独立 trust domain 一致证明，钱包合规证据新鲜 CLEAR，且策略接受；已原子产生 paid event |
| `OVERPAID` | observed/confirmed 超过期望，等待确认或明确接受策略 |
| `EXPIRED` | 截止时没有任何按时付款证据 |
| `CANCELLED` | 无资金时由合法命令取消 |
| `MANUAL_REVIEW` | 迟付、歧义、已支付后异常、人工证据待处理 |
| `REFUNDED` | 已验证完整退款记录；V1 只记录外部钱包操作 |

## 12. 状态图

下图是完整目标状态机。V28 自动路径只实现
`PENDING`（或扫描延迟但 block time 仍在窗口内的 `EXPIRED`）
`→ DETECTED → CONFIRMING → PAID`，并且只接受 finalized single-event exact
付款。图中的少付、多付、分次补款、reorg 回退、额外付款、人工复核和退款边仍未
形成自动 reconciliation，不能从图中推断为当前可用能力。

```mermaid
stateDiagram-v2
    [*] --> PENDING

    PENDING --> DETECTED: 唯一链事件匹配
    DETECTED --> PARTIAL: 0 < received < expected
    DETECTED --> CONFIRMING: received == expected 且未最终确认
    DETECTED --> OVERPAID: received > expected
    DETECTED --> PAID: exact + 双独立来源 quorum

    PARTIAL --> DETECTED: 新增唯一补款
    PARTIAL --> CONFIRMING: 累计 exact 且待最终确认
    PARTIAL --> OVERPAID: 累计超过 expected
    PARTIAL --> MANUAL_REVIEW: 到期仍少付

    CONFIRMING --> PAID: 双来源 confirmed exact
    CONFIRMING --> OVERPAID: 出现额外绑定金额

    OVERPAID --> PAID: 双来源 confirmed 且策略/管理员接受
    OVERPAID --> REFUNDED: 完整退款已验证

    PENDING --> EXPIRED: 到期且无按时付款证据
    PENDING --> CANCELLED: 无 allocation 的合法取消
    EXPIRED --> DETECTED: 延迟扫描发现实际按时付款
    EXPIRED --> MANUAL_REVIEW: block time 晚于到期
    CANCELLED --> MANUAL_REVIEW: 取消后收到资金

    MANUAL_REVIEW --> CONFIRMING: 人工绑定合法未确认交易
    MANUAL_REVIEW --> PAID: 完整链证据 + 双来源 quorum
    MANUAL_REVIEW --> PENDING: 无有效付款且仍在窗口
    MANUAL_REVIEW --> EXPIRED: 无有效付款且已到期
    MANUAL_REVIEW --> CANCELLED: 恢复原合法取消
    MANUAL_REVIEW --> REFUNDED: 完整退款已验证

    PAID --> MANUAL_REVIEW: 已支付后异常/极端重组
    PAID --> REFUNDED: 完整退款已验证

    DETECTED --> PENDING: 确认前重组且无剩余资金
    PARTIAL --> PENDING: 确认前重组且无剩余资金
    CONFIRMING --> PENDING: 确认前重组且无剩余资金
    OVERPAID --> PENDING: 确认前重组且无剩余资金

    REFUNDED --> [*]
```

图中的重组回退只允许 `actor=SYSTEM, reason=CHAIN_REORG`，并由剩余 allocation 聚合决定实际目标；不允许 Admin 手工调用。

## 13. 状态迁移规则

| From | To | Guard / 行为 |
|---|---|---|
| PENDING | DETECTED | 成功交易、官方合约、正确地址、唯一归属 |
| DETECTED | PARTIAL | `0 < received < expected` |
| DETECTED/PARTIAL | CONFIRMING | `received == expected` 且 `confirmed < expected` |
| DETECTED/PARTIAL/CONFIRMING | OVERPAID | `received > expected` |
| DETECTED/CONFIRMING | PAID | `confirmed == expected`；每个 event 有两个不同 trust domain 的一致 SATISFIED decision；钱包合规为新鲜 CLEAR |
| OVERPAID | PAID | `confirmed >= expected`、每个 event 双来源 finality、合规 CLEAR，且 Store 策略或授权管理员接受；保留 outcome |
| PENDING | EXPIRED | now 到期，且不存在 block time 在有效期内的 allocation |
| PARTIAL | MANUAL_REVIEW | 到期仍少付；资金不能当作“未付款” |
| PENDING | CANCELLED | 行锁内再次确认无 allocation |
| EXPIRED | DETECTED | watcher 延迟，但 `block_timestamp <= expires_at` |
| EXPIRED/CANCELLED | MANUAL_REVIEW | 真正迟到或取消后转账 |
| MANUAL_REVIEW | CONFIRMING/PAID | 使用同一双来源 Chain Verifier，且 Transfer 未绑定其他 Invoice；PAID 仍满足全部 Guard |
| MANUAL_REVIEW | PENDING | 复核证明无有效付款、金额为零、无 active Allocation，Watcher 已追平且仍在窗口 |
| MANUAL_REVIEW | EXPIRED | 同上且已过付款窗口 |
| MANUAL_REVIEW | CANCELLED | 只恢复案件进入前的合法取消，且仍无资金 |
| PAID | MANUAL_REVIEW | solidified 异常、冲突或明确关联的额外付款 |
| PAID/MANUAL_REVIEW/OVERPAID | REFUNDED | 完整退款交易已验证 |

### 13.1 禁止的迁移

- 任意状态通过通用 PATCH 直接到 `PAID`；
- `EXPIRED → PAID` 跳过证据复核；
- `CANCELLED → PAID`；
- 未确认、失败、单 Provider、同一 trust domain 重复证明、finality 冲突或 blacklist 未知导致 `PAID`；
- 少付直接当作 PAID；
- PARTIAL 到期直接变 EXPIRED；
- Webhook 成功/失败改变 Invoice 状态；
- 管理员只输入原因、不提供可验证 txid 就补单。

### 13.2 多付策略

默认 `overpayment_policy=MANUAL_ACCEPT`：

1. 观察金额超过 expected → `OVERPAID`；
2. 每个 contributing event 均由两个独立 trust domain 达到一致 finality，钱包合规证据为新鲜 CLEAR；
3. 管理员/Store 策略接受后 → `PAID`；
4. `funding_outcome` 永久为 `OVERPAID`；
5. Webhook 同时返回 overpaid amount；
6. 退还“多余部分”只建立 refund record，Invoice 仍是 PAID；
7. 只有完整退款才进入 REFUNDED。

可选 `AUTO_ACCEPT` 必须是 Store 显式配置并审计；即使自动，也必须等 finality。

### 13.3 少付策略

- V1 不允许不经明确高风险业务决策把少付当 PAID；
- Checkout 可以在 `matching_until` 前继续显示差额；
- `continue-partial` 命令只延长补款窗口，不改变已收事实；
- 共享地址存在多个候选时，后续任意金额仍不能猜单；
- 到期未补齐进入 MANUAL_REVIEW，运营可联系客户或记录外部退款。

### 13.4 无有效付款复核

`resolve-no-valid-payment` 不是任意改状态。函数锁 Invoice、候选 Transaction 和 Review Case，要求所有候选已被拒绝/归属其他 Invoice、active Allocation 为零、received/confirmed 为零、Watcher 已越过 matching safe height、无 finality/recovery 工作、`expected_invoice_version` 匹配，并校验权限、step-up、reason。目标由时间和案件来源推导为 PENDING、EXPIRED 或原合法 CANCELLED，调用方不能任意指定。后续出现新链证据只能再进 MANUAL_REVIEW。

## 14. 状态变更与 Aggregate Version 原子性

运行时角色没有 Invoice 受保护列的直接 UPDATE 权限。应用/sqlc 只能调用能力窄化的 `SECURITY DEFINER` 函数；函数固定安全 search_path、撤销 PUBLIC EXECUTE，并在调用者事务内完成：

```text
SELECT Invoice FOR UPDATE
验证 expected_invoice_version
从 Allocation + Finality Decision + Compliance Check 重算金额/证据
验证合法迁移；PAID 强制 2 个独立 trust domain + CLEAR
更新受保护列和 invoice_version
写连续状态历史
写 Webhook Event + Outbox（如需）
写 Audit（人工/高风险）
```

防御性 trigger 阻止 state owner 之外更新保护列，并验证版本递增；deferred constraint trigger 检查提交时相同版本 History、必要 Event/Outbox 和证据齐全。API/Watcher/Worker 直接 SQL、通用 PATCH、调用者传入 amount/paid_at/finality 都不能绕过。

`invoice_version` 是整个外部 Aggregate 的版本，而非仅状态版本。状态、funding outcome、received/confirmed、Allocation 集合、review flag、对外时间或交易摘要变化都递增。金额变化但状态不变时可以没有伪造的 `PARTIAL→PARTIAL` 状态历史，但 Webhook/Event 使用新版本。

同一数据库事务内若逻辑经过 `PENDING v4 → DETECTED v5 → CONFIRMING v6 → PAID v7`，最终 Invoice 行可一次落到 PAID/v7，但 History/Event 使用连续版本和同一 cause；任何写 History、Webhook 或 Outbox 失败都会使整个转换回滚。

V28 将这条规则落实为
`payments.process_finalized_tron_exact_matches_v1(integer)`：入口强制
`READ COMMITTED`，锁定并重新验证 Transaction、Finality Decision、
dual-discovery batch、当前 Invoice/reservation、钱包及合规证据，随后原子写入
带 reservation/discovery/finality/compliance 证据 ID、contract version 和
SHA-256 evidence 的 Allocation、三个连续 History 与三个 Outbox fact。Go Matcher
只传有界 batch size，不能传入或覆盖 amount、paid_at、pricing 或证据结论。
Outbox 的存在不表示 Webhook sender/retry 已实现。

## 15. SDK 和插件协议要求

PHP、Node.js、WooCommerce 共用黄金测试向量：

- raw request target；
- raw body bytes；
- SHA-256；
- signing string；
- HMAC；
- timestamp/nonce 边界；
- Webhook raw payload/signature。

WooCommerce：

1. 本地创建订单；
2. 原子保存 `payment_id/invoice_no/checkout_url`；
3. 跳转 Checkout；
4. Webhook 先验签，再原子插入 delivery_id；
5. 只有 `payment.paid` 更新到 `processing/completed`；
6. 保存 txid、计价币种/金额、USDT expected/received、paid_at；
7. 浏览器返回只展示状态，绝不改变 WooCommerce 订单付款状态。
