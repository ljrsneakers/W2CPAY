# W2C Crypto Pay PHP Receiver SDK

PHP 8.2+、无框架依赖的服务端示例，覆盖 Webhook raw-body HMAC、5 分钟时间窗、
Secret Version 选择、`delivery_id` 去重、`invoice_version` 防乱序、
`payment.paid` once-only 业务事务、Payment Intent 创建和 Fulfillment ACK。创建接口支持
FIAT 或 CRYPTO 计价，`pricing.amount` 必须始终是 decimal 字符串。

## 安全顺序

1. 在 JSON decode 前保留 raw body；拒绝超过 131072 bytes 的请求，以及缺失、重复、逗号合并的 `X-W2CPay-*` 头。
2. 仅按 Header 指定的 current/grace Secret Version 取密钥，严格解码并校验 Timestamp 和 HMAC。
3. 在商户数据库的同一事务内 claim `delivery_id`、应用更高版本快照、更新本地订单，
   并持久化状态为 `PENDING` 的一次性履约命令。
4. 同一事务写入 ACK Outbox 并立即向 Webhook 返回 2xx；独立 Worker 调用
   `POST /api/v1/fulfillment-acks` 并重试，W2C 暂时不可达不能导致已提交 Delivery 被重复投递。

`data.invoice_version` 必须是 `1..9007199254740991` 范围内的 JSON 整数；超出跨语言安全整数范围时必须在写入任何业务事实前拒绝。Secret Version 与平台 `uint32` 一致，只允许 `1..4294967295`。

`WebhookVerifier` 的 Secret resolver 必须返回管理 API 创建或轮换 Endpoint 时一次性披露的 canonical 43 字符无填充 base64url Webhook Secret。该字符串编码恰好 32 个原始随机字节；验签以解码后的原始字节作为 HMAC key。42/44 字符、`=` padding、非法 alphabet 以及不能 canonical roundtrip 的编码全部拒绝。API Secret 仍按既有字符串语义签名，不经过这一步解码。

Fulfillment ACK 只绑定 `payment.paid` Hold/Delivery；风险事件正常持久化并返回 2xx，不能错误调用
`fulfillment-acks`。

Delivery 账本绑定 raw-body SHA-256、Event ID、Invoice、Version 和 Event Type；同一 Delivery
出现任何不同事实时事务失败。Event ID 另有跨 Delivery 唯一账本：相同 Event Fact 可去重，
任一字段或原始 Body 摘要冲突都会拒绝。当前 Invoice 已存在相同 Version 时，新 Event 会明确
记为 `REJECTED`，不能作为普通重复静默跳过。

`claimDelivery()` 明确返回 `NEW`、`DELIVERY_REPLAY` 或 `EVENT_REPLAY`。同一 Delivery
重放复用第一次事务内已经写入的 ACK，不重写 Outbox；同一 Event 通过新的 Delivery 重放时，
新的 Delivery 仍必须落库，并为 `payment.paid` 写入该 Delivery 自己的 `DUPLICATE` ACK。
ACK Outbox 使用严格 INSERT，任何相同 Delivery 下的 payload 冲突都会回滚，不能用
`INSERT OR IGNORE` 吞掉事实冲突。

Event ID 必须是 `evt_[0-9a-f]{32}`，Delivery ID 必须是 `whd_[0-9a-f]{32}`。协议中的 `delivery_id` 只来自 `X-W2CPay-Delivery`，它是 Endpoint-specific 投递身份，
不可写入不可变 Event Body 的顶层或 `data`；`invoice_version` 从 `data.invoice_version` 读取。Event Body 因此可以在
不同 Endpoint/Delivery 之间保持完全一致并安全使用 Event ID 去重。

当前 `2026-07-28` V1 顶层必须恰好是 `id/type/created_at/data`；`created_at` 必须是 UTC `Z` 的 RFC3339 且带 1 到 6 位小数秒。验签器在 `json_decode` 前使用有界 JSON 语法解析器递归检查每个对象，最大 32 层；普通重复键和转义后等价键均拒绝。发现 `data.cumulative_funding_contract_version` 时当前 V1 fail closed，必须等待独立 V2 解析器。

同一个 Delivery 在本地已提交、但 ACK 响应丢失时，必须再次发送完全相同的 `ACCEPTED` ACK；
只有不同 Delivery 命中既有 once-only 履约记录时才发送 `DUPLICATE`，否则会破坏 API 幂等指纹。

`payment.paid` 是进入本地履约判断的唯一支付事件，但不等于已经发货。`payment.overpaid`、
浏览器 `return_url/success_url`、前端轮询结果绝不能更新订单为已支付或触发发货。
所有更高版本的非 `payment.paid` 事件都必须继续更新本地快照，并阻断尚未被 Worker 领取的
`PENDING` 命令；不能依赖一个容易漏掉新事件类型的风险枚举。陈旧事件只记录 Delivery，
绝不能阻断当前命令。

Webhook HTTP 请求事务内禁止直接调用仓库、邮件、下载授权或其他不可逆外部系统。独立商户 Worker
在事务提交后消费 `PENDING` 命令，并使用 `invoice_no/order_id` 作为自己的幂等事实；ACK 也不证明实物已发出。

只有本次 `payment.paid` 成功成为当前 Projection 且 `status=PAID/funding_outcome=EXACT` 时才能创建命令。
非法 PAID 事实和陈旧/同版本冲突 PAID 会持久化 Delivery 与 `REJECTED` ACK，但不会先推进 Projection、
创建命令或形成无限重试。等版本的新 Event fork，或高于当前 Projection 的非法 `payment.paid`，
会在保留拒绝证据且不应用其 Snapshot 的同时封锁尚未领取的命令；低版本 stale 事件只留证，
不改变当前履约资格。更高版本的权威 PAID 只能原子 re-arm 一个从未被 Worker 领取过的 `BLOCKED`
SQLite 示例命令；`RUNNING`、`COMPLETED`、`FAILED` 以及任何 `ever_claimed=1` 的命令永不重开。
履约 Worker 从 `PENDING` 领取前必须再次核对当前 Projection 的 Event ID、Invoice Version、
`invoice_no/order_id` 不可变绑定、状态和 Funding Outcome 全部仍与该命令一致。Snapshot 更新也执行
同一 order 绑定校验；冲突会连同 Delivery/Event claim 一起回滚。

`claimNextFulfillment()` 返回的 `invoice_no/order_id/event_id/invoice_version` 是 Worker 的完整不可变
命令身份。业务动作成功后只能调用 `completeFulfillment(invoice_no, order_id, event_id, invoice_version)`，
确定失败时只能调用对应的 `failFulfillment(...)`。两个方法都只允许精确匹配的当前 `RUNNING` 行发生一次
终态迁移；任一身份不符、重复完成或非 `RUNNING` 状态都会抛错。不要用业务代码直接执行 SQL 修改
`COMPLETED/FAILED`。

本 SDK 当前只消费已经冻结的 `2026-07-28` Webhook V1 envelope，不预实现尚未冻结的 Schema56 V2
字段。未来协议版本、未知 envelope 形状或不安全整数必须 fail closed；升级应先增加独立版本解析器、
golden vectors 和回归测试，不能在 V1 路径里静默接受。

## 安装与测试

```bash
composer install
composer test
```

没有 Composer 时也可直接执行 `php tests/run.php`。完整 HTTP 示例见
`examples/webhook.php` 和 `examples/PdoReceiverStore.php`。SQLite 仅用于演示；生产应使用商户现有数据库，
并为 Delivery、Invoice、Fulfillment 分别保留唯一约束。

`examples/ack_worker.php` 展示 ACK Outbox 的独立发送边界。`claimNextAcknowledgement()` 会为 due 的
`PENDING` 行或租约已过期的 `RUNNING` 行原子签发新的 256-bit 随机 `lease_token`；默认租约 60 秒，
构造 `PdoReceiverStore` 时可配置为 1 到 3600 秒。`completeAcknowledgement()` 和
`retryAcknowledgement()` 必须携带本次 token，且只允许未过期的当前 owner 更新一行；崩溃后的旧 token、
重复完成、未到期的其他 Worker 租约都会 fail closed。迁移会为旧版无租约的 `RUNNING` 行设置立即过期
状态，使其可以被新 Worker 回收，同时不会缩短已有的有效租约。生产 Worker 仍应增加带抖动的指数退避、
最大尝试告警和结构化日志，且绝不能记录 API Secret 或 lease token。

常见 PHP SAPI 会合并重复 Header，因此生产 Nginx/Ingress 必须先拒绝重复 Header，并将可验证的单值集合
传给应用；不能把 `getallheaders()` 本身当作重复头防御。Secret/API Secret 必须来自 Secret Manager，
不可写入源码、日志或数据库明文。

`ApiClient::createPaymentIntent($payload, $idempotencyKey)` 签名并发送完全相同的 raw JSON body。
网络失败重试应保持业务 body 与 Idempotency-Key 不变；每次调用生成新的 Timestamp、Nonce 和签名。
