# 商户 API HMAC 与 Nonce 边界

本文定义商户服务器调用 W2C Crypto Pay 时的认证协议，以及 Worker 的过期
Nonce 维护。v23 已用该边界保护 `POST /api/v1/auth/probe` 和
`POST /api/v1/payment-intents`。认证只证明请求来自某个仍可用的 Store API
Key；PaymentIntent 路由还会在 Tx-A/Tx-B 复核 Tenant/Key 版本与支付创建条件。
成功创建首个 `PENDING` Invoice 仍不等于 TRON 监听、付款确认或 Webhook 已就绪。

## 1. V1 受保护路由与认证探针

首个受保护路由是：

```http
POST /api/v1/auth/probe
Content-Type: application/json
X-API-Key: w2c_pk_live_<32 lowercase base32 characters>
X-Timestamp: 1785231600
X-Nonce: <32 random bytes as canonical base64url without padding>
X-Signature: v1=<64 lowercase hexadecimal characters>
Idempotency-Key: <16-128 visible ASCII characters>

{}
```

探针要求 `payment_intent.create` 权限，成功只返回认证事实，不返回 Merchant、
Store、API Key 的内部 UUID、Secret 指纹、状态或 IP 策略：

```json
{
  "success": true,
  "data": {
    "authenticated": true
  }
}
```

探针会正常消费 Nonce。它用于部署验证和 SDK golden test，不能代替订单创建
接口，也不能被独立站用作付款结果。真实创建路由
`POST /api/v1/payment-intents` 使用完全相同的五头签名格式并额外执行
PaymentIntent 的严格 JSON、幂等、报价、钱包和 Invoice 事务。

## 2. 签名对象

签名原文逐字节构造为：

```text
UPPERCASE_HTTP_METHOD + "\n" +
RAW_REQUEST_TARGET + "\n" +
UNIX_TIMESTAMP_SECONDS + "\n" +
NONCE + "\n" +
LOWERCASE_HEX_SHA256(RAW_BODY)
```

`RAW_REQUEST_TARGET` 是应用实际收到的 origin-form request target，即原始
percent-encoded path 加存在时的原始 query。禁止重新编码、排序 query、合并
斜杠、解析后重新拼接 path，或把 JSON decode 后再次 marshal 再验签。

签名为：

```text
HMAC-SHA256(api_secret, signing_string)
X-Signature = "v1=" + lowercase_hex(signature)
```

空 body 的摘要是 SHA-256 空字节串。V1 Nonce 只接受 32 个随机字节的 canonical
Base64URL 无 padding 表示；不同时接受无标签的 hex，避免同一文本或随机值存在
两套解释。

## 3. HTTP 边界

`X-API-Key`、`X-Timestamp`、`X-Nonce`、`X-Signature` 和
`Idempotency-Key` 必须恰好各出现一次。缺失、重复同值或异值、大小写变体
重复、逗号合并、空值、解析后仍含首尾空白或控制字符都返回：

```text
400 INVALID_AUTH_HEADERS
```

应用使用 `Header.Values` 之外还会遍历所有大小写等价 Header 名。线上 obs-fold、
重复 `Content-Length` 和 `Content-Length`/`Transfer-Encoding` 歧义首先由
Nginx 和 Go HTTP parser 拒绝；应用继续拒绝可见的 framing 歧义、压缩 body、
未知长度和超限 body。

Nginx 必须 `merge_slashes off`，签名路由不得 rewrite。Gin 必须关闭 trailing
slash/fixed-path redirect、extra-slash removal 和 path unescape，并使用
`request.RequestURI` 构造签名原文。

真实来源 IP 只能由 Gin 在已配置 `TrustedProxies` 后解析，并通过私有 typed
context 传给认证层。认证包禁止直接信任 `X-Forwarded-For`、`X-Real-IP` 或
请求提供的任意 IP Header。

## 4. Credential 查询和 HMAC

API runtime 没有 API Key Secret 列的直接 `SELECT`。它只能调用固定
`search_path`、撤销 `PUBLIC` 且只授予 `w2cpay_api` 的窄
`SECURITY DEFINER` lookup。

lookup 使用数据库时间和可信来源 IP检查：

- Merchant、Store、API Key 都是 `ACTIVE`；
- API Key 未过期；
- Store allow rules 与 API Key `allowed_ips` 的交集允许来源 IP；
- Timestamp 位于数据库当前整秒的闭区间 `[-300,+300]`。

未知或不合格 Key 只返回无 Secret 的结果；只有合格 Key 才返回单行 envelope
和重建 AAD 所需的三个 UUID、`key_id` 与版本。永不返回 `secret_hash`、
`secret_fingerprint` 或 `issuance_id`。

认证服务随后恰好执行一次 HMAC：

- 合格 Key：调用现有 keyring 的 `ComputeHMAC`，仅在内存中短暂解密并立即擦除；
- 未知/撤销/过期/父对象停用/IP 或时间不合格：调用进程级、与真实 Secret
  carrier 同长度的 dummy HMAC；
- 未知 Key 不触发 KEK/KMS 解密；
- real/dummy 都使用固定 32-byte buffer 做常量时间比较。

普通失败统一返回完全相同的：

```text
401 AUTHENTICATION_FAILED
```

数据库不可用、缺失 KEK、信封损坏、keyring 已关闭或提交结果不确定返回：

```text
503 AUTH_DEPENDENCY_UNAVAILABLE
```

依赖故障不能伪装成错误凭据。

## 5. PostgreSQL Nonce 最终事实

只有 real、eligible 且 HMAC 正确的请求才进入 Nonce consume。错误签名不得写
Nonce；因此随后使用同一 Nonce 的正确签名仍可成功。

consume 使用固定锁序：

```text
Merchant FOR SHARE
→ Store FOR SHARE
→ API Key FOR SHARE
→ 重验 UUID/version/status/expiry/IP/Timestamp
→ INSERT auth.api_nonces
```

必须使用 `FOR SHARE` 而不是 `FOR KEY SHARE`；API Key revoke 更新的是非键列，
`FOR KEY SHARE` 不能阻止 `FOR NO KEY UPDATE` 穿越。多个认证请求的 SHARE
锁彼此兼容，而 revoke、Merchant/Store 状态更新会与其形成清晰的线性化顺序。

Nonce 摘要为 canonical `X-Nonce` Header 原文字节的 SHA-256。数据库唯一键是
`(api_key_id, nonce_hash)`，固定接受 `±300` 秒，并由数据库写入：

```text
created_at = to_timestamp(floor(extract(epoch from statement_timestamp())))
expires_at = created_at + 660 seconds
```

权限检查发生在成功 HMAC 后。权限不足的请求仍先持久化 Nonce，再返回
`403 PERMISSION_DENIED`，防止同一个已认证请求被反复用于权限探测。

Nonce consume 是认证事务中的持久化防重放事实，先于业务事务提交。随后
PaymentIntent Tx-A claim 和 Tx-B complete 都携带并重新验证认证时取得的 API
Key、Merchant、Store UUID/version/status；认证后发生 revoke、disable 或版本
变化时，数据库重检必须 fail closed。业务校验、报价、容量或 Tx-B 失败不回滚
Nonce，否则同一个已签名请求可以被重复探测。客户端重试应保留原
`Idempotency-Key`，并生成新的 Timestamp、Nonce 和签名。

## 6. Redis 快速层

PostgreSQL 唯一约束始终是权威。Redis 只保存由内部 API Key UUID 和 Nonce
摘要派生、不可逆且有界 TTL 的热缓存键：

1. 成功 HMAC 后可先读取 Redis；命中可快速拒绝 replay；
2. Redis miss 或读取错误都必须查询 PostgreSQL；
3. 只有 PostgreSQL 返回已消费或已存在的持久化事实后，才以 PostgreSQL
   返回的绝对 `expires_at` 写 Redis；
4. Redis 写失败不回滚已经安全提交的 PostgreSQL事实；
5. PostgreSQL失败时禁止依赖 Redis 放行。

因此 Redis 重启、数据丢失或 API 多实例竞争不会绕过防重放。数据库提交后响应
丢失时，客户端必须保留原 `Idempotency-Key`，但换用新的 Timestamp 和 Nonce。

### 6.1 Worker 过期运行时证据维护

Worker 已在一个调度循环中组合调用 `000021` 的 Nonce purge 与 `000023` 的
Quote candidate purge。每个数据库批次遵循：

```text
pg_try_advisory_xact_lock("W2CP", "NONC")
→ acquired: auth.purge_expired_api_nonces(batch_size)
→ same transaction:
    pricing.purge_expired_payment_intent_quote_candidates_v1(batch_size)
→ each function: deterministic deadline/id order
                   FOR UPDATE SKIP LOCKED
                   bounded DELETE of its expired candidates
→ commit only after both counts pass 0..batch_size validation
```

每批使用显式事务，并先按本轮 context deadline 设置本地
`statement_timeout`。advisory lock 是 transaction-scoped；成功显式 commit，
第二个函数失败、任一计数越界、timeout 或 cancel 都使用脱离原取消信号的独立、
最长 2 秒 cleanup context rollback，因此不会只提交 Nonce 删除。未取到锁的
副本不调用函数，只更新 `LastPeerObserved`，在
`0..min(5s, interval)` 内短抖动后重试，且不更新 `LastSuccess`；单个副本在
批次间释放锁，其他副本可以公平接管。数据库函数仍独立使用 `SKIP LOCKED`，
不能因有外层锁就删除这一行级并发保护。持续锁竞争最终会使成功时间过期，而
不是被误报为清理健康。

调度配置及默认值为：

| 变量 | 默认值 | 约束 |
|---|---:|---|
| `W2CPAY_WORKER_API_NONCE_PURGE_INTERVAL` | `1m` | `10s..5m` |
| `W2CPAY_WORKER_API_NONCE_PURGE_RUN_TIMEOUT` | `5s` | `100ms..30s`，不大于 interval 且小于 shutdown timeout |
| `W2CPAY_WORKER_API_NONCE_PURGE_BATCH_SIZE` | `1000` | `1..10000` |
| `W2CPAY_WORKER_API_NONCE_PURGE_MAX_BATCHES` | `10` | `1..100` |

变量名为滚动升级兼容保留 `API_NONCE_PURGE`，但四项配置同时约束两类证据。
Worker 立即做首次尝试，每轮最多执行 `max_batches`；任一类返回完整 batch 就
继续下一批，达到轮次上限时以
`min(5s, interval)` 让出后再试。短暂错误采用 full-jitter 指数退避，退避上限
从该值加倍并封顶 interval。内部结果契约错误、SQLSTATE class `42`（包括
`42501`）、`3F000` 与 `22023` 属于部署契约错误，以 `failure_kind`、
`postgres_sqlstate`、`retryable=false` 安全字段记录后立即退出 Worker。

heartbeat 只在首次尝试结束后启动，并且只有 PostgreSQL Ping、Redis Ping 和
最近成功完成两类维护不超过
`interval + run_timeout + min(interval, 1m)` 时才刷新本地 marker。Redis
使用延迟连接，启动或运行故障都不停止 PostgreSQL purge，但会停止整体 marker
刷新；Redis 恢复后自动转健康。Worker 没有 HTTP Server，当前
`GET /health/worker` 尚未实现。

真实 `w2cpay_worker_login` 只有 `auth`/`pricing` 所需 schema `USAGE` 与
`auth.purge_expired_api_nonces(integer)`、
`pricing.purge_expired_payment_intent_quote_candidates_v1(integer)` 的精确
`EXECUTE`，没有两张证据表的直接 `SELECT/INSERT/UPDATE/DELETE`。成功日志只
记录 `api_nonces_deleted_count`、`quote_candidates_deleted_count`、
`batch_count`、`saturated`，不能记录 Nonce 原文/hash 或 candidate evidence。
详细处置见
[过期运行时证据维护运行手册](../operations/api-nonce-purge.md)。

## 7. 错误与日志

| HTTP | code | 含义 |
|---|---|---|
| `400` | `INVALID_AUTH_HEADERS` | 认证 Header 形状错误 |
| `400` | `INVALID_AUTH_REQUEST` | 方法、target、framing 或 probe body 错误 |
| `401` | `AUTHENTICATION_FAILED` | 普通认证失败或 Nonce replay |
| `403` | `PERMISSION_DENIED` | 签名有效但路由权限不足，Nonce 已消费 |
| `413` | `REQUEST_TOO_LARGE` | raw body 超限 |
| `503` | `AUTH_DEPENDENCY_UNAVAILABLE` | PostgreSQL、KEK 或其他权威依赖失败 |

所有响应设置 `Cache-Control: no-store`、`Pragma: no-cache`、
`X-Content-Type-Options: nosniff`。日志不得记录 raw API Secret、签名、Nonce、
完整认证 Header、Secret envelope 或 HMAC buffer；可记录脱敏 request id、
错误类别和依赖健康指标。

## 8. 当前能力边界

当前 API Key create-once 产生的凭据已接到真实 HMAC、IP/Timestamp、权限和
Nonce 防重放闭环，并保护认证 probe 与 PaymentIntent 创建路由。创建路由已经
实现严格 Schema、两阶段幂等、数据库权威报价候选、钱包轮询和唯一尾数，只
创建首个 `PENDING` Invoice。以下能力仍属于后续版本：

- Rate Ingestor 的生产化：独立进程、DB scheduler/repository、adapter runtime
  与本地健康 marker 已实现；仍需真实网络联调、生产 Source/Endpoint/Pair
  Config 注册审批和管理 API，以及认证型 Provider 所需的 Secret resolver。
  当前仅支持三种内建 provider code、`auth=NONE` 和空 Secret reference；
- PaymentIntent 查询、取消、reissue 与 Checkout 公共查询/状态页；
- API Key grace/version-table rotation；
- Store IP rule 管理端写接口；
- 商户级业务配额和更细的 Redis 限流；
- SDK、WooCommerce、Webhook 和 TRON 付款闭环。

在这些能力完成前，认证探针成功只说明 credential 边界可用，创建成功也只
说明待支付账单已持久化，不能宣称链上资金已确认或生产收款闭环已经就绪。
