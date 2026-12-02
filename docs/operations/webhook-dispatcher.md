# Webhook Dispatcher 运行与安全边界

V30 Worker 从 PostgreSQL `infra.outbox_events` 物化不可变 Webhook Event，创建稳定
Delivery，并记录每次 HTTP Attempt。PostgreSQL 是唯一队列事实源；Redis 故障不会
删除或确认 Delivery。

## 投递保证

- `payload_bytes` 在 Event 创建时固化，签名和发送使用完全相同的字节；
- `delivery_id` 在自动重试和人工重发中不变，接收方必须原子去重；
- Claim 使用 `delivery UUID + delivery_id + outbox_event_id + attempt_no + owner +
  generation + expiry` 完整 fence；错配或过期结果只能得到 `STALE_LEASE`；
- 只有 HTTP 200–299 标记 `DELIVERED`；失败按立即、1m、5m、15m、1h、6h、24h
  重试，第八次失败进入 `DEAD_LETTER`；
- 远端成功、本地完成事务前崩溃会重发，这是至少一次语义，不是假装恰好一次。

## Secret 与签名

Webhook Secret 固定为 32 个随机字节。数据库只保存 endpoint/secret-version 绑定的
AES-256-GCM envelope（48-byte ciphertext、12-byte nonce、key version）；Worker
短暂解密后立即擦除。管理 API 创建或轮换 Endpoint 时只披露一次这些原始字节的
canonical 43 字符无填充 base64url 编码；Receiver 必须严格解码后以原始 32 bytes
验签，不能直接使用展示文本。签名为：

```text
v1=hex(HMAC-SHA256(secret, timestamp + "." + payload_bytes))
```

请求包含 `X-W2CPay-Event`、`X-W2CPay-Delivery`、`X-W2CPay-Timestamp`、
`X-W2CPay-Signature`、协议版本和 Secret 版本。时间戳由数据库创建 Attempt 时给出，
Worker 与数据库必须启用 NTP；超过 5 分钟漂移将 fail closed。
Event ID 固定为 `evt_[0-9a-f]{32}`，Delivery ID 固定为
`whd_[0-9a-f]{32}`；Delivery ID 仅在 Header 中，不能写入不可变 Event Body。

## SSRF 边界

Sender 只接受 HTTPS/443 和规范 DNS hostname，禁用环境代理、自动解压和连接复用。
每个请求及唯一允许的 307/308 跳转都会重新解析 DNS；只要答案中出现私网、环回、
link-local、保留地址或云 metadata 地址，整次请求即拒绝。连接固定到已验证 IP，并
复核实际 remote IP。响应头、正文、总请求均有超时/大小上限；Attempt 只保存经过
敏感键、Bearer、JWT 和已知 Secret 脱敏的有界正文及摘要。

## 配置

Worker 使用 `.env.example` 中 `W2CPAY_WORKER_WEBHOOK_*` 参数控制 poll、run/send
timeout、batch、并发、lease、响应上限和跳转上限。生产默认最多一次 307/308
跳转；建议端点直接返回 2xx，不使用跳转。

## Endpoint 生命周期与验证

V31–V33 已提供 Endpoint 创建、验证申请、激活、Secret 轮换和禁用 API。管理操作
使用 `store.write`、管理员 step-up、请求绑定、幂等回执、版本 CAS 和审计日志。
Secret 只在首次创建或轮换响应中披露；幂等重放不会再次返回明文。

验证 Challenge 固定 32 字节，使用独立 purpose-derived AES-256-GCM 加密，AAD 绑定
Attempt、Endpoint、配置版本和密钥版本。Worker 领取任务时使用 `SKIP LOCKED` 与
`lease_owner + lease_generation + locked_until`；只有精确租约持有者能完成或失败任务。
验证 HTTP 禁止代理及跳转，对全部 DNS 地址和实际连接地址进行公网校验与 pin。

## 尚未解除的生产阻断

V34 已增加 `PAID` 后的数据库履约 Hold 和 Store 范围
`POST /api/v1/fulfillment-acks`。ACK 必须通过 Merchant HMAC、Timestamp、Nonce、
IP、权限及 `Idempotency-Key` 边界，并绑定公开 invoice、delivery、event 与
invoice version。只有 `ACCEPTED/DUPLICATE` 解除 Hold；`REJECTED` 或超时会原子
转入 `MANUAL_REVIEW` 并写入持久 Outbox 告警。`OVERPAID` 不会自动产生可发货信号。

V35 提供了经过本地契约测试的 PHP Receiver SDK、PostgreSQL Receiver 参考和
WooCommerce 最小插件。它们使用 Delivery/Event 身份账本、Invoice Version 投影、
独立 once-only 履约命令和持久 ACK Outbox；旧 Paid 不产生履约资格，较高版本的
Manual Review、Refunded、Overpaid 会阻断尚未领取的命令，Worker 领取前再次核对
Paid Event/Version/Status/Funding Outcome。

V36 已在隔离的 WordPress 6.8.2、WooCommerce 10.0.4 与 MariaDB 11.4.5 中执行
真实 REST HTTP 矩阵，覆盖 Challenge、Paid、Delivery 重放/冲突、陈旧和同版本事件、
高版本风险阻断、Paid-only ACK Outbox，以及 ACK 租约释放和持久退避。migration 35
同时保证 `payment.paid` 的不可变 `data` 固化 `invoice_version` 与
`funding_outcome=EXACT`，而 Delivery ID 只存在于 Delivery/Header。

隔离 E2E 仍不证明商户生产部署、外网 TLS、PHP-FPM 任意点 kill、Action Scheduler
多实例接管或仓库/邮件/下载授权等不可逆业务已经安全。完成这些演练前不得开启自动
发货。ACK 只表示接收端接受/幂等处理通知，不表示物流已履约。
