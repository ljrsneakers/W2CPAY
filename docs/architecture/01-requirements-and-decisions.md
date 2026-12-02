# 需求分析与架构决策

## 1. 产品定义

W2C Crypto Pay 是一套服务器端、可私有部署、非托管的虚拟币收款网关。它把多个独立站以任意受支持货币计价的订单转换为 USDT-TRC20 账单，向付款人展示商户自己的公开收款地址，监听并验证链上转账，然后以可验证、可重试的 Webhook 通知独立站。

系统不是钱包，不持有资金，不生成或保存私钥，不签名链上转账，也不以浏览器跳转作为付款依据。

### 1.1 参与者

| 参与者 | 职责/交互 |
|---|---|
| Platform 管理员 | 管理系统、商户、权限、全局风控、链提供方和系统设置 |
| Merchant 用户 | 管理自己名下的 Store、钱包、账单、Webhook、API Key 和报表 |
| Store 后端 | 使用签名 API 创建/查询/取消账单，接收并验签 Webhook |
| 付款客户 | 打开托管收银台，从自己的钱包向指定地址转入精确 USDT |
| TRON Mainnet | 资金事实来源 |
| TRON 提供方 | TronGrid、自建节点或备用 API，只作为链数据传输通道 |
| 报价提供方 | 提供带时效的任意计价币种/收款资产报价 |
| Telegram | 接收运营通知，不参与支付真值判断 |

### 1.2 Platform、Merchant、Store 层级

```text
Platform
└── Merchant
    ├── Store A
    │   ├── API Keys
    │   ├── Webhook Endpoints
    │   ├── Checkout Branding
    │   └── Allowed IPs / Domains
    ├── Store B
    └── Store C
```

授权、幂等、外部订单号、回调端点、品牌和风控的最小隔离单位均为 Store。钱包默认属于 Merchant，并可显式授权给一个或多个 Store；禁止因同属一个 Merchant 而自动跨 Store 泄露账单或 API 权限。

## 2. 范围

### 2.1 V1 必须交付

- USDT、TRON Mainnet、TRC20；
- 多 Merchant、多 Store、多公开收款地址；
- Store 级 API Key、API Secret、Webhook Secret、回调和跳转配置；
- HMAC API、时间戳、Nonce、IP 白名单、限流、Idempotency-Key；
- 多货币计价与报价、商户加价、精确 Decimal 计算、唯一金额尾数；
- 钱包过滤、轮询、并发锁、日限额和健康状态；
- 托管 Checkout、二维码、复制、倒计时和状态轮询；
- TRON Adapter、主备提供方、回退重扫、去重、最终确认；
- 多笔付款分配、少付、多付、过期后付款和人工复核；
- Webhook 事件、签名、持久化、重试、查看和手动重发；
- Telegram 到账/异常通知；
- 管理后台、RBAC、2FA、审计、健康和基本报表；
- PHP SDK、Node.js SDK、cURL/PHP/Node 示例、WooCommerce 插件；
- Docker Compose、Nginx、HTTPS、迁移、初始化、备份、恢复、更新、回滚；
- 单元、集成、API、并发、故障、安全和插件测试。

### 2.2 V1 明确不做

- 保存助记词、私钥、钱包密码或交易所凭据；
- 自动归集、自动链上退款、代付、提现、商户结算；
- 平台托管余额或内部资金账本；
- BEP20/ERC20/Polygon/Solana/BTC/ETH 等其他链或资产；
- 手续费分账、清结算和 SaaS 计费；
- 依赖前端跳转、区块浏览器 HTML 抓取或单一第三方回调确认付款；
- 在不能唯一证明付款归属时自动猜单。

多链、资产、自动退款和结算只预留接口及数据模型扩展点，V1 不实现空壳式“假支持”。

## 3. 功能需求分解

### 3.1 商户接入

1. Store 后端通过 HMAC 签名创建 Payment Intent。
2. 系统验证 API Key、Store 状态、权限、源 IP、时间窗、Nonce 和签名。
3. `Idempotency-Key` 对 Store 唯一；相同规范化请求返回同一资源，不同请求返回 `409 IDEMPOTENCY_CONFLICT`。
4. `external_order_id` 对 Store 唯一，防止商户换幂等键重复建单。
5. 回调 URL 必须来自 Store 已验证端点；请求不能注入任意 URL。
6. 响应金额均为字符串，并返回不可预测的公共 ID 和 Checkout URL。

### 3.2 多货币计价、报价和精确金额

1. “订单计价币种”和“实际收款资产”是两个正交维度。`pricing_currency` 可以是法币或数字资产；V1 的 `payment_asset` 固定为 TRON Mainnet 上的 USDT。
2. 币种来自 `currencies` 注册表，而不是代码中的法币枚举。注册表至少区分 `FIAT`、`CRYPTO`，保存 code、名称、显示精度、计算精度和启用状态。
3. V1 初始可启用 USD、EUR、GBP、CNY、HKD、BRL、USDT；USDC、BTC、ETH 等计价币种可在报价来源和风控规则就绪后直接启用，不改变 Invoice 模型。
4. 每张账单保存不可变报价快照：计价币种、收款资产、来源、方向、市场价、加价、失效时间和计算结果。
5. 约定汇率方向为 `pricing currency units per 1 payment asset unit`。例如 `1 USDT = 1 USD` 时，`USD/USDT` rate 为 `1`；以 BTC 计价、USDT 收款时，则保存 `BTC per 1 USDT`。
6. 计价币种与收款资产相同（例如 USDT → USDT）时使用受信的单位报价 `1`，不调用所谓“法币汇率”服务，但仍生成可审计报价快照。
7. 基础金额公式：

   ```text
   converted = pricing_amount / quote_rate
   marked_up = converted × (1 + platform_markup + merchant_markup + store_markup)
   base_payment_amount = 按收款资产精度向上量化(marked_up)
   expected_payment_amount = base_payment_amount + unique_suffix
   ```

8. 所有运算使用明确精度和舍入模式；禁止二进制浮点。
9. USDT-TRC20 的链上事实值使用 6 位 decimals 的原子整数；API 展示用 Decimal 字符串。
10. 默认尾数步长 `0.0001 USDT`，范围由 Store 配置；建议初始范围 `0.0001–0.0099`，容量不足时再扩展，避免对客户形成过大的额外付款。该默认范围每个钱包、同一 base、重叠窗口只有 99 个槽位，必须执行 bucket 容量、Store/base 限流和跨钱包分散。
11. 每个 Rate Pair 配置固定方向、绝对 `min_rate/max_rate`、最少来源数、最大来源偏差、最大总加价和配置版本；任何来源（包括人工固定价）超界都 fail closed，不允许 clamp 或自动扩大边界。
12. Rate `Source` 是平台注册的独立经济来源和 `trust_domain`，身份不能由
    Provider 响应、Merchant 输入或 Endpoint metadata 自行声明。目标架构允许
    同一 Source 下多个 Endpoint/Backend 按优先级故障切换，并在 Pair
    `minimum_sources` 中始终只计一个来源；当前 v24 Pair Config/composition
    仍只选择一个 Endpoint，有序 Endpoint 自动切换尚未接通。
13. 不同 Source 必须使用不同 `trust_domain` 才能共同满足多来源策略；同源镜像、
    同一上游的 reseller 或同一密钥下多个 URL 不能膨胀仲裁票数。一个 Pair
    collection 不能混用 `MARKET` 与 `MANUAL_FIXED`。
14. 外部 Provider 网络 I/O 属于独立 `rate-ingestor`，不在 API request 或核心
    数据库事务内发生。API 只消费 PostgreSQL 中已登记、未撤销、满足 freshness、
    absolute bounds、source count 和 deviation policy 的 observation/candidate；
    缺失、过期或证据不足一律拒绝创建，不能回退为 1:1。
15. 每条 observation 保存 Provider、Endpoint、Pair Config 版本、v2 Provider
    event key 摘要、接收/观察/有效时间、规范化 evidence 及 ingestion
    fingerprint。v2 key 绑定 Pair Scope key/config、Pair、Source 和 Provider
    `ExternalEventID`；rate、观察/有效时间与 evidence 属内容 fingerprint。
    ACTIVE 证据的精确重放返回 `REPLAYED`；已撤销证据即使内容相同也返回
    `INELIGIBLE`，不能复活；同事件身份但内容不同必须作为 `CONFLICT` fail
    closed，不能覆盖旧证据；同一观察时间的不同 event ID 必须能并存。
    Coinbase/Kraken 以 trade ID 为 event ID；Kraken cursor 只校验而不入
    evidence；Manual 以 config version + collector timestamp 形成 event ID。
    Evidence 有大小上限并递归禁止 Secret、认证头和常见敏感字段。
16. Endpoint 数据只保存不透明 `credential_secret_ref`；API、数据库、证据和
    日志不得保存或返回 Secret material。Secret resolver 位于 Rate Ingestor
    composition boundary。当前 Coinbase/Kraken public adapter 不需要凭据，
    已由 `cmd/rate-ingestor` 接通 DB lease scheduler；V1 runtime 会拒绝任何
    非 `NONE` 认证或非空 Secret reference。Credential resolver、认证型
    Provider、生产注册和真实网络联调尚未实现。
17. Rate Ingestor 通过数据库租约和 generation fencing claim 到期 Pair，旧 lease
    owner 不能 ingest/complete；Provider/Endpoint/Pair Config 或 Rate Pair
    安全配置/version 变化会清理租约、标记 `STALE_CONFIG` 并撤销旧 ACTIVE
    evidence。提交 Invoice 时以数据库时间校验 quote 仍有效且覆盖
    `commit_margin`。Invoice 提交后金额锁定至账单到期，quote 后续过期不得触发重价。

### 3.3 钱包与金额分配

候选钱包必须同时满足：

- `status=ACTIVE`、`health_status=HEALTHY`，Tether blacklist 为未过期 `CLEAR`，地址控制权为 `VERIFIED` 或有 MFA/双人审批的 `EXEMPTED`；
- 属于当前 Merchant 且允许当前 Store 使用；
- 网络、资产和合约完全一致；
- 金额在钱包最小/最大范围内；
- 已确认入账 + 有效保留金额 + 本单金额不超过日限额；
- 当前开放账单数未达到容量；
- 未处于人工维护或 watcher 长时间未同步状态。

排序基线：

```text
current_pending_count ASC,
last_assigned_at ASC NULLS FIRST,
priority DESC,
wallet_id ASC
```

选择和金额保留必须在同一 PostgreSQL 事务内完成，并使用行锁和唯一约束作为最终并发保护。Redis 锁不能承担资金正确性。

### 3.4 链上监听和匹配

每条候选转账必须验证：

- 网络为 TRON Mainnet；
- 事件来自 Tether 官方 USDT-TRC20 合约；
- 事件签名是 TRC20 `Transfer(address,address,uint256)`；
- 合约执行回执成功；
- `to_address` 是启用或历史有效的钱包地址；
- 原子金额可按 6 decimals 无损解析；
- `txid + event_index` 未被处理；
- block number、block hash、block timestamp 完整；
- 最终付款只基于两个不同 `trust_domain` 独立取得且字段一致的 solidified 证明；单一 Provider 只能发现或维持确认中状态。

官方 USDT-TRC20 Mainnet 合约为 `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t`，生产代码不得只依赖配置文件中的字符串，还应以只读、版本化资产注册表校验。地址依据见 [Tether Supported Protocols](https://tether.to/en/supported-protocols/)。

TRON 官方建议同时核对交易执行状态和事件日志；不能看到一个 `Transfer` 日志就忽略失败回执。参考 [TRON Event Log](https://developers.tron.network/docs/event) 和 [Exchange/Wallet Integration](https://developers.tron.network/docs/exchangewallet-integrate-with-the-tron-network)。

### 3.5 Webhook

- 状态变更与 Outbox 事件同事务提交；
- Worker 生成稳定 `event_id` 和对“事件 + 端点”稳定的 `delivery_id`；
- 自动重试和人工重发沿用同一 `delivery_id`，便于独立站去重；
- 只有 200–299 成功；
- 计划发送点为事件发生后的 `0m, 1m, 5m, 15m, 1h, 6h, 24h`；
- 每次尝试单独保存目标、请求头摘要、请求体、响应码、受限响应体、耗时和失败分类；
- 24 小时后仍失败进入 dead-letter 状态，后台告警；
- 独立站必须先验签，再按 `delivery_id` 原子去重，最后更新订单。

## 4. 系统不变量

以下规则必须由数据库约束、集中式领域服务和测试共同保证：

1. 一条 `network + txid + event_index` 链上事件只存在一条事实记录。
2. 一条链上 Transfer 事件同一时刻最多有一个有效账单分配。
3. 未释放的保留中，不存在相同的 `wallet/network/asset/contract/expected amount`。
4. 一张账单只能属于一个 Merchant 和一个 Store，Store 必须属于该 Merchant。
5. `received_payment_amount` 等于所有未撤销 allocation 的确认规则下聚合值，不能由管理 API 任意写入。
6. `PAID` 不能在两个独立信任域的终局性证明缺失、过期或冲突时出现；`OVERPAID` 可以表示已观察到但尚未最终确认的超额转账，但绝不能来自失败回执、错误合约或错误地址，且不能被独立站当作履约信号。
7. 运行时数据库角色不能直接修改 Invoice 的状态、金额聚合、版本和状态时间；所有外部可观察变化递增统一的 `invoice_version`，状态变更都有历史，人工高风险操作都有审计和原因。
8. `payment.paid` Outbox 事件与 `PAID` 状态要么同时提交，要么都不提交。
9. 相同 Store + Idempotency-Key + 请求哈希只能指向一个结果；claim/complete 使用 owner、generation fencing 和 lease，过期旧 owner 不能完成提交。
10. checkout token、API Secret、Webhook Secret、Telegram token、2FA secret 均不以明文入库或入日志。
11. 任何外部提供方、Tether blacklist 查询或 KMS 故障不得导致系统把“不知道”解释成“已支付”或“钱包可用”。
12. 所有服务重启后都能从 PostgreSQL cursor、Outbox 和状态事实恢复，而不依赖进程内内存。

## 5. 关键架构决策

### 5.1 模块化单体，不做微服务

V1 业务复杂度主要来自资金状态一致性，而不是独立扩缩容。共享领域模型、单数据库事务和同一代码库能显著降低分布式一致性风险。API、Watcher、Worker、Rate Ingestor 拆成进程是为了故障隔离、最小权限和独立伸缩，不代表拆成独立数据库的微服务。V1 的链上结算仍固定为 TRON Mainnet 官方 USDT-TRC20；Rate Ingestor 扩展的是订单 `pricing_currency`，不是暗示已支持其他链上收款资产。

### 5.2 PostgreSQL 是事实源

账单、金额保留、交易、分配、状态历史、幂等、Nonce、Outbox 和扫描 cursor 均持久化到 PostgreSQL。Redis 丢失后允许性能下降或任务延迟，但不能丢账、重复记账或绕过认证。

### 5.3 计价币种与收款资产解耦

Payment Intent 保存 `pricing_currency + pricing_amount`；Invoice 保存 `payment_network + payment_asset + expected_payment_amount`，二者通过不可变 `exchange_rate_quote` 连接。这样：

- USD、CNY、BTC、ETH 或 USDT 计价都走同一创建接口；
- V1 仍只需要实现 USDT-TRC20 的链适配器；
- 将来增加 USDC、BTC 或 ETH 收款时，不需要把原有 `fiat_*` 字段迁移成另一套模型；
- Webhook 同时返回 `pricing_*` 和 `payment_*`，独立站不会混淆订单面值与链上实收。

### 5.4 sqlc + pgx

支付分配需要显式 SQL、`FOR UPDATE SKIP LOCKED`、部分唯一索引、`ON CONFLICT` 和可审计事务边界。`sqlc + pgx` 比隐藏 SQL 行为的 Active Record 更适合核心路径。普通后台查询可封装 repository，但不得绕过领域服务直接改资金状态。

### 5.5 双重金额表示

- 链上原始值：原子整数，Go 使用 `big.Int`，PostgreSQL 使用 `NUMERIC(78,0)`；
- 报价和显示值：高精度 Decimal，PostgreSQL 使用 `NUMERIC(38,18)`；
- API：只接受和返回规范化十进制字符串；
- 进入链匹配前必须把显示 Decimal 转换为原子整数并验证可整除，不允许悄悄截断。

这比仅使用通用 Decimal 更容易证明链上金额完全一致，同时满足未来 18 decimals 资产扩展。

### 5.6 Transactional Outbox + Asynq

业务事务先写 PostgreSQL `outbox_events`。Dispatcher 通过 `FOR UPDATE SKIP LOCKED` 领取未发布事件并投入 Asynq；即使提交后 Redis 暂时不可用，事件仍会留在 PostgreSQL 重试。Worker 的处理器按业务唯一键幂等，Asynq 只负责调度，不承担“恰好一次”承诺。

### 5.7 链最终性策略

V1 可以先展示 `DETECTED/PARTIAL/CONFIRMING/OVERPAID`；其中 `OVERPAID` 不是履约信号。生产环境所有 `PAID` 都要求两个不同运营信任域各自从 solidified 接口取得同一交易/事件，并在 txid、event index、区块号/哈希/时间、回执、官方合约、from/to 和原子金额上完全一致。同一供应商的两个 Key、域名或区域只能算一个信任域。

第二来源不可用或落后时保持 `CONFIRMING`；字段冲突时进入 `FINALITY_CONFLICT/MANUAL_REVIEW` 并隔离异常 Provider；禁止任何超时后自动降级为 1-of-1。TRON solidified 是协议基线，双来源用于防御 Provider/索引器/缓存被攻陷或返回错误，参考 [TRON transaction confirmation](https://developers.tron.network/docs/tron-protocol-transaction)。

### 5.8 Secret 必须可恢复加密

“只保存 API Secret 的单向哈希”与 HMAC 验签相互矛盾：服务端必须拥有 HMAC 密钥。V1 采用：

```text
数据库：secret_ciphertext + nonce + key_version + secret_fingerprint
数据库之外：W2CPAY_MASTER_KEY（Docker Secret / KMS / Vault）
算法：带随机 nonce 的 AEAD（AES-256-GCM 或 XChaCha20-Poly1305）
```

Secret 创建后只在 TLS 响应中展示一次；之后后台只显示 Key ID、尾部指纹和轮换状态。主密钥轮换通过 key version 渐进重加密。数据库备份本身不能解出 Secret。

V1 默认不缓存 API/Webhook/TOTP Secret 明文，只缓存密文和 metadata；每次使用时解密到短生命周期字节缓冲并尽力清零。KMS/Vault 模式只允许有绝对 TTL、容量上限和 singleflight 的 DEK 缓存；TTL 到期且 KMS 不可用时 fail closed。AEAD AAD 绑定 purpose、tenant、object/key id、secret version 和 encryption key version；生产禁 core dump、公开 pprof 和非授权 ptrace。Webhook Delivery 固定 `secret_version`，旧版本保留到重试窗口和相关备份生命周期结束。

### 5.9 Checkout token 哈希查找、密文重取

Checkout URL 使用至少 256-bit CSPRNG token。数据库保存 `SHA-256(token)` 作为公开页面查找键；为了在幂等重放和授权 Store 查询时返回同一 Checkout URL，另保存带独立 key version 的 AEAD 密文，绝不保存明文。公开查询只对请求 token 求摘要并常量时间比较，不能触发解密。`invoice_no` 和 `payment_id` 仍使用带前缀的 ULID 作为公共追踪号，但 Checkout 权限不依赖其不可猜性。

### 5.10 共享地址下的异常金额不猜单

唯一尾数能可靠处理“严格按页面金额付款”的常规路径，却不能从数学上唯一解决共享地址上的任意少付/多付。例如同一地址存在 `100.0007` 和 `100.0008` 两张账单，第一位客户多付 `0.0001` 会与第二张账单精确碰撞。

V1 采用以下顺序：

1. 先找地址、合约、时间窗和精确原子金额唯一匹配；
2. 无精确匹配且该地址只有一个可归属账单时，可分配为 PARTIAL/OVERPAID；
3. `from_address` 只作为人工复核上下文；交易所热钱包或同一 sender 的多个订单使其不具备自动归属证明力，V1 不实现 `SENDER_BOUND` 自动匹配；
4. 多个候选或证据冲突时，不更新任何账单付款状态，记录 `UNMATCHED` 并建立人工复核案件；
5. 需要自动支持任意少付/多付的 Store 应启用 `EXCLUSIVE_ADDRESS`，保证一个地址同一时间仅服务一张开放账单；
6. 金额在账单过期后继续隔离一段可配置的 `reuse_quarantine`（默认 24 小时），避免迟到转账落到新账单。

“不误发货”优先于“自动匹配率”。

### 5.11 两阶段幂等和事务外报价

创建接口先在短事务中取得 `IN_PROGRESS` claim（`lease_owner +
lease_generation + locked_until`）并提交，再从 PostgreSQL 准备受信任且新鲜的
QuoteCandidate，最后在核心短事务中用 fencing token 重新锁 claim、校验 quote、
分配钱包/尾数并原子写入 Intent、Invoice、History、Webhook、Outbox 和
`COMPLETED` 响应。外部 Rate Provider 请求由独立 Rate Ingestor 提前采集，
不属于创建请求路径。过期 claim 只允许 CAS 接管；旧 generation 永远不能完成。
数据库事务内禁止任何 HTTP、DNS、RPC、TRON、Telegram、Webhook 或 Rate
Provider 调用。

### 5.12 数据库状态写保护

Invoice 受保护列的写权限不授予 API/Watcher/Worker。表由 NOLOGIN owner 持有，运行时只能执行撤销了 `PUBLIC EXECUTE`、固定安全 `search_path` 的窄 `SECURITY DEFINER` 函数。函数从数据库事实重算 guard，并在同一事务更新 Invoice、连续 `invoice_version`、历史、Webhook/Outbox 和必要 Audit；防御性 trigger 阻止直接更新和缺少配套事实的提交。

### 5.13 PaymentIntent 与重新开票

`external_order_id` 唯一性永久落在 PaymentIntent。PaymentIntent 从 V1 起允许 1:N Invoice Attempt；普通重复创建只返回现有资源或冲突，不隐式重开。只有显式 reissue 命令才能在当前 Invoice 为 `EXPIRED/CANCELLED` 且零有效资金、无未解决 Review、Watcher 追平且系统不在恢复模式时创建新 Quote、地址、尾数和 Checkout Token。

## 6. 非功能需求与建议 SLO

以下为 V1 上线目标，最终数值需结合服务器规格和订单峰值压测确认：

| 维度 | 建议目标 |
|---|---|
| 创建账单 API | 缓存命中时 P95 < 300ms，P99 < 800ms |
| Checkout 状态查询 | P95 < 200ms |
| 链上检测 | 提供方可用时，转账可见后 P95 < 30 秒 |
| 最终付款通知 | solidified 后 P95 < 20 秒创建并开始投递 |
| API 可用性 | 月度 99.9%，但链提供方故障时必须 fail-safe |
| 数据正确性 | 重复记账、错误 `PAID` 的容忍度为 0 |
| RPO | PostgreSQL 建议 ≤ 5 分钟；仅每日全量备份不满足支付系统要求 |
| RTO | 建议 ≤ 2 小时，并每季度恢复演练 |
| 日志 | JSON 结构化，UTC 时间，trace/request/event/delivery ID 可关联 |
| 测试 | 核心支付包语句覆盖率 ≥ 80%，关键不变量必须有性质/并发测试 |

## 7. 技术选型

| 层 | 选择 | 理由 |
|---|---|---|
| Go | 当前受支持稳定系列（设计日为 1.26.x） | 并发、静态编译、低运行开销、标准库网络和密码能力成熟 |
| HTTP | Gin | 生态成熟、接近 `net/http`、中间件和测试简单 |
| DB | PostgreSQL 16 | 强事务、行锁、部分索引、JSONB、`NUMERIC`、`inet/cidr` |
| SQL | pgx + sqlc | 显式事务、编译期类型、便于审计关键 SQL |
| Migration | goose 或 golang-migrate，阶段二固定一种 | SQL-first、可审查、支持 up/down 策略 |
| Redis/Queue | Redis 7 + Asynq | 限流、缓存、延时任务和重试；配合 Outbox 消除提交窗口 |
| 金额 | `big.Int` +高精度 Decimal 封装 | 链上整数精确，报价舍入显式 |
| API 契约 | OpenAPI 3.1 contract-first | SDK、示例、测试和文档共享一个事实源 |
| Admin/Checkout | Vue 3 + TypeScript | 组件生态成熟，两个前端可共享 API client 和设计 token |
| 可观测性 | slog/zerolog 类 JSON logger + Prometheus/OpenTelemetry | 结构化关联、指标和追踪标准化 |
| 部署 | Docker Compose + Nginx | 满足轻量私有部署，减少首版运维复杂度 |

具体第三方库和镜像都必须在阶段二以 lockfile/digest 固定，并经过许可证和漏洞扫描；架构文档不把“最新”当作可复现版本。

## 8. 安全边界与隐私

- Checkout 只暴露完成付款所需的最少字段，不返回 metadata、内部 UUID、客户 IP 或 Store Secret。
- 管理员 access token 短时有效并仅存内存；refresh token 放 `HttpOnly + Secure + SameSite=Strict` Cookie，数据库只存摘要并逐次轮换。重用已旋转 token 会原子撤销整个 family；刷新和其他 Cookie 状态变更使用 Origin + CSRF 校验。
- 密码使用 Argon2id；2FA 使用 TOTP，secret 加密，恢复码只存强哈希。成功 TOTP time step 以数据库唯一约束一次性消费；step-up challenge 绑定具体 user/session/action/resource/body hash。
- 所有 IDOR 检查都从当前用户的 Merchant/Store scope 构造 SQL，不能先查全局对象再只靠前端隐藏。
- Store API Key 权限默认最小化；创建、轮换、撤销均写审计。未知/撤销/过期 key 使用进程内 dummy secret 完成同长度 HMAC 路径，系统性解密故障返回 503；认证标量头必须恰好出现一次，重复/逗号合并/非法空白立即拒绝。
- 日志脱敏器在结构化日志入口统一屏蔽 Secret、JWT、Cookie、Authorization、签名、密码、TOTP、完整个人信息。
- 生产环境禁止调试端点、pprof 和详细健康信息公开；公开 `/health` 只返回总体状态。
- 法律、税务、制裁和 AML 义务取决于运营主体与客户地区；“非托管”不能替代法律审查。

## 9. 参考架构的吸收边界

- EPUSDT：只吸收轻量部署、地址与金额组合保留、轮询扫描和异步通知的思路；
- Bitcart：只吸收 Core/API/Admin 的模块化、Store/Invoice 抽象、SDK 和插件边界；
- SHKeeper：只吸收多笔付款、少付/多付、交易与账单分离及运维可见性；
- 不复制这些项目的源代码、数据库结构、接口实现或授权受限资产。

公开资料入口：

- [EPUSDT / GM Pay repository](https://github.com/assimon/epusdt)
- [Bitcart architecture](https://docs.bitcart.ai/development/architecture)
- [Bitcart plugin model](https://docs.bitcart.ai/guides/bitcart-plugins-dev)
- [SHKeeper API](https://shkeeper.io/api/)
- [TRON TRC20 transaction history](https://developers.tron.network/docs/get-trc20-transaction-history)
- [TRON event subscription](https://developers.tron.network/docs/event-subscription)
