# 系统架构、支付数据流与安全边界

## 1. 系统上下文

```mermaid
flowchart LR
    Payer["付款客户<br/>浏览器 + 钱包"]
    Store["独立站后端<br/>WooCommerce / PHP / Node"]
    Admin["平台/商户管理员"]
    Tron["TRON Mainnet"]
    Rate["外部汇率 Endpoint<br/>生产未注册/联调"]
    Telegram["Telegram API"]

    subgraph W2C["W2C Crypto Pay"]
        Edge["Nginx / HTTPS Edge"]
        Checkout["Checkout Web"]
        AdminWeb["Admin Web"]
        API["API Server"]
        Watcher["Blockchain Watcher<br/>Shadow Discovery"]
        AttestorA["Finality Attestor A"]
        AttestorB["Finality Attestor B"]
        Matcher["Finalized Exact Matcher<br/>DB-only"]
        Worker["Worker"]
        RateIngestor["Rate Ingestor<br/>Coinbase / Kraken / Manual adapters"]
        PG[("PostgreSQL<br/>业务事实源")]
        Redis[("Redis / Asynq<br/>辅助调度")]
    end

    Payer -->|"打开 Checkout / 查询状态"| Edge
    Store -->|"HMAC API"| Edge
    Admin -->|"MFA 管理会话"| Edge
    Edge --> Checkout
    Edge --> AdminWeb
    Edge --> API

    Payer -->|"USDT-TRC20 转账"| Tron
    Watcher -->|"只读链查询"| Tron
    API -->|"读取/事务写入"| PG
    Watcher -->|"链事实、Probe、Batch、Cursor"| PG
    AttestorA -->|"独立证明 A"| PG
    AttestorB -->|"独立证明 B"| PG
    Matcher -->|"finality / exact-match 窄函数"| PG
    Worker -->|"过期 Nonce + Quote candidate 清理；后续 Outbox、Delivery、过期任务"| PG
    RateIngestor -->|"claim/ingest/complete 窄函数"| PG
    API <--> Redis
    Worker <--> Redis
    AttestorA -->|"独立只读查询"| Tron
    AttestorB -->|"独立只读查询"| Tron
    RateIngestor -.->|"受控 adapter 已实现；生产 Source 未放行"| Rate
    Worker -.->|"后续签名 Webhook"| Store
    Worker -.->|"后续最小化通知"| Telegram
```

资金路径始终是 `付款客户钱包 → TRON Mainnet → 商户公开收款地址`。箭头进入 W2C 的均为数据或控制流，不是资金流。

## 2. 容器/进程架构

```mermaid
flowchart TB
    subgraph Public["公网"]
        Client["客户 / Store / 管理员"]
    end

    subgraph EdgeZone["Edge Zone"]
        Nginx["nginx :80/:443"]
        AdminWeb["admin-web<br/>静态资源"]
        CheckoutWeb["checkout-web<br/>静态资源"]
    end

    subgraph AppZone["Application Zone"]
        API["api<br/>HTTP + Domain Services"]
        Watcher["watcher<br/>Strict Shadow Discovery"]
        Worker["worker<br/>Runtime Evidence Maintenance + Future Jobs"]
        RateIngestor["rate-ingestor<br/>Lease + Fetch + Normalize + Evidence"]
        AttestorA["finality-attestor A<br/>profile disabled"]
        AttestorB["finality-attestor B<br/>profile disabled"]
        Matcher["matcher<br/>Finality Evaluation + Exact-only Settlement"]
    end

    subgraph DataZone["Data Zone"]
        PG[("PostgreSQL 16")]
        Redis[("Redis 7 / Asynq")]
    end

    subgraph External["受限外部依赖"]
        DiscoveryProviders["TRON Discovery Endpoints<br/>one leased per window"]
        TronPrimary["TRON finality trust domain A"]
        TronBackup["TRON finality trust domain B"]
        RateProviders["Rate Providers"]
        WebhookTargets["Verified HTTPS Endpoints"]
        TelegramAPI["Telegram"]
        BackupStore["Encrypted Object Storage"]
    end

    Client --> Nginx
    Nginx --> AdminWeb
    Nginx --> CheckoutWeb
    Nginx --> API

    API --> PG
    API --> Redis
    Watcher --> PG
    Worker --> PG
    Worker --> Redis
    RateIngestor --> PG
    AttestorA --> PG
    AttestorB --> PG
    Matcher --> PG

    Watcher --> DiscoveryProviders
    AttestorA --> TronPrimary
    AttestorB --> TronBackup
    RateIngestor -. "reviewed adapter required" .-> RateProviders
    Worker -.->|"future delivery"| WebhookTargets
    Worker -.->|"future notification"| TelegramAPI
    PG -. "encrypted backup/PITR" .-> BackupStore
```

上图的 Zone 是逻辑信任区，不是 Compose network 名。当前 Compose 中静态 Web
位于 `application`，Nginx→API 使用只有二者加入的 `api-proxy /29`；API 不加入
`application`。PostgreSQL 与 Redis 分别位于 `database`、`cache`。API 和
Worker 按职责加入 `cache`；Watcher 只加入 `database` 与 `egress`，不读取或
写入 Redis。Matcher 只加入 `database`，没有 `cache`、`egress`、`api-proxy`
或 `application` 网络。Rate Ingestor 同样只加入 `database` 与 `egress`，不加入
`api-proxy`、`application` 或 `cache`。Finality Attestor A/B 使用 database
与各自 outward-facing bridge。精确网络成员见
[05-project-and-deployment.md](05-project-and-deployment.md)。

### 2.1 进程职责

| 进程 | 可以做 | 不可以做 |
|---|---|---|
| API | 认证、授权、创建/查询账单、后台操作、Checkout 查询、从 PostgreSQL 准备受信 QuoteCandidate | 自行认定链上付款、直接访问外部 Rate Endpoint、直接发送 Webhook、任意写账单状态 |
| Watcher | v27 dual-source shadow discovery：领取 PostgreSQL 配对 cursor window，严格逐块验证官方 USDT Transfer，原子保存候选链事实、双来源 witness/decision、初始化 finality probe、记录不可变 batch 并推进 cursor | 匹配/分配 Invoice、修改 Invoice/Allocation/付款状态、评估 finality quorum、调用商户回调、持有私钥或使用 Redis 作为 cursor |
| Finality Attestor | 每个独立 Provider Group 用 purpose-specific LOGIN 和出口采集不可变 finality evidence | 扫描发现窗口、评估 quorum、修改 Transaction/Allocation/Invoice 或共用身份/出口冒充独立来源 |
| Matcher | 以 `w2cpay_matcher_login` 调用 finality batch 与 finalized exact-match 两个 DB 窄函数；当前仅把一笔已 final、无矛盾、唯一命中当前 reservation 的足额 Transfer 原子写为 `CONFIRMED` Allocation 和 `DETECTED→CONFIRMING→PAID`/History/Outbox | 直接读写业务表、读取计价币种/金额参与匹配、访问 Provider/Redis/Secret/公网，或处理少付、多付、分次、reorg、额外付款和 Webhook 投递 |
| Worker | 已实现过期 API Nonce 与未消费 Quote candidate 的组合清理；后续承载 Outbox、Webhook/Telegram、账单过期和重试 | 依据外部响应改变链上付款事实；直接访问两张证据表 |
| Rate Ingestor | 通过 generation-fenced lease claim Pair，调用当前 Pair Config 选定的 Endpoint，将规范化 Decimal/时间/evidence 交给数据库窄函数，并在首次成功 cycle 后维护组合健康 marker | 直接写汇率表、决定 Source/Trust Domain、把同源 Endpoint 当成多来源、在日志/证据中保存 Secret；cmd/DB scheduler 与 Coinbase/Kraken/Manual adapter 已接通，但生产注册和真实网络联调仍未完成 |
| Admin Web | 管理 UI | 保存 Secret、直接访问数据库、决定付款状态 |
| Checkout Web | 最小公开支付 UI | 读取 metadata、内部 UUID、Secret 或管理接口 |

API、Watcher、Worker、Rate Ingestor、Matcher 可启动多个副本，但关键并发由 PostgreSQL 控制：

- API：钱包/尾数分配使用行锁和唯一约束；
- Watcher：`chain_asset + scanner_name` 的 owner-configured cursor 通过
  generation-fenced 行租约只允许一个 owner 提交；目标集合、Provider/
  Endpoint 配置和 lease generation 都在 commit 时重验，不使用 advisory lock
  或 Redis cursor；
- Worker：当前运行时证据维护每批先尝试 transaction-scoped advisory lock，
  取得后在同一事务依次调用 Nonce 与 Quote candidate 两个有界函数；函数内部
  都使用 `FOR UPDATE SKIP LOCKED`，任一类返回完整 batch 都继续下一批；
  后续 Outbox/任务仍使用行 claim 和业务唯一键；
- Rate Ingestor：`FOR UPDATE SKIP LOCKED` 原子领取 Pair lease；每次 claim 递增
   generation，ingest/complete 必须匹配 owner + generation，配置版本变化会清
   lease 并撤销旧 ACTIVE evidence；
- Matcher：两个 DB 入口都要求 `READ COMMITTED`；finality 和 exact-match 各自
  是一个有界数据库事务，使用行锁、transaction-scoped advisory lock、唯一约束
  和锁后证据重验。Go 只提供 `1..100` 的 batch ceiling，不提供地址、金额、
  pricing 或 finality 决策；
- 副本崩溃后租约超时并由其他副本接管。

## 3. 模块边界

### 3.1 领域模块

| 模块 | 拥有的数据/规则 | 对外能力 |
|---|---|---|
| `auth` | 用户、会话、密码、TOTP、登录锁定 | 登录、刷新、登出、step-up |
| `rbac` | 角色、权限、Merchant scope | `Authorize(subject, permission, scope)` |
| `merchant` | Merchant 生命周期 | 创建、停用、查询 |
| `store` | Store、域名、IP、品牌、支付设置 | Store 配置快照和访问策略 |
| `apikey` | API Key、加密 Secret、Nonce | 创建/轮换/撤销、请求验签 |
| `rate` | Provider/Source、Trust Domain、Endpoint、Pair Config、租约、observation evidence、报价与加价 | 采集受信 observation、生成不可变 `RateQuote` |
| `wallet` | 地址、Store 授权、健康、容量、日限额 | 候选过滤、锁定、分配 |
| `invoice` | Invoice、金额 lease、幂等、状态历史 | 创建、过期、取消、读取 |
| `blockchain` | ChainAdapter、provider pool、cursor | 扫描和最终性查询 |
| `transaction` | 链上 Transfer 事实 | 幂等写入、重组标记、查询 |
| `payment` | Transaction ↔ Invoice allocation | 匹配、聚合、确认、复核 |
| `webhook` | Endpoint、Event、Delivery、Attempt | 签名、安全发送、重试 |
| `notification` | Telegram 配置和投递 | 基于领域事件发送通知 |
| `risk` | 限额、异常规则、地址变更保护 | 决策和复核案件 |
| `audit` | 追加式审计 | 记录和受权查询 |
| `setting` | 版本化配置、加密配置 | 按 scope 读取有效设置 |
| `health` | 组件 heartbeat 和指标视图 | liveness/readiness/admin health |

### 3.2 依赖规则

```mermaid
flowchart LR
    Transport["HTTP / CLI / Queue Handlers"]
    Application["Application Services<br/>Use Cases + Transactions"]
    Domain["Domain<br/>Money + State Machine + Policies"]
    Ports["Ports<br/>Repositories + Chain + HTTP Sender"]
    Adapters["Adapters<br/>Postgres + Redis + TronGrid + Telegram"]

    Transport --> Application
    Application --> Domain
    Application --> Ports
    Adapters --> Ports
```

规则：

1. HTTP handler 不直接调用 SQL；
2. repository 不承载状态迁移规则；
3. `payment` 可读取 invoice/transaction，但只能调用映射到受控数据库窄函数的状态机端口；运行时角色无保护列 UPDATE 权限；
4. `webhook`、`notification` 只消费领域事件，不反向修改付款事实；
5. ChainAdapter 返回规范化链模型，领域层不感知 TronGrid 的 JSON；
6. 所有外部调用接收 `context.Context`，设置连接、读取和总超时；
7. 跨模块事务由 application service 编排，不能靠进程内事件保证原子性。

### 3.3 已落地的过期运行时证据维护数据流

```mermaid
sequenceDiagram
    participant W as Worker Runner
    participant PG as PostgreSQL
    participant R as Redis
    participant M as Local Heartbeat Marker

    W->>PG: BEGIN + SELECT pg_catalog.set_config('statement_timeout', deadline, true)
    W->>PG: 立即尝试 pg_try_advisory_xact_lock
    alt 取得 transaction-scoped lock
        W->>PG: purge_expired_api_nonces(batch)
        PG->>PG: Nonce: FOR UPDATE SKIP LOCKED + bounded DELETE
        PG-->>W: api_nonces_deleted_count
        W->>PG: purge_expired_payment_intent_quote_candidates_v1(batch)
        PG->>PG: ACTIVE + expired candidate: FOR UPDATE SKIP LOCKED + bounded DELETE
        PG-->>W: quote_candidates_deleted_count
        Note over W,PG: 第二个函数失败或任一计数越界时整批 ROLLBACK
    else 其他 Worker 持锁
        PG-->>W: acquired=false
        W->>W: 记录 peer observation；不刷新 success
    end
    W->>PG: COMMIT；错误/取消用独立 cleanup context ROLLBACK
    W->>PG: Ping
    W->>R: Ping
    W->>W: 检查成功年龄 ≤ interval+timeout+min(interval,1m)
    alt 三项都健康且首次尝试已结束
        W->>M: 刷新本地 marker
    else 任一不健康
        W--xM: 不刷新
    end
```

未取得锁时在 `0..min(5s, interval)` 内短抖动后重试；只有实际取得锁并完成
purge 才更新 `LastSuccess`，所以长期 contention 会使调度健康过期。每轮最多
执行配置的 `max_batches`，不会无界清理。短暂数据库错误按
`min(5s, interval)` 起始上限做 full-jitter 指数退避并封顶 interval；达到最大
批次数的饱和轮次也会先让出。SQLSTATE class `42`（包括 `42501`）、无效 schema/
参数或不可能的数据库返回值是部署契约错误，Worker 以安全分类字段记录后
fail fast。每批显式事务设置由 context deadline 派生的本地
`statement_timeout`，取消路径用独立的有界 cleanup context rollback。真实
`w2cpay_worker_login` 只有清理函数 `EXECUTE`，没有
`auth.api_nonces` 表权限。

Redis 不是这项清理的依赖：Worker 延迟建立 Redis 连接，Redis 在启动或运行时
故障都不停止 PostgreSQL purge；但整体 marker 停止刷新。Redis Ping 恢复且
调度器仍新鲜后，marker 自动恢复。Worker 当前不运行 HTTP Server，
`GET /health/worker` 仍是目标接口而非现有能力。该维护流也不创建
`PaymentIntent` 或付款事实。

### 3.4 v24 受信任汇率摄取边界

以下是 `000024` 数据库契约和 `cmd/rate-ingestor` 当前已接通的数据流。
Coinbase/Kraken/Manual adapter、DB repository/scheduler、租约 fencing、入库/
完成回报及健康 marker 已实现并通过受控测试；真实外部网络联调、生产 Source
注册/审批和 credential Secret resolver 仍未实现，因此当前不能据此宣称已上线
真实市场报价。Go Registry 已经能在同一 Source 内对多个 Backend 做优先级
failover，但 v24 Pair Config 目前只持久化一个选定 Endpoint，composition 每个
claim 也只注册该 Endpoint；有序 Endpoint 集合的持久化与运行时映射仍待实现。
当前 provider allowlist 为 `COINBASE_EXCHANGE`/`coinbase.com`、
`KRAKEN_SPOT`/`kraken.com` 和 `MANUAL_FIXED`；V1 只接受
`auth_scheme=NONE` 与空 credential reference/fingerprint。TLS SPKI pin verifier
尚未实现，非空 pin 配置必须 fail closed。

```mermaid
sequenceDiagram
    participant RI as Rate Ingestor
    participant DB as PostgreSQL
    participant SR as Secret Resolver
    participant EP1 as Source A Endpoint 1
    participant EP2 as Source A Endpoint 2

    RI->>DB: claim_due_rate_provider_pairs_v1(owner, lease, limit)
    DB->>DB: FOR UPDATE SKIP LOCKED + generation fencing
    DB-->>RI: registered Provider/Pair/selected Endpoint + opaque secret_ref
    opt 未来：Endpoint 需要凭据且 resolver 已评审部署
        RI-->>SR: resolve(secret_ref)
        SR-->>RI: short-lived secret bytes
    end
    Note over RI,SR: 当前 V1 runtime 仅接受 Auth NONE + 空 secret_ref
    RI-->>EP1: 当前选定 Endpoint 的 bounded fetch
    alt Endpoint 1 可用
        EP1-->>RI: provider event ID + rate/time/validity/evidence
    else timeout/429/circuit open
        RI-->>EP2: 未来：同一 Source 内优先级故障切换（DB/composition 映射待接）
        EP2-->>RI: 同一 Source 的 observation
    end
    Note over EP1,EP2: 两个 Endpoint 始终只贡献一票，不构成两个独立 Source
    RI->>DB: ingest_exchange_rate_observation_v1(lease + v2 observation key + normalized content)
    DB->>DB: 派生 source/trust identity；校验 freshness/bounds/evidence；计算 content hash
    DB-->>RI: INGESTED / REPLAYED / INELIGIBLE / CONFLICT
    RI->>DB: complete_rate_provider_poll_v1(lease, outcome)
    DB->>DB: success reset；failure backoff/circuit；open 时 revoke ACTIVE evidence
```

Coinbase/Kraken adapter 以 Provider `trade_id` 作为 `ExternalEventID`。应用把
Pair Scope key/config、payment/pricing Pair、Source 与该 event ID 绑定为 v2
observation key；rate、`observed_at`、`valid_until` 与 evidence 进入独立内容
fingerprint。Kraken cursor 只做响应契约校验，不进入 evidence。Manual Fixed
使用 Pair Scope config version 与 collector timestamp 组成事件 ID。数据库以
Pair Config + v2 key 摘要去重，因此同一 `observed_at` 的不同 trade ID 可并存；
同事件同内容才是 replay，同事件不同内容是 conflict。

Provider、Endpoint 和 Pair Config 每次修改都必须递增 `config_version`；Rate
Pair 的 status/version/安全字段变化也会触发失效。数据库会使旧 lease 失效、
把 runtime 标为 `STALE_CONFIG` 并撤销依赖旧配置的 ACTIVE observation。
`Source` 对应独立经济
来源与 `trust_domain`，Endpoint 仅是该 Source 的传输后端。`credential_secret_ref`
是外部 Secret Store 的不透明引用；claim 可以把引用交给专用进程，但数据库和
只读角色不能读取 Secret material，evidence 也递归拒绝常见敏感 key。

## 4. 创建支付账单数据流

```mermaid
sequenceDiagram
    autonumber
    participant S as Store Backend
    participant A as API Auth
    participant I as Idempotency Service
    participant R as Trusted Rate Candidate Service
    participant W as Wallet Allocator
    participant DB as PostgreSQL
    participant O as Outbox Dispatcher

    S->>A: POST + HMAC headers + Idempotency-Key
    A->>A: 单值头/raw body/dummy-or-real HMAC
    A->>DB: 认证事务唯一写入 Nonce；COMMIT
    A->>I: 规范化命令 + request fingerprint
    I->>DB: Tx A: 重验 Key/Tenant version/status；claim IN_PROGRESS(owner,generation,lease)
    DB-->>I: COMMIT claim

    alt COMPLETED 且 fingerprint 相同
        I-->>S: 重放原 HTTP 响应和 Checkout
    else fingerprint 不同
        I-->>S: 409 IDEMPOTENCY_CONFLICT
    else lease 有效且由其他 owner 持有
        I-->>S: 409 REQUEST_IN_PROGRESS + Retry-After: 1
    else 当前请求取得 fencing owner
        I->>R: 从 PostgreSQL 准备 QuoteCandidate
        R->>DB: 聚合 ACTIVE、fresh、独立 trust-domain observations
        DB-->>R: 不可变 candidate + evidence/config versions
        R-->>I: QuoteCandidate（不发起外部 HTTP）
        I->>DB: Tx B: 锁 claim，校验 owner/generation/lease
        I->>DB: 重验 API Key/Merchant/Store version/status
        I->>DB: 校验 quote expiry + commit margin + pair config
        I->>W: 在同一短事务选择 wallet/bucket/尾数
        W->>DB: 行锁 + reservation 唯一约束
        I->>DB: 写 Intent/Invoice/History/payment.created Outbox
        I->>DB: claim -> COMPLETED + 加密响应；COMMIT
        I-->>S: 201 Payment Intent + Checkout URL
        O->>DB: 领取 payment.created Outbox
    end
```

### 4.1 API 认证顺序

1. Nginx 限制 method、request body、header 数量/大小和粗粒度速率；
2. 应用检查 `X-API-Key/X-Timestamp/X-Nonce/X-Signature/Idempotency-Key` 都恰好出现一次；重复、大小写变体重复、逗号合并、obs-fold、非法空白或超长立即拒绝；
3. 读取受限 raw body并计算 SHA-256，只校验 Timestamp/Nonce/Key/Signature 的语法；
4. 使用数据库时间和可信来源 IP 查询 Key record。未知、撤销、过期、父对象
   不可用、IP 不匹配或 Timestamp 超窗时选择进程启动生成的、与真实 Secret
   carrier 同长度的 dummy secret；只有 eligible Key 才取得加密信封；
5. 无论 real/dummy 都执行一次同长度 HMAC 和固定 32-byte 常量时间比较。未知 Key 路径不访问 KMS；DB/KEK/KMS 系统故障返回 `503 AUTH_DEPENDENCY_UNAVAILABLE`，普通认证失败统一 `401`；
6. real Key 且签名通过后，Nonce 函数按 Merchant→Store→Key 锁序重新检查
   version/status/expiry/IP/Timestamp，并以 PostgreSQL 唯一约束插入 Nonce；
   并发重放只有一个成功，失败签名不填充 Nonce 表；
7. 权限不足也保留刚写入的 Nonce 并返回 `403`；Redis 只在 PostgreSQL 已有
   持久化事实后写短期快速层，Redis miss 或故障不能替代 PostgreSQL放行；
8. 认证事务提交后，业务失败不会回滚 Nonce；客户端用同一
   `Idempotency-Key` 和新 Timestamp/Nonce 重试；
9. 业务限流、Schema、默认值、URL/币种规范化和静态业务校验；
10. 计算 request fingerprint，进入两阶段 Idempotency claim；Tx-A/Tx-B 各自
    重验 API Key/Merchant/Store UUID、version 与 status，撤销竞态 fail closed。

应用不能只使用 Go `Header.Get`；必须同时检查 `Header.Values` 数量与值中逗号。HTTP/1.1 和 HTTP/2 都通过真实 Nginx 进行重复头、双 Content-Length、Content-Length + Transfer-Encoding 的集成测试。

### 4.2 Idempotency claim 与报价

Tx A 只处理 claim，不创建业务资源：

```text
ABSENT -> IN_PROGRESS(owner=A, generation=1, lease)
IN_PROGRESS + 有效 lease -> 返回处理中
IN_PROGRESS + lease 过期 -> CAS owner=B, generation+1
RETRYABLE -> CAS 新 owner, generation+1
COMPLETED -> 重放原响应
```

所有 heartbeat、retryable 和 complete 更新都带 `WHERE lease_owner=? AND
lease_generation=?`。创建路径只从 PostgreSQL 准备 candidate；外部行情由 Rate
Ingestor 在此前独立采集，因此创建请求不持有外部 Provider 连接。Quote pipeline
固定为：已登记 Source/Trust Domain → observation freshness → 方向规范化 →
Pair 绝对边界 → 来源偏差 → markup 上限 → Decimal 舍入 → 不可变
QuoteCandidate。任何外部 HTTP、DNS、TRON、Webhook、Telegram 调用都禁止发生
在数据库事务内。

### 4.3 钱包与尾数核心事务

Tx B 的固定顺序：

```text
BEGIN
  1. SELECT idempotency claim FOR UPDATE，验证 owner/generation/lease
  2. 重验 API Key/Merchant/Store UUID、version 与 status
  3. 锁 candidate；窄 helper 按确定顺序 FOR SHARE Pair/Asset/Currency/Observation
  4. 依赖锁后刷新 clock_timestamp，复验 quote/commit_margin/Pair/Store config
  5. JSON/evidence 校验后、进入 mutation 前再次刷新 wall clock 并复验期限
  6. 查询 status/health/compliance/ownership/金额/容量均可用的候选钱包
  7. 优先同 base bucket 利用率最低，再按 pending/last_assigned/priority 排序
  8. SELECT wallet + amount_bucket + daily_counter FOR UPDATE SKIP LOCKED
  9. 有界探测 suffix，INSERT reservation ... ON CONFLICT DO NOTHING
  10. 核心函数写 Intent/Invoice/History/Outbox、更新计数与 COMPLETED response
  11. 核心函数返回后第三次刷新 wall clock；过期则以 40001 回滚上述全部写入
  12. 原子标记 candidate CONSUMED 并关联 Quote；COMMIT
COMMIT
```

默认四位尾数 `0.0001–0.0099` 的单钱包同 base 容量为 99；Store/base 软硬上限、速率限制和跨钱包分散是强制项。唯一约束仍是最终事实；当前创建接口在全部钱包失败时返回 `503 CAPACITY_UNAVAILABLE`，不得复用冲突金额。Quote 在 Invoice 成功提交后即被消费，随后过期不改变账单金额；未来 reissue 必须取得新 quote。

## 5. 链扫描、检测和双来源终局性数据流

下图同时标出当前 v27 双来源 shadow discovery、v25 finality evidence 和
v28 exact-only Matcher。v27 的提交边界仍止于 A/B 追加 witness、
source-neutral 候选链事实与 finality probe；随后 V28 Matcher 才能在独立
`READ COMMITTED` 数据库事务中评估 finality，并只处理单笔足额 exact match。
两个 discovery 来源仍由同一个受限 Watcher 读取，因此它们只是遗漏/伪造
可观测性，不是两个独立 finality 执行主体。少付、多付、分次、reorg、额外付款
reconciliation 和 Webhook 网络投递未在该闭环中实现。

```mermaid
sequenceDiagram
    autonumber
    participant W as Watcher
    participant DB as PostgreSQL
    participant DA as Discovery Group A
    participant DBP as Discovery Group B
    participant FA as Finality Attestor A
    participant FB as Finality Attestor B
    participant M as Matcher

    W->>DB: claim paired window + fixed cohort + target snapshot
    DB-->>W: fenced A/B lease + last-committed history baseline
    par same leased range
        W->>DA: heads + complete contiguous blocks/receipts
        DA-->>W: bounded source A observation
    and
        W->>DBP: heads + complete contiguous blocks/receipts
        DBP-->>W: bounded source B observation
    end
    W->>W: strict validation; reject head below history; slice common prefix
    W->>DB: commit A/B manifests + target events
    DB->>DB: revalidate lease/cohort/config/targets/replay + history continuity
    alt stable normal comparison already accepted
        DB->>DB: release lease; REPLAYED; append nothing
    else same headers, equal event sets
        DB->>DB: append witnesses + AGREED SHARED union
    else same headers, unequal event sets/counts
        DB->>DB: append witnesses + DISPUTED source-neutral union
    else header/parent/immutable fact conflict
        DB->>DB: append conflict witness; no cursor advance
    end
    DB->>DB: eligible chain facts + finality probes + common cursor
    Note over W,DB: v27 discovery boundary; Matcher is a separate V28 capability

    loop each discovered Transfer
        FA->>DB: claim probe A using group-bound LOGIN
        FB->>DB: claim probe B using different group-bound LOGIN
        FA->>FA: independently read solidified header/receipt/log
        FB->>FB: independently read solidified header/receipt/log
        FA->>DB: Finality Attestation A
        FB->>DB: Finality Attestation B
        M->>DB: process pending finality batch (READ COMMITTED)
        alt 两个不同信任域一致
            DB->>DB: SATISFIED decision
            M->>DB: process finalized exact matches (READ COMMITTED)
            DB->>DB: lock + revalidate fact/decision/batch/current Invoice/reservation/CLEAR compliance
            DB->>DB: CONFIRMED Allocation + DETECTED→CONFIRMING→PAID + History/Outbox
            Note over M,DB: one full event only; pricing currency/amount are not read
        else 来源缺失或落后
            DB->>DB: keep PENDING decision
        else 字段冲突或充分高度后 NOT_FOUND
            DB->>DB: CONFLICT evidence
            Note over M,DB: no automatic match; reconciliation is not implemented
        end
    end
```

### 5.1 发现扫描

1. owner 为官方资产登记一个固定 cohort：两个不同 Provider Group、它们的精确
   配置版本、独立性审核 SHA-256 和有效期；数据库身份唯一约束只能拦截明显重复，
   CNAME、共享后端、云账号和实际控制人仍须运维审核；
2. PostgreSQL 从 owner-configured cursor 领取有界配对窗口，同时绑定 lease
   generation、cohort/review、A/B group/provider/endpoint config version 和所有
   登记钱包目标集合摘要，并返回 last-committed height/hash baseline；目标列表
   只能用该 cursor/owner/generation 的未过期 lease 枚举；endpoint failover
   只能发生在各自固定 group 内；
3. 同一个受限 Watcher 从 rewind 起点分别读取 A/B latest/solidified head、逐块
   header、交易 ID 集合和 receipt 集合；可提交尾端不超过
   `min(leased max, A solidified, B solidified)`。一方尚未到达首块时是
   `WAITING_PEER`，不能把“尚未观察”当成空块或冲突；任一共同 solidified head
   低于 last-committed baseline 是历史回退，不能报 caught-up 或刷新 readiness；
4. 每个来源都必须独立提供完整、连续且 hash-bound 的 manifest；只投影执行成功、
   固定 Mainnet checkpoint、官方 USDT 合约的 `Transfer`，
   规范化 21-byte 地址、原始 receipt log index、区块号/哈希/UTC 毫秒时间与
   正整数原子金额；只提交目标地址集合内的事件；
5. commit 在数据库内再次验证全部 fence、严格 JSON shape/顺序、两套 manifest、
   event fact 与 committed-history continuity：窗口包含旧 baseline 高度时，该块
   hash 必须等于 cursor 保存的 hash；窗口从下一高度开始时（包括 `rewind=0`
   或从 V1 迁移且尚无 V2 observation），首块 parent hash 必须等于该 hash。
   相同 header/事件集合形成 `AGREED/SHARED`；相同 header 但事件集合或完整集合
   计数不同，追加两套 witness、保存 union 并标记 `DISPUTED`；raw JSON digest
   不同但规范事实相同不构成语义分歧；
6. solidified header、parent、同 event key 的不可变事实或同一 group 历史 witness
   矛盾时只追加冲突/reorg witness，不创建该次比较的 transaction/probe，也不
   推进 cursor；所有已保存 witness 禁止 UPDATE/DELETE/TRUNCATE；
7. 对可接受的共同前缀，数据库在一个事务保存 source-neutral
   `blockchain_transactions`、每个合格独立 Finality Group 的 probe、双来源
   batch/witness/decision 与 cursor；同 batch exact replay 返回相同结果；默认
   rewind 在链尖得到已接受的稳定正常 comparison 时仅重验 fence、释放 lease
   并返回 `REPLAYED`，不追加新 batch/witness/decision/probe 或推进 cursor；
8. v27 discovery 不创建 provisional Allocation，不查询 Invoice，不改变
   Payment/Invoice 状态，也不写 Webhook/Outbox；V28 Matcher 是其后的独立
   capability/事务边界；
9. 地址历史 API 只能作为后续对账/补漏，不能成为唯一事实来源。

v27 已能观察“一个来源返回内部自洽但删减的链视图”，但当前 A/B 都由一个
Watcher/capability 执行，不能声称 collector compromise 已隔离。V28 只把
`SHARED` corroboration 作为 full finality 之外的额外拒绝条件，不给它独立票数。
未来若要把 discovery 当作独立执行证据、降低/替代 finality 要求，必须拆为
group-bound discovery LOGIN、进程、Secret 与出口边界。无论 discovery 有几个
来源，最终资金真实性仍由下节独立 Finality Attestor decision 判定，两个计数
永远不能相加。

### 5.2 Finality quorum

`chain_providers` 记录 `operator/trust_domain`；同一供应商的 API Key、域名、区域或负载均衡后端只算一个信任域。生产 readiness 要求至少两个健康独立域。所有构成 `PAID` confirmed amount 的 Transfer event 都必须各自拥有两份未过期、一致的 Finality Attestation：

```text
network identity | txid | event_index | block number/hash/timestamp |
receipt success | official contract | from/to canonical | amount_atomic
```

Provider solidified head 必须不低于交易区块，但不进入 event fingerprint，因为两个来源可处于不同合法高度。第二来源超时、429、落后或暂时不可用时禁止降级为 1-of-1，可由第三个独立域接替；目标完整状态机会保持 `CONFIRMING`，当前 V28 尚未建立 Allocation，Finality Decision 和 Invoice 分别保持 `PENDING`。任一字段冲突必须阻止自动匹配；隔离 Provider、创建复核/安全事件和告警的完整处置仍待实现。

### 5.3 TronAdapter 抽象

```go
type ChainAdapter interface {
    Network(ctx context.Context, provider ProviderRef) (NetworkIdentity, error)
    LatestHead(ctx context.Context, provider ProviderRef) (BlockRef, error)
    SolidifiedHead(ctx context.Context, provider ProviderRef) (BlockRef, error)
    BlockReceipts(ctx context.Context, provider ProviderRef, height uint64, pageToken string) (ReceiptPage, error)
    TransactionReceipt(ctx context.Context, provider ProviderRef, txid string, finality Finality) (Receipt, error)
    TokenBlacklistStatus(ctx context.Context, provider ProviderRef, asset AssetRef, address Address) (BlacklistStatus, error)
    HealthCheck(ctx context.Context, provider ProviderRef) (ProviderHealth, error)
}
```

实现必须校验 Mainnet identity；Base58/Hex/ABI 地址统一为内部字节；receipt log ordinal 是稳定 `event_index`；`block_timestamp` 来自区块；多个 Transfer log 逐个处理；合约/decimals 来自只读资产注册表；每个请求有 timeout、响应/分页上限、429 jitter 和熔断。Provider 返回的 symbol/name 不参与真实性判断。

Wallet 分配前 blacklist 必须为未过期 `CLEAR`。进入 `PAID` 前状态函数还要读取新鲜合规证据；`BLACKLISTED/UNKNOWN/来源冲突` 禁止放行并创建 Wallet Incident。该检查不等同于 AML/制裁筛查。

### 5.4 链重组（v27 追加证据，V28 支付恢复仍未闭环）

目标语义是：未满足 quorum 的事件消失或换块时标记 `REORGED`、撤销
provisional allocation，并从剩余 allocation 重算；已对外 `PAID` 后出现独立
矛盾证据时不删除历史 proof 或静默回滚，而应转 `MANUAL_REVIEW`、安全事件并
联系商户。这一支付侧 reconciliation 尚未实现。

v27 为每个来源追加 block/event-set witness，并在同 group+height 的 block hash
或相同 hash 的规范 event-set fingerprint 漂移时追加冲突/reorg 证据、停止推进。
V28 exact matcher 会在提交前拒绝已有 discovery/finality 矛盾，但仍未实现
`REORGED` payment allocation、Invoice reversal/recompute、已 `PAID` 后新出现
矛盾或额外付款的处置闭环；已满足的 v25 finality decision 也不能被历史重写。
在 reconciliation 落地前不得依赖系统自动完成 canonicality incident、
`MANUAL_REVIEW` 或退款。

## 6. 支付匹配决策树

下图是完整 V1 的目标决策树，不是 V28 已实现范围。V28 只走其中更窄的一条：
官方 USDT-TRC20、成功且已满足独立 finality 的单个完整 event，在地址、合约、
区块时间和原子金额上唯一命中当前 Invoice 及未释放 reservation，并通过新鲜
`CLEAR` 钱包证据和所有锁后重验后，直接建立 `CONFIRMED/EXACT_AMOUNT`
Allocation。它不创建 provisional/EXCLUSIVE Allocation，也不读取
`FIAT/CRYPTO` pricing currency 或计价金额参与匹配。

```mermaid
flowchart TD
    A["收到成功的官方 USDT Transfer"] --> B{"地址仍受监控或处于隔离期？"}
    B -- 否 --> U["保存链事实，不自动归属"]
    B -- 是 --> C{"地址 + 合约 + 时间窗 + expected 原子金额唯一？"}
    C -- 是 --> E["目标：EXACT provisional allocation"]
    C -- 多个 --> R["UNMATCHED + MANUAL_REVIEW"]
    C -- 没有 --> D{"地址窗口内是否只有一张可归属 Invoice？"}
    D -- 是 --> F["EXCLUSIVE allocation<br/>PARTIAL 或 OVERPAID"]
    D -- 否 --> R
    E --> H{"每笔事件是否达到 2 个独立 trust domain quorum？"}
    F --> H
    H -- 否 --> I["DETECTED / PARTIAL / CONFIRMING"]
    H -- 是 --> J{"累计 confirmed amount"}
    J -- "< expected" --> K["PARTIAL"]
    J -- "= expected" --> L["PAID"]
    J -- "> expected" --> M["OVERPAID，接受策略后才 PAID"]
```

目标 V1 自动匹配包含 `EXACT` 和 `EXCLUSIVE`；当前 V28 只有 finalized
`EXACT_AMOUNT`。`from_address`/sender 只展示给人工复核，不参与自动 Guard；
同一交易所热钱包可能替多个客户付款，同一 sender 也可能对应多张订单。浏览器
提交 txid、sender 或“我已付款”都不能改变付款事实。

### 6.1 时间窗与重新开票

- 正常窗口：`created_at - clock_tolerance` 至 `expires_at`；
- 过期隔离：`expires_at` 至 `reuse_after`，唯一证据指向旧 attempt 时转 `MANUAL_REVIEW`；
- 超出隔离窗口：只进入未匹配队列；
- reissue 产生新 attempt、新地址/尾数/quote，旧 Reservation 继续隔离；
- 新 attempt 存在时旧 attempt 迟付，二者均暂停为 `MANUAL_REVIEW`，不自动选择一笔；
- 服务停机不改变链时间，恢复后仍按原始 block timestamp 判断。

### 6.2 多笔付款

以下是后续多笔付款的目标约束，V28 尚未绑定分次/补款 event：Allocation 是
Transfer event 与 Invoice 的不可变关系；received/confirmed 从未撤销 Allocation
聚合，客户端不能报数。同一 event 不拆给多个 Invoice；少付补款的每个
contributing event 都要独立满足双来源 finality。人工绑定使用与自动路径相同的
合约、地址、时间、交易唯一性和 quorum 验证器。

## 7. Webhook 数据流

V30 Worker 已实现本节的 PostgreSQL-authoritative 投递协议。Matcher/Reconciler
仍只在业务事务内写 Outbox；Dispatcher 随后固化不可变 Event、Delivery、Attempt，
以 fenced lease 认领并通过安全 HTTP sender 投递。Redis 不承载 Webhook 事实，
因此 Redis 清空不会丢失 Delivery；远端成功而本地提交前崩溃仍可能重发，商户必须
按稳定 `delivery_id` 去重。

```mermaid
sequenceDiagram
    autonumber
    participant D as Domain Transaction
    participant DB as PostgreSQL
    participant Q as Outbox Dispatcher
    participant W as Webhook Worker
    participant S as Safe HTTP Client
    participant M as Merchant Endpoint

    D->>DB: 状态 + History + webhook_event + outbox_event
    D->>DB: COMMIT
    Q->>DB: claim unpublished event SKIP LOCKED
    Q->>DB: 固化 payload bytes + stable delivery_id
    W->>DB: SKIP LOCKED claim + owner/generation/expiry fence
    W->>DB: 读取端点、Secret envelope 与 DB request timestamp
    W->>S: URL/DNS/IP/TLS/超时策略
    S->>M: HMAC signed raw JSON
    M-->>S: HTTP response
    S-->>W: limited response
    W->>DB: fenced complete attempt
    alt 200-299
        W->>DB: delivery=DELIVERED
    else failed
        W->>DB: next_retry_at / DEAD_LETTER
    end
```

Webhook 是至少一次交付。若 Worker 在 HTTP 成功后、写数据库前崩溃，会再次
发送，所以商户去重是协议的一部分。重试序列为立即、1 分钟、5 分钟、15 分钟、
1 小时、6 小时、24 小时；第八次失败进入 `DEAD_LETTER`。

## 8. Webhook SSRF 边界

### 8.1 注册策略

- Store 管理员只能注册 HTTPS URL；
- 默认仅 443；非标准端口需 Platform 明确授权；
- 禁止 userinfo、fragment、控制字符、混淆 IP 和自定义 CA；
- 规范化 URL 后保存，创建账单只能引用 endpoint ID 或完全匹配已启用 URL；
- success/cancel/return URL 必须属于 Store 已验证域名；
- Logo 上传并由平台托管，不在 Checkout 加载任意商户 URL；
- endpoint 变更是高风险操作，需要 MFA step-up、原因、审计和通知。

### 8.2 每次发送

1. IDNA/URL 规范化；
2. 解析全部 A/AAAA/CNAME 最终地址；
3. 只要任一结果属于 loopback、私网、link-local、CGNAT、multicast、reserved、unspecified、IPv4-mapped 私网、容器网段或 metadata，整次拒绝；
4. 选择已验证 IP，并用自定义 `DialContext` 直接连接该 IP；
5. HTTP Host 与 TLS SNI 保留原域名，正常验证系统信任链；
6. 连接后检查 remote address；
7. 默认禁止重定向；若未来开启，逐跳完整复验且最多 1 次；
8. 不继承 `HTTP_PROXY/HTTPS_PROXY`；
9. connect/TLS 约 3 秒，单次总时长约 10 秒；
10. 响应体最多 64 KiB，限制解压，截断和脱敏后存储。

应用层 Safe HTTP Client 必须覆盖注册测试、自动投递、人工重发三个入口。主机 `DOCKER-USER`/nftables 或专用 egress proxy 再阻断私网和 metadata，形成纵深防御。

## 9. 安全信任边界

```mermaid
flowchart LR
    subgraph Untrusted["完全不可信"]
        Browser["客户/管理员浏览器输入"]
        MerchantReq["商户 API 请求"]
        ChainResp["TRON Provider 响应"]
        RateResp["汇率响应"]
        CallbackResp["Webhook 响应"]
    end

    subgraph Validation["验证边界"]
        EdgeControls["TLS / WAF / Size / Rate"]
        AuthControls["HMAC / MFA / RBAC / CSRF"]
        Schema["Schema / Decimal / URL Validator"]
        ChainVerifier["Receipt / Contract / Log / 2-domain Quorum"]
        RateVerifier["Registered Source/Trust Domain<br/>Freshness + Evidence + Conflict"]
        SafeHTTP["Safe HTTP Client"]
    end

    subgraph TrustedCore["受控核心"]
        Domain["Domain State Machine"]
        Postgres[("PostgreSQL")]
        Audit["Append-only Audit"]
        MasterKey["KEK / bounded DEK provider"]
    end

    Browser --> EdgeControls --> AuthControls
    MerchantReq --> EdgeControls
    EdgeControls --> Schema --> Domain
    ChainResp --> ChainVerifier --> Domain
    RateResp --> Schema --> RateVerifier --> Postgres
    CallbackResp --> SafeHTTP
    Domain --> Postgres
    Domain --> Audit
    MasterKey -. "short-lived decrypt; no plaintext Secret cache" .-> AuthControls
```

TRON Provider 是“不可信传输源”而非业务真值本身。只有经过固定网络、固定合约、receipt、event、地址、原子金额和两个独立信任域 finality 规则验证后的规范化事实，才可进入可信核心。

汇率 Endpoint 同样是不可信传输源，但它使用独立于链上 finality 的 Source/
Trust Domain registry 和 Pair policy。两个 registry、quorum 与健康状态不能
互相替代。Rate Provider 响应不能声明自己的 trusted identity；数据库按已登记
配置派生 provenance，并以 freshness、证据指纹、
`REPLAYED/INELIGIBLE/CONFLICT` 和最小独立来源数
决定 observation 是否可被报价消费。

## 10. 失败与恢复语义

| 故障 | 必须行为 |
|---|---|
| PostgreSQL 不可用 | readiness 失败；停止创建/匹配/推进 cursor；不得在内存继续记账 |
| Redis 不可用 | 限流和异步投递降级；PG 业务事实与 Outbox 保留；过期运行时证据维护继续，但 Worker 整体 marker 停止刷新并在 Redis 恢复后自动恢复；Watcher 与 Matcher 不使用 Redis，其扫描/匹配正确性不依赖 Redis |
| Watcher 崩溃 | 未提交窗口整体丢弃；租约到期后从 PostgreSQL 已提交 cursor/rewind 重新 claim，batch/event exact replay 与唯一键防止重复链事实；v27 discovery 本身不创建 allocation |
| Matcher 崩溃 | 当前函数事务整体提交或整体回滚；重启后从 PostgreSQL 重新选择未匹配 final fact，唯一约束和 evidence Guard 防重复。不得在内存补记、跳过锁后重验或改用 Redis |
| Worker 崩溃 | Nonce 与未消费 Quote candidate 证据仍由 PG 保留，其他副本可在下个批次取得事务锁；未来 Outbox/Delivery 恢复可能重复发送但不遗漏 |
| Rate Ingestor 崩溃/旧副本恢复 | 租约到期后由其他副本以新 generation 接管；旧 owner 的 ingest/complete 被拒绝，不得更新健康或覆盖证据 |
| 当前选定 Rate Endpoint 超时/429 | 当前仅记录失败并 complete，由数据库退避/熔断；不会自动调用第二 Endpoint |
| 未来同一 Rate Source ordered Endpoint failover | 持久映射与 composition 落地后才可按优先级切换；无论尝试多少 Endpoint，该 Source 只计一票 |
| Rate Provider 事件重放/冲突 | 只有同 v2 事件键、ACTIVE 且内容指纹一致才返回 `REPLAYED`；已撤销同内容返回 `INELIGIBLE`；同事件不同内容返回 `CONFLICT`；同 timestamp 不同 event ID 保持独立 |
| Rate credential resolver/Secret 不可用 | 仅该 Endpoint/Source 失败并退避；不得把 secret_ref 当作 Secret、写入 evidence/log，亦不得回退到未认证 URL |
| Discovery Provider 429/超时 | jitter 退避、熔断、切换；不推进不完整窗口 |
| Finality 第二来源缺失/落后 | Finality Decision 保持 `PENDING`；当前 V28 Invoice 仍为 `PENDING`，目标完整状态机才会显示 `CONFIRMING`。可切换第三独立信任域，绝不降级为单源 |
| Finality 字段冲突 | 禁止自动匹配；目标处置为 `FINALITY_CONFLICT + MANUAL_REVIEW`、隔离 Provider 和最高级告警，当前复核/告警 reconciliation 尚未闭环 |
| 汇率全不可用/过期/独立来源不足/超绝对边界 | 只用满足 Pair policy 的 ACTIVE 新鲜 observation；否则拒绝创建，不能默认 1:1、clamp、把同源 Endpoint 多计或自动扩界 |
| Quote 提交前过期/配置变更 | 核心事务回滚，事务外重新报价；不留下 Reservation、不完成幂等记录 |
| 同 base bucket/钱包容量耗尽 | Store/base 限流、换钱包、返回明确容量错误和告警；不能生成冲突账单 |
| Tether blacklist 未知/冲突 | 停止新分配和 PAID 放行，保留已有事实并创建合规 incident |
| KEK/KMS 故障或 DEK TTL 到期 | 认证/签名 fail closed、readiness degraded；Webhook 保留重试，不能假装普通 401 |
| Webhook 失败 | 保持付款状态，按计划重试；最终 DLQ，不回滚 `PAID` |
| Telegram 失败 | 只影响辅助通知 |
| NTP 偏差过大 | 告警；拒绝高风险签名/配置操作，避免错误过期 |
| 磁盘空间不足 | 停止非关键写入、告警并保护 PG/WAL；日志必须有轮转上限 |

### 10.1 RPO 缺口恢复

备份恢复后先进入 `RECOVERY_MODE`，暂停新建、reissue、Webhook 投递和人工补单。恢复 manifest 提供 LSN/时间、schema/app、cursor；从恢复点时间对应区块、恢复 cursor 减 reorg depth、最早未终态 Invoice 起始区块三者的最早处，对所有活跃及隔离钱包重扫。

RPO 窗口内已经丢失 Invoice 的转账无法仅凭链上地址/金额恢复 external order，必须成为 `ORPHANED_RECOVERY` 案件。商户保存的创建响应或网关签名 receipt 只能作为重建候选证据；服务器仍要独立完成链验证、重复发货核对和人工审批，不能据此直接 `PAID`。生成对账报告并批准后才退出恢复模式和恢复 Webhook。

## 11. 人工补单流程

```mermaid
sequenceDiagram
    autonumber
    participant U as Authorized Admin
    participant A as Admin API
    participant V as Chain Verifier
    participant DB as PostgreSQL

    U->>A: invoice_no + txid + reason + MFA step-up
    A->>A: invoice.manual_confirm 权限和 Merchant scope
    A->>V: 从独立提供方读取并完整验证 tx
    V-->>A: 规范化 Transfer event(s)
    A->>DB: BEGIN + 锁 Invoice/Transaction/Allocation
    A->>DB: 验证 event 未分配、地址/合约/金额/时间
    alt 验证失败或仍有歧义
        A->>DB: 写失败审计/Review Note
        A-->>U: 拒绝，不改变付款状态
    else 证据充分
        A->>DB: Manual Allocation + 重算 + StateHistory + Audit + Outbox
        A->>DB: COMMIT
        A-->>U: 返回新状态与证据摘要
    end
```

不存在 `PATCH invoice.status = PAID` 一类通用接口。人工流程只是改变匹配证据的建立方式，链验证、分配唯一性和状态机与自动路径完全相同。
