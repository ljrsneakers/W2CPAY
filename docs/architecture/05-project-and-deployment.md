# 项目目录与 Docker 部署架构

## 1. 仓库结构

下图是 V1 目标结构；标注了 SDK、正式 Vue 前端、完整业务模块或未来
Runbook 的条目尚未全部落地。`migrations/`、数据库 provision 文件和 Compose
网络名称则按当前 A1/A2 仓库的真实名称列出，不能用目标占位名代替实际迁移版本。
当前八个管理员认证/当前用户/Step-up 端点（CSRF、login、MFA verify、hash-only
refresh/logout、受保护的 `GET /api/admin/v1/me`，以及 Step-up challenge/verify）
已接入 Gin 和 API runtime；既有认证链路的真实 PostgreSQL/Redis HTTP E2E 已通过；
另有六个 Merchant/Store/API Key metadata GET 已接入 Bearer、实时 Session/RBAC
和 SQL 内租户 scope，双 Merchant PostgreSQL/HTTP 隔离 E2E 已通过；八个受控
Tenant/API Key 写路由（Merchant/Store 各自 create、配置完整替换和显式
activate，以及 API Key create-once/CAS revoke）已接入 Step-up、实时 RBAC、
哈希幂等与 owner-owned 数据库事务。Tenant 新资源固定
`DISABLED`，配置只允许在 `DISABLED` 时完整替换，激活只允许
`DISABLED`→`ACTIVE`。八个写路由的真实 PostgreSQL/Redis HTTP E2E 已通过；
其中两个独立登录和 Step-up 会话对同一 Merchant `expected_version` 并发提交，
严格得到一个成功和一个 `VERSION_CONFLICT`，并覆盖四个 Tenant mutation、
不可变重放、实时撤权与公开响应脱敏；API Key 路径另覆盖首次 Secret 披露、
重放脱敏、信封反解一致及父对象停用后的吊销。v21 接通
`POST /api/v1/auth/probe` 的商户 HMAC/IP/Timestamp/permission/Nonce 边界；
v23 已用同一边界保护 `POST /api/v1/payment-intents`。探针仍只用于部署与 SDK
验签，不创建 PaymentIntent/Invoice；创建路由只产生首个 `PENDING` Invoice，
两者都不表示付款成功。PaymentIntent 是通用多货币计价订单，pricing currency
可为 `FIAT` 或 `CRYPTO`；只有 V1 的链上 settlement 轨道固定为
TRON Mainnet USDT-TRC20。
Worker 已接通过期运行时证据的有界定时调度与本地健康 marker：同一事务先调用
`auth.purge_expired_api_nonces`，再调用
`pricing.purge_expired_payment_intent_quote_candidates_v1`。这只维护认证和
报价协调证据的保留期，不补齐 PaymentIntent 查询、Checkout 或支付链路。
v24 已增加 Rate Ingestor 的配置、Compose service、独立数据库 principal 和
Provider/Endpoint/Pair Config/lease/observation 数据库契约；`internal/rates`
也已落地 provider-neutral Registry、Decimal、同 Source backend failover、
熔断、新鲜度和证据去重 primitive。`internal/rateproviders` 已实现
Coinbase Exchange、Kraken Spot 与 Manual Fixed adapter 的严格离线测试。
`cmd/rate-ingestor`、DB repository/scheduler、窄函数 ingest/complete、本地
健康 marker 与有界优雅退出已经接通，Compose/Dockerfile 可构建该进程。当前
仍没有生产 Source seed/审批流程、真实外部网络联调或 Secret resolver；每个
Pair Config 也只选择一个 Endpoint，尚未把 Registry 的同源多 Backend
failover 映射到持久配置和 composition。
v25 已增加固定 TRON Mainnet/官方 USDT 身份、安全 solidified RPC 原语与
PostgreSQL finality Attestation/Decision 边界；至少两个独立 provider group
一致才可形成 `SATISFIED` decision。`internal/finalityattestor` 已实现窄
PostgreSQL repository、严格 collector、lease/concurrency runner library 和
测试；`cmd/finality-attestor`、严格 config/process composition、readiness
heartbeat 与 Docker binary 也已落地。专用 SQL/shell/runbook 可在已有独立
ACTIVE Provider Group 的前提下由操作员显式预配 purpose-specific LOGIN。当前
readiness 已区分数据库 claim poll 与真实 Provider observation：空 claim 不会
建立或恢复 Provider 健康，Provider failure 必须由后续成功持久化的真实
observation 恢复；没有 due probe 的新/长期空闲实例可能保持 not-ready，这是
保守可用性限制而不是 Provider 健康证明。当前
已有默认关闭的 Finality Attestor Compose A/B 容器槽位、不同命名 DSN Secret
与分开的 outward-facing bridge，但真实 Provider Group/LOGIN/DSN/宿主机出口
策略仍未配置。v26 已增加 owner-configured PostgreSQL cursor、严格完整窗口
扫描、链事实 exact replay/conflict、不可变 discovery batch 和 finality probe
初始化；`internal/chainscanner`、`cmd/watcher` 与 Compose 已组成不依赖 Redis
的 shadow discovery 进程。v27 在同一受限 Watcher 内固定 owner-reviewed A/B
Provider Group cohort，用配对 lease 扫描共同 solidified 前缀，追加保存两套
block/event witness 并产生 source-neutral union；目标枚举只对 exact lease
开放，last-committed height/hash 在 commit 中强制历史连续性，正常 rewind
comparison 以稳定 identity 无证据重放。它能暴露单一来源的自洽遗漏，
但共享 Watcher/capability，不构成独立 collector 或 finality quorum。该进程仍
不做支付匹配或 Invoice 状态迁移。v28 另行增加专用 `w2cpay_matcher` capability、
`cmd/matcher` 和 DB-only Compose service：每个周期只调用 finality batch 与
finalized exact-match 两个 PostgreSQL 窄函数。单笔足额 Transfer 通过
SATISFIED finality、V27 SHARED discovery、当前 Invoice/reservation、新鲜 CLEAR
钱包证据及锁后重验后，事务内写 `CONFIRMED` Allocation、
`DETECTED→CONFIRMING→PAID`、History 与 Outbox。Matcher 不读 pricing schema，
`FIAT/CRYPTO` 计价不参与 settlement match，也不读取 Redis、Provider 或任何
应用 Secret。V28 只把同一 Watcher 的双源 corroboration 当成 full finality
之外的额外拒绝条件；若要给 discovery 独立票数或降低/替代 finality，仍必须
拆分 group-bound collector LOGIN/进程/Secret/出口。
仅初始 Super Admin 的 bootstrap-only 离线 TOTP enrollment 已落地，常规/后续
管理员 enrollment、恢复码和离线重置仍未落地。除上述八个受控写路由与
PaymentIntent 创建外，其余业务管理写入、PaymentIntent 查询/取消/reissue、
Checkout 公共查询、TRON 独立 Attestor 实际运行、少付/多付/分次/迟付匹配、
Webhook Endpoint 管理 API与真实商户履约演练仍不可用。V29 已实现 reorg/额外
付款 reconciliation，V30 已实现 Webhook 网络投递；但这些能力与 V28 exact-only
Matcher、v25 数据库边界仍未共同构成真实资金上线能力。
本章的完整部署拓扑不是生产就绪声明。

```text
w2c-crypto-pay/
├── cmd/
│   ├── api/                    # 商户、Checkout、Admin HTTP 进程
│   │   └── main.go
│   ├── worker/                 # 已落地过期运行时证据维护；后续 Outbox/Webhook 等任务
│   │   └── main.go
│   ├── watcher/                # TRON dual-source shadow discovery；不确认/匹配/回调
│   │   └── main.go
│   ├── rate-ingestor/          # 已落地：租约采集、入库/完成回报与健康标记
│   │   └── main.go
│   ├── finality-attestor/      # 已落地 runtime；Compose A/B profile 默认关闭
│   │   └── main.go
│   ├── matcher/                # 已落地：DB-only finalized exact matcher
│   │   └── main.go
│   ├── migrate/                # 一次性数据库迁移命令
│   │   └── main.go
│   └── w2cpayctl/              # 初始化管理员、初始 TOTP enrollment 等受控 CLI
│       └── main.go
├── internal/
│   ├── platform/
│   │   ├── config/             # 分层配置、校验、Secret file
│   │   ├── database/           # pgx pool、事务协调
│   │   ├── redis/              # Redis/Asynq client
│   │   ├── httpserver/         # 超时、middleware、shutdown
│   │   ├── telemetry/          # JSON log、metrics、trace
│   │   ├── clock/              # 可测试时钟
│   │   └── identifiers/        # UUIDv7、带前缀 ULID
│   ├── auth/                   # 八个浏览器端点、实时 Session/RBAC/Step-up 已接入
│   ├── merchantauth/           # 五头 HMAC、raw target、dummy path、PG Nonce + Redis cache
│   ├── tenant/                 # 六个 scoped metadata GET + 六个受控 Tenant 写路由
│   ├── rbac/                   # 后续业务领域可扩展的授权策略
│   ├── merchant/
│   ├── store/
│   ├── apikey/
│   ├── currency/               # FIAT/CRYPTO pricing；与 settlement asset 分离
│   ├── rates/                  # provider-neutral Decimal/Registry/evidence primitives
│   ├── ratehttp/               # compile-time trusted host、无跳转、DNS/IP 校验 HTTP client
│   ├── rateproviders/          # Coinbase Exchange、Kraken Spot、Manual Fixed adapters
│   ├── rateingestor/           # DB repository、generation-fenced scheduler 与健康快照
│   ├── finalityattestor/       # 已落地：DB repository、strict collector、runner library
│   ├── chainscanner/           # v27 配对 lease、A/B 严格观察、union/dispute 与健康
│   ├── paymentmatcher/         # v28 有界 scheduler、退避、健康快照
│   ├── paymentmatcherpg/       # 仅调用两条 Matcher SECURITY DEFINER 函数
│   ├── wallet/
│   │   ├── ownership/          # 域隔离 challenge/受控例外
│   │   └── compliance/         # Tether blacklist、隔离、incident
│   ├── invoice/
│   ├── blockchain/
│   │   ├── adapter.go          # ChainAdapter port
│   │   ├── providerpool/       # provider group/trust-domain
│   │   ├── finality/           # Attestation、Decision、quorum/conflict
│   │   └── tron/
│   │       ├── client/
│   │       ├── decoder/
│   │       ├── scanner/
│   │       └── verifier/
│   ├── transaction/
│   ├── payment/
│   ├── webhook/
│   │   ├── sender/             # Safe HTTP Client
│   │   └── signer/
│   ├── notification/
│   ├── risk/
│   ├── audit/
│   ├── setting/
│   ├── outbox/
│   ├── recovery/               # Recovery Mode、RPO orphan reconciliation
│   ├── worker/
│   │   └── noncepurge/         # advisory xact lock、有界批次、退避与健康快照
│   └── health/
├── pkg/
│   ├── money/                  # Decimal、atomic units、舍入
│   ├── signature/              # API/Webhook HMAC primitives
│   ├── encryption/             # 版本化 AEAD envelope
│   ├── idempotency/            # 通用 request fingerprint helper
│   ├── safeurl/                # URL/IP/DNS 安全 primitives
│   └── response/               # API envelope/error code
├── contracts/
│   ├── openapi/
│   │   ├── merchant-v1.yaml
│   │   ├── checkout-v1.yaml
│   │   └── admin-v1.yaml
│   ├── webhook/
│   │   └── payment-events.schema.json
│   └── test-vectors/
│       ├── api-signatures.json
│       └── webhook-signatures.json
├── db/
│   ├── bootstrap-cluster-roles.sql
│   ├── provision-runtime-logins.sql
│   ├── provision-finality-attestors.sql # 已落地；显式执行，依赖既有独立 Provider Group
│   ├── deprovision-runtime-logins.sql
│   ├── README.md
│   ├── queries/                # 后续 sqlc SQL
│   └── sqlc.yaml               # 后续阶段
├── migrations/
│   ├── 000001_bootstrap_roles.{up,down}.sql
│   ├── 000002_core_schema.{up,down}.sql
│   ├── 000003_invoice_security.{up,down}.sql
│   ├── 000004_runtime_grants.{up,down}.sql
│   ├── 000005_rbac_seed.{up,down}.sql
│   ├── 000006_bootstrap_principal.{up,down}.sql
│   ├── 000007_bootstrap_invariant_hardening.{up,down}.sql
│   ├── 000008_auth_session_functions.{up,down}.sql
│   ├── 000009_admin_login_functions.{up,down}.sql
│   ├── 000010_admin_mfa_challenges.{up,down}.sql
│   ├── 000011_admin_mfa_preauth_tokens.{up,down}.sql
│   ├── 000012_admin_http_auth_boundary.{up,down}.sql
│   ├── 000013_admin_hash_logout_boundary.{up,down}.sql
│   ├── 000014_initial_admin_totp_enrollment.{up,down}.sql
│   ├── 000015_admin_session_credential_version.{up,down}.sql
│   ├── 000016_admin_step_up_grants.{up,down}.sql
│   ├── 000017_admin_tenant_read_boundary.{up,down}.sql
│   ├── 000018_admin_tenant_create_boundary.{up,down}.sql
│   ├── 000019_admin_tenant_activation_boundary.{up,down}.sql
│   ├── 000020_admin_api_key_lifecycle.{up,down}.sql
│   ├── 000021_merchant_api_authentication.{up,down}.sql
│   ├── 000022_payment_intents.{up,down}.sql
│   ├── 000023_payment_intent_quote_candidates.{up,down}.sql
│   ├── 000024_trusted_rate_provider_ingestion.{up,down}.sql
│   ├── 000025_tron_finality_pipeline.{up,down}.sql
│   ├── 000026_tron_shadow_discovery.{up,down}.sql
│   ├── 000027_tron_dual_source_discovery.{up,down}.sql
│   └── 000028_finalized_payment_matcher.{up,down}.sql
├── web/
│   ├── shared/                 # API client、类型、设计 token
│   ├── admin/
│   │   ├── src/
│   │   └── package.json
│   └── checkout/
│       ├── src/
│       └── package.json
├── sdk/
│   ├── php/
│   └── node/
├── integrations/
│   └── woocommerce/
│       └── w2c-crypto-pay/
├── deploy/
│   ├── nginx/
│   ├── postgres/
│   │   └── provision-finality-attestors.sh # 不由 Compose/restore 自动调用
│   ├── redis/
│   ├── secrets/
│   ├── scripts/
│   │   ├── init-admin.sh
│   │   ├── enroll-admin-totp.sh
│   │   ├── backup.sh
│   │   ├── restore-snapshot-lib.sh
│   │   ├── restore-check.sh
│   │   ├── restore.sh
│   │   ├── promote-restore.sh
│   │   ├── rotate-runtime-db-credentials.sh
│   │   ├── update.sh
│   │   └── rollback.sh
│   └── runbooks/
│       ├── provider-failure.md
│       ├── finality-conflict.md
│       ├── rpo-gap-reconciliation.md
│       ├── webhook-backlog.md
│       ├── database-restore.md
│       └── certificate-renewal.md
├── docs/
│   ├── architecture/
│   ├── api/
│   ├── integration/
│   ├── operations/
│   │   └── finality-attestor-provisioning.md
│   └── security/
├── tests/
│   ├── sql/
│   │   ├── 001_schema_smoke.sql
│   │   ├── 002_invoice_security_negative.sql
│   │   ├── 003_manual_review_security.sql
│   │   ├── 003_runtime_login_negative.sh
│   │   ├── 004_rbac_bootstrap_security.sql
│   │   ├── 005_runtime_role_normalization.sql
│   │   ├── 006_auth_session_security.sql
│   │   ├── 007_admin_login_security.sql
│   │   ├── 008_admin_mfa_challenge_security.sql
│   │   ├── 009_admin_mfa_preauth_security.sql
│   │   ├── 010_admin_http_auth_security.sql
│   │   ├── 011_admin_hash_logout_security.sql
│   │   ├── 012_initial_admin_totp_enrollment_security.sql
│   │   ├── 013_admin_session_credential_version_security.sql
│   │   ├── 014_admin_step_up_security.sql
│   │   ├── 015_admin_tenant_read_boundary_security.sql
│   │   ├── 016_admin_tenant_create_boundary_security.sql
│   │   ├── 017_admin_tenant_activation_boundary_security.sql
│   │   ├── 018_admin_api_key_lifecycle_security.sql
│   │   ├── 019_merchant_api_authentication_security.sql
│   │   ├── 020_payment_intents_security.sql
│   │   ├── 021_payment_intent_quote_candidates_security.sql
│   │   ├── 022_trusted_rate_provider_ingestion_security.sql
│   │   ├── 023_rate_ingestor_capability_boundary.sql
│   │   ├── 024_tron_finality_security.sql
│   │   ├── 025_tron_finality_capability_boundary.sql
│   │   ├── 026_finality_attestor_provisioning_security.sh
│   │   ├── 031_finalized_payment_matcher_security.sql # destructive/disposable only
│   │   └── 032_matcher_capability_boundary.sql        # read-only restore gate
│   ├── unit/
│   ├── integration/
│   ├── contract/
│   ├── concurrency/
│   ├── failure/
│   ├── security/
│   ├── e2e/
│   └── fixtures/
├── tools/
├── .github/
│   └── workflows/
├── .env.example
├── docker-compose.yml
├── Dockerfile
├── Dockerfile.web
├── Makefile
├── go.mod
├── go.sum
└── README.md
```

## 2. 包组织规则

每个领域模块按实际复杂度包含：

```text
module/
├── domain.go          # 实体、值对象、不变量
├── service.go         # application use case
├── repository.go      # port/interface
├── postgres.go        # adapter
├── http.go            # transport adapter（API 模块才有）
├── tasks.go           # queue adapter（需要时）
└── *_test.go
```

不强制每个目录机械复制所有层。规则比目录数量重要：

- `domain` 不导入 Gin、pgx、Redis、TronGrid client；
- handler 只负责 transport、认证上下文和 DTO；
- SQL 只能通过 repository/query package；
- 状态转换只在 invoice state machine；
- Secret 解密尽量在最短作用域内完成，用后清理引用且不记录；
- `pkg` 只放与 W2C 业务无关、能独立测试的 primitives；
- 业务模块不能通过全局 mutable singleton 共享状态；
- `main.go` 只组装依赖、启动和优雅退出。

## 3. 构建产物

| 产物 | 来源 | 运行用户 | 说明 |
|---|---|---|---|
| `w2cpay-api` | Go | 非 root 固定 UID | HTTP 8080，仅内部 |
| `w2cpay-worker` | Go | 非 root 固定 UID | Nonce + Quote candidate purge 与 marker；无 HTTP/公网端口 |
| `w2cpay-watcher` | Go | 非 root 固定 UID | PostgreSQL-authoritative paired A/B shadow discovery + append-only witness + source-neutral union + finality probe init；首次完整共同窗口前不置绿；无 HTTP/Redis |
| `w2cpay-rate-ingestor` | Go | 非 root 固定 UID | DB lease + 选定 Endpoint 采集、窄函数入库/完成回报与本地健康 marker；无 HTTP/Redis |
| `w2cpay-finality-attestor` | Go | 非 root固定 UID | 已构建：DB claim + strict collector + runner + fail-closed observation readiness；空 claim 不置绿；无 HTTP/Redis；Compose A/B profile 默认关闭 |
| `w2cpay-migrate` | Go | 非 root 固定 UID | 一次性、独立 DB 权限 |
| `w2cpayctl` | Go | 交互/一次性 | 初始化和诊断 |
| Admin 静态文件 | Vite | Nginx 非 root | 独立容器 |
| Checkout 静态文件 | Vite | Nginx 非 root | 独立容器 |
| PHP SDK package | Composer | 不运行于网关 | 商户侧 |
| Node SDK package | npm | 不运行于网关 | 商户侧 |
| WooCommerce zip | PHP | 商户 WordPress | 独立发布 |

Go Docker 构建阶段固定 Go 小版本和依赖；运行镜像使用 minimal non-root base，生产再固定镜像 digest。前端构建不把 Secret 写入 `VITE_*`。

## 4. Docker 部署拓扑

```mermaid
flowchart TB
    Internet["Internet"]
    HostFW["Ubuntu 24.04<br/>nftables/UFW"]

    subgraph EdgeNet["edge"]
        Nginx["nginx<br/>published 80/443"]
    end

    subgraph ApplicationNet["application (internal)"]
        AdminWeb["admin-web :8080"]
        CheckoutWeb["checkout-web :8080"]
    end

    subgraph ProxyNet["api-proxy (internal /29)"]
        API["api :8080"]
    end

    subgraph DatabaseNet["database (internal)"]
        PG[("postgres :5432")]
    end

    subgraph CacheNet["cache (internal)"]
        Redis[("redis :6379")]
    end

    Worker["worker"]
    Watcher["watcher"]
    RateIngestor["rate-ingestor<br/>lease scheduler + adapters"]
    AttestorA["finality-attestor A<br/>profile-disabled; purpose-specific DSN slot"]
    AttestorB["finality-attestor B<br/>profile-disabled; purpose-specific DSN slot"]
    Matcher["matcher<br/>DB-only finalized exact settlement"]

    RateExternal["Rate providers"]
    DiscoveryExternal["TRON discovery endpoints<br/>one leased per window"]
    NotifyExternal["Verified Webhook / Telegram"]
    TronA["TRON trust domain A"]
    TronB["TRON trust domain B"]
    Backup["Encrypted offsite backup"]

    Internet --> HostFW --> Nginx
    Nginx -->|"application"| AdminWeb
    Nginx -->|"application"| CheckoutWeb
    Nginx -->|"api-proxy /29"| API
    API -->|"database"| PG
    API -->|"cache"| Redis
    Worker -->|"database"| PG
    Worker -->|"cache"| Redis
    Watcher -->|"database"| PG
    Watcher -.->|"egress; fixed cohort A/B paired shadow scan"| DiscoveryExternal
    RateIngestor -.->|"egress; production integration pending"| RateExternal
    RateIngestor -->|"database"| PG
    AttestorA -.->|"shared internal database bridge"| PG
    AttestorB -.->|"shared internal database bridge"| PG
    Matcher -->|"database only"| PG
    Worker -.->|"future egress delivery"| NotifyExternal
    AttestorA -.->|"separate outward bridge; host allowlist required"| TronA
    AttestorB -.->|"separate outward bridge; host allowlist required"| TronB
    PG -. "encrypted dump + WAL" .-> Backup
```

### 4.1 Compose services

必须包含：

| Service | Networks | Published ports | 持久卷 |
|---|---|---|---|
| `nginx` | edge, application, api-proxy | `80`, `443` | certs/config read-only |
| `api` | api-proxy, database, cache, egress | 无 | 无 |
| `worker` | database, cache, egress | 无 | 无 |
| `watcher` | database, egress | 无 | 无 |
| `rate-ingestor` | database, egress | 无 | 无 |
| `finality-attestor-a` | database, finality-egress-a | 无 | 无 |
| `finality-attestor-b` | database, finality-egress-b | 无 | 无 |
| `matcher` | database | 无 | 无 |
| `admin-web` | application | 无 | 无 |
| `checkout-web` | application | 无 | 无 |
| `postgres` | database | 无 | PostgreSQL data |
| `redis` | cache | 无 | Redis data/AOF |

当前 Compose 的 PostgreSQL command line 用
`-c max_prepared_transactions=0` 覆盖持久化 `postgresql.auto.conf`，healthcheck
同时要求 `pg_isready` 和 `SHOW max_prepared_transactions = 0`，因此 migrate 与
依赖服务不会在 2PC 边界漂移时启动。外部/托管 PostgreSQL 仍须由其自身配置管理
和重启监控提供同等硬钉与健康门禁。

Finality Attestor A/B 只在显式 `finality-attestors` profile 中出现，普通
`docker compose up` 不会创建。两个服务使用不同命名 DSN Secret、独立容器和
各自 outward-facing bridge，不挂 Redis 或通用 egress；它们仍共享 internal
database bridge。Compose 不创建 Provider Group/LOGIN/DSN，也不强制目的地址
allowlist，更不能证明运营商、DNS/CNAME、云账号、上游或 Secret 管理域独立。
生产必须先完成独立性审核、专用身份预配和宿主机防火墙规则。该进程的 heartbeat
只有在数据库 poll 新鲜、且至少一次真实 observation 成功后才可置绿；Provider
failure 后的 circuit-open 空队列不会刷新 Provider 健康，必须由后续无失败的
`INGESTED/REPLAYED` observation 恢复。没有 due probe 时不会额外发健康 RPC，
因此新实例或 observation 过期后的空闲实例保持 not-ready。

Matcher 是普通启动链中的 DB-only service，等待 `migrate` 与
`provision-runtime-logins` 成功后启动。它只挂载
`database_matcher_url → /run/secrets/database_url`，只加入 internal
`database` network；Compose 不向它挂载 Redis、Provider credential、JWT、
API Key KEK、Webhook Secret 或通用 egress。健康检查只读取 PID 和本地
heartbeat marker；marker 只有数据库边界检查、finality batch 和 match batch
组成的完整周期成功后才刷新。

Worker 只等待 migration 与 runtime-login provision 完成，不以 Redis
`service_healthy` 作为启动条件。它构造可重连的延迟 Redis client，因此 Redis
在启动或运行中故障都不会阻止 PostgreSQL 过期运行时证据维护。Redis 仍属于
整体健康条件：Ping 失败时本地 heartbeat marker 停止刷新，恢复后自动转健康。
Compose 只读取 PID 和 marker；当前没有 `GET /health/worker` HTTP 路由。

附加一次性/运维 profile：

- `migrate`：常规启动链中的一次性迁移服务；
- `provision-runtime-logins`：迁移完成后 provision 9 个隔离 LOGIN；
- `init-admin`：`tools` profile，使用专用 bootstrap DSN；同一 one-shot service
  也承载只能从本地交互 TTY 启动的初始管理员 TOTP enrollment 子命令；
- `backup-tool`、`restore-tool`、`restore-verify-tool`：`tools` profile；
- `promote-restore`：宿主机 guard，在完成 RPO 对账后临时 provision、复验并显式开放精确 CONNECT；不启动应用进程；
- 可选 `prometheus/vector` monitoring profile。

宿主机入口为 `make enroll-admin-totp` /
`deploy/scripts/enroll-admin-totp.sh`。wrapper 要求 stdin/stdout/stderr 均为
TTY，CLI 再直接打开 `/dev/tty`；二维码和手工密钥只在本机生成与显示。操作
总期限 5 分钟，当前六位码最多尝试 5 次。激活成功会递增初始管理员
`credential_version` 并撤销旧 Session/token。该入口不能用于常规管理员
enrollment、恢复码或离线重置，也不能从 CI/管道调用。

宿主机的 SSH 22 不属于 Compose，由主机防火墙限制到管理 IP、VPN 或堡垒机。

### 4.2 网络

```yaml
networks:
  edge: {}
  application:
    internal: true
  api-proxy:
    internal: true
    ipam:
      config:
        - subnet: ${W2CPAY_API_PROXY_SUBNET:-172.29.255.248/29}
  database:
    internal: true
  cache:
    internal: true
  egress: {}
```

`api-proxy` 只连接 Nginx 与 API；API 的 `W2CPAY_TRUSTED_PROXIES` 使用同一个
`W2CPAY_API_PROXY_SUBNET` 值。更改默认 `/29` 时必须同时保持 Docker IPAM 与
应用信任列表一致，且不得把 `application`、`database`、`cache` 或 `egress`
网段加入代理信任列表。

实际 Compose 中 API、Worker、Watcher 通过多网络连接；Rate Ingestor 只连接
`database` 和 `egress`，不连接 Redis 或任何入口网络。Docker network 不是强安全边界；仍需：

- 主机防火墙；
- `DOCKER-USER`/nftables 出口规则；
- Safe HTTP Client；
- 最小数据库角色；
- 不挂载 Docker Socket；
- 禁止 host network、privileged、host PID/IPC。

## 5. 端口和路由

### 5.1 公网

| 端口 | 用途 |
|---|---|
| 22 | SSH，仅可信来源 |
| 80 | ACME challenge 和 HTTPS 重定向 |
| 443 | Checkout、Merchant API、Admin |

不公开 5432、6379、8080、Worker、Watcher、Rate Ingestor、metrics、pprof。

### 5.2 推荐域名

```text
pay.example.com
  /checkout/*                 -> checkout-web
  /api/v1/checkout/*          -> api

api-pay.example.com
  /api/v1/*                   -> api

admin-pay.example.com
  /admin/*                    -> admin-web
  /api/admin/v1/*             -> api
```

也支持单域名：

```text
pay.example.com/checkout/*
pay.example.com/api/v1/*
pay.example.com/admin/*
pay.example.com/api/admin/v1/*
```

三类入口使用独立域名可隔离 Checkout、Merchant API 与 Admin 的 Cookie、CSP
和攻击面；但 Admin 前端与 Admin API 当前必须共同位于
`admin-pay.example.com` 这个 HTTPS Origin。把二者拆到不同 Origin 的
credentialed CORS 尚未实现。Admin 可再叠加 VPN、管理 IP allow-list 或
Cloudflare Access；这些不能替代 MFA/RBAC。

## 6. Nginx 安全基线

- TLS 1.2/1.3，自动续期并监控剩余天数；
- Cloudflare 仅使用 Full (Strict)，禁止 Flexible；
- 所有 API/Checkout 状态 `Cache-Control: no-store`；
- Cloudflare page rule 明确绕过 `/api/*`、`/checkout/*` 的动态状态缓存；
- `server_tokens off`；
- 严格 request body、header、URI、连接和超时上限；
- 边缘拒绝重复/折叠认证头、双 Content-Length、Content-Length + Transfer-Encoding 和含歧义 Host/request-target；应用仍必须二次执行“标量头恰好一个”检查；
- 登录、创建账单、Checkout status、SSE 分别限流；
- 禁止不需要的方法；
- Merchant server-to-server API 不启用 CORS；
- Admin 浏览器前端与 API 当前必须同源；状态修改请求仍只接受精确配置的
  Origin，credentialed 跨域 CORS 尚未实现；
- Checkout status 同源；
- SSE 关闭 proxy buffering，设置连接上限；
- `X-Forwarded-*` 只信任明确代理 CIDR；
- 直连模式忽略外部伪造的真实 IP header；
- CSP、`frame-ancestors 'none'`、HSTS（确认全子域后）、nosniff、no-referrer；
- API access log 屏蔽 Checkout token、Authorization、Cookie 和签名值。

Nginx 镜像预创建 UID/GID 101 可访问的 `/run/w2cpay-tls`，Compose 再以
mode `0700` 的独立 tmpfs 覆盖该目录；证书规范化与开发证书生成不依赖 root，
也不要求镜像根文件系统可写。

## 7. 容器加固

所有应用容器：

```text
user: 固定非 root UID/GID
read_only: true
tmpfs: /tmp（有限大小）
cap_drop: ALL
security_opt: no-new-privileges:true
init: true
资源限制: CPU、memory、pids
日志限制: max-size、max-file
healthcheck: liveness/readiness 区分
stop_grace_period: 30s 或按进程需求
```

另外：

- 多阶段构建；
- 镜像版本固定，生产锁 digest；
- 依赖 lockfile；
- SBOM、许可证、CVE 和 Secret 扫描；
- 不在镜像 layer、build arg、前端 bundle 写 Secret；
- PostgreSQL 使用 SCRAM；
- Redis 即使不公开也启用 ACL/密码和 AOF；
- API 业务、管理员 Auth、Worker、Watcher、Rate Ingestor、Migration 分别使用最小数据库账号；
- Runtime 账号不能修改 migration table、删除 audit 或直接写任意 Invoice status。

## 8. 配置和 Secret

### 8.1 非敏感配置

可放 versioned YAML/env：

- 服务端口和日志级别；
- Invoice TTL、尾数范围、扫描/回退区块数；
- HMAC 时间窗；
- Webhook retry schedule 和 timeout；
- Public base URL；
- 资产注册表版本；
- 指标和 feature flag。

当前 Worker 的过期运行时证据维护配置已由 `.env.example` 和 Compose 显式传递。
变量名为滚动升级兼容保留 `API_NONCE_PURGE`，但同时约束 API Nonce 与未消费
Quote candidate 两类证据：

| 变量 | 默认 | 校验 |
|---|---:|---|
| `W2CPAY_WORKER_API_NONCE_PURGE_INTERVAL` | `1m` | `10s..5m` |
| `W2CPAY_WORKER_API_NONCE_PURGE_RUN_TIMEOUT` | `5s` | `100ms..30s`，不大于 interval，且小于 shutdown timeout |
| `W2CPAY_WORKER_API_NONCE_PURGE_BATCH_SIZE` | `1000` | `1..10000` |
| `W2CPAY_WORKER_API_NONCE_PURGE_MAX_BATCHES` | `10` | `1..100` |

单轮每类证据的最大删除量都是 batch size 与 max batches 的乘积。任一类返回
完整 batch 就继续，达到轮次上限会记录 `saturated` 并以
`min(5s, interval)` 让出后再试；普通成功等待 interval。
短暂错误从同一初始上限开始做 full-jitter 指数退避并封顶 interval。

Watcher 的进程级 ceiling 已进入严格配置、`.env.example` 与 Compose：

| 变量 | 默认 | 校验 |
|---|---:|---|
| `W2CPAY_WATCHER_POLL_INTERVAL` | `5s` | `1s..1m` |
| `W2CPAY_WATCHER_RUN_TIMEOUT` | `15s` | `1s..30s`，且小于 shutdown timeout |
| `W2CPAY_WATCHER_BLOCK_WINDOW` | `16` | `1..100` |
| `W2CPAY_WATCHER_MAX_CONCURRENCY` | `4` | `1..16`，且不大于 block window |
| `W2CPAY_WATCHER_MAX_RESPONSE_BYTES` | `2097152` | `65536..4194304` |
| `W2CPAY_WATCHER_MAX_CURSOR_LAG_BLOCKS` | `120` | `1..1000000` |

这些值只限定进程资源；官方资产、起始高度、rewind、固定 A/B cohort、
Provider/Endpoint、独立性审核摘要/有效期、请求 timeout、目标钱包集合与配置
版本来自 PostgreSQL 受控配置。Watcher
不能从环境变量选择任意 URL 或起始区块。新进程必须先成功原子提交至少一个
完整共同前缀才建立 readiness；之后 head-only caught-up 观察只能延续已经建立
的健康。A/B 任何一方在首块前落后时不推进，endpoint failover 只能留在原固定
group 内。基础启动步骤见
[TRON Shadow Discovery Watcher](../operations/tron-shadow-watcher.md)，v27
cohort/独立性/union/reorg 运维见
[TRON Dual-source Discovery](../operations/tron-dual-source-discovery.md)。

Rate Ingestor 的进程级 ceiling 已进入配置加载和 `.env.example`：

| 变量 | 默认 | 校验 |
|---|---:|---|
| `W2CPAY_RATE_INGESTOR_POLL_INTERVAL` | `5s` | `1s..1m` |
| `W2CPAY_RATE_INGESTOR_RUN_TIMEOUT` | `4s` | `100ms..30s`，不大于 poll interval，且小于 shutdown timeout |
| `W2CPAY_RATE_INGESTOR_BATCH_SIZE` | `32` | `1..100`，与 DB claim 上限一致 |
| `W2CPAY_RATE_INGESTOR_MAX_RESPONSE_BYTES` | `65536` | `1024..1048576` |

`cmd/rate-ingestor` 使用这些 ceiling 驱动 DB lease scheduler；Provider-specific
poll/freshness/failure policy 来自受控数据库配置，不能由 Merchant request 或
Provider response 改写。进程配置与 v24
`claim_due_rate_provider_pairs_v1` 都把 batch 限制为 `1..100`。

Finality Attestor 的单进程 config loader/runtime、`.env.example` 配置项与默认
关闭的 Compose A/B profile 槽位已经接线：

| 变量 | 默认 | 校验 |
|---|---:|---|
| `W2CPAY_FINALITY_ATTESTOR_POLL_INTERVAL` | `10s` | `1s..1m` |
| `W2CPAY_FINALITY_ATTESTOR_RUN_TIMEOUT` | `8s` | `1s..30s`，不大于 poll interval，且小于 shutdown timeout |
| `W2CPAY_FINALITY_ATTESTOR_BATCH_SIZE` | `32` | `1..100` |
| `W2CPAY_FINALITY_ATTESTOR_MAX_CONCURRENCY` | `4` | `1..16`，且不大于 batch size |

启动时执行完整校验，错误则 fail fast；不使用静默默认的 Mainnet 合约或 rate。

Matcher 的进程级 ceiling 同样已进入 config loader、`.env.example` 与 Compose：

| 变量 | 默认 | 校验 |
|---|---:|---|
| `W2CPAY_MATCHER_POLL_INTERVAL` | `5s` | `1s..1m` |
| `W2CPAY_MATCHER_RUN_TIMEOUT` | `4s` | `100ms..30s`，不大于 poll interval，且小于 shutdown timeout |
| `W2CPAY_MATCHER_BATCH_SIZE` | `100` | `1..100`，与两个 DB wrapper 上限一致 |
| `W2CPAY_MATCHER_INITIAL_BACKOFF` | `1s` | `100ms..poll interval` |

这些变量只限制调度资源。地址、合约、区块时间、金额、计价币种、匹配方式、
finality 和状态迁移全部由数据库事实与函数决定，不能通过环境变量注入。

### 8.2 敏感配置与运行时解密

`.env.example` 只保存 Secret 文件路径、KMS Key ID 和非敏感示例，不保存密钥材料。推荐变量为 `W2CPAY_KEK_PROVIDER`、`W2CPAY_MASTER_KEY_FILE`、`W2CPAY_KMS_KEY_ID`；避免把 `W2CPAY_MASTER_KEY` 设计成明文环境变量。

当前已实现的 API Key envelope 使用更窄的
`W2CPAY_API_KEY_KEK_KEYRING_FILE`，文件每行严格为
`<positive-int32>=<64-lowercase-hex>`，最多 32 个互不重复的 32-byte KEK；
`W2CPAY_API_KEY_KEK_ACTIVE_VERSION` 指定新 envelope 版本。直接环境变量 carrier
被拒绝，文件必须是非 symlink 普通文件且在 Unix 上不得 group/world writable。
该 keyring 只挂载到 API，不与 JWT、MFA/config encryption 或 rate-limit key
复用。API 构造派生 key 后立即擦除 Config 中的原始 KEK buffer。

API 进程使用三个连接池：`W2CPAY_DATABASE_URL` 必须是
`w2cpay_api_login`，`W2CPAY_AUTH_DATABASE_URL` 必须是
`w2cpay_auth_login`。staging/production 启动校验要求二者指向同一
PostgreSQL host、port 和 database；Auth DSN 只允许调用管理员认证窄函数，
不能作为通用业务连接。受保护请求的实时 Session validator 和 RBAC/角色快照
使用 API pool，不通过 Auth pool。第三个池 `W2CPAY_DATABASE_READONLY_URL`
同为 api 组件必填，必须使用 `w2cpay_readonly_login` 且指向同一
host/port/database，仅用于只读管理观测端点；该 LOGIN 由
`deploy/postgres/provision-runtime-logins.sh` provision。

Rate Ingestor 在 staging/production 必须使用
`w2cpay_rate_ingestor_login` 的独立 `W2CPAY_DATABASE_URL`。它不读取 Redis、
JWT、API Key KEK、Webhook Secret 或钱包材料；配置/Compose 当前已校验并挂载
专用 DSN，可执行进程只通过三条窄函数完成 claim、ingest 和 complete。
当前 composition 只允许 `COINBASE_EXCHANGE`/`coinbase.com`、
`KRAKEN_SPOT`/`kraken.com` 与 `MANUAL_FIXED`，且要求 `auth_scheme=NONE`、
空 credential reference/fingerprint。Credential reference 与 TLS SPKI pin
字段仅为未来扩展预留；resolver/pin verifier 尚未实现，非空配置必须 fail closed。

Watcher 在 staging/production 必须使用 `w2cpay_watcher_login` 的独立
`W2CPAY_DATABASE_URL`。它只使用 PostgreSQL、本地 heartbeat marker 和
数据库 claim 返回的 HTTPS Endpoint；不读取 Redis、JWT、API Key KEK、
Webhook Secret、钱包私钥或配置加密密钥。当前 discovery transport 只接受
`auth_scheme=NONE`、空 credential reference/fingerprint、无代理和无 redirect；
认证型 TronGrid Endpoint 的 Secret resolver 尚未实现。

Matcher 在 staging/production 必须使用 `w2cpay_matcher_login` 的独立
`W2CPAY_DATABASE_URL`。它只使用 PostgreSQL 和本地 heartbeat marker，不能加载
Redis、链 Provider、JWT、API Key KEK、Webhook Secret、钱包材料或配置加密
密钥。数据库 URL identity 校验和每周期 `session_user=current_user`、
capability membership、`max_prepared_transactions=0` 复核任一失败都会
fail closed；业务 SQLSTATE/结果契约漂移停止进程，只有明确的数据库可用性错误
进入有界退避。

Finality Attestor 在 staging/production 强制 `W2CPAY_DATABASE_URL` 的用户名
匹配 `^w2cpay_finality_[a-z0-9_]{1,48}_login$`。单进程只使用 PostgreSQL、
本地 heartbeat marker 和由数据库 claim 返回的 Endpoint；不加载 Redis 或配置
加密密钥，也不具备 quorum evaluate/支付状态迁移权限。Compose A/B 服务必须
分别提供不同的 purpose-specific DSN/password；当前只提供不同命名 Secret
挂载与分开的 outward-facing bridge，真实 DSN 和宿主机目的地址限制由部署方
显式配置。
数据库 URL query 不得覆盖 `user`、`host`、`hostaddr`、`port`、`dbname`、
`password`、`role`、`service` 或其他连接身份/目标字段；配置加载会把 URL
authority 与 pgx 实际解析结果交叉验证后再接受。

两种部署模式：

- **本机 Docker Secret**：KEK 从只读 Secret 文件加载；API Key runtime 只驻留按
  purpose/version 派生的 AES key，配置中的原始 KEK 随 runtime 构造完成即尽力
  擦除。数据库中的 API/Webhook/TOTP Secret 每次使用时解密，V1 不缓存明文
  Secret。进程完全失陷仍可使用派生 key 解密对应 API Secret，这是轻量私有
  部署的已知边界。
- **KMS/Vault envelope**：外部 KEK unwrap versioned DEK；仅 DEK 可做绝对 TTL（建议 60 秒）、容量上限和 singleflight 的内存缓存，不使用无限滑动续期。KMS 不可用时只允许仍在 TTL 内的 DEK，TTL 到期后 fail closed。

Ciphertext/AAD 绑定 `purpose + merchant/store + object/key id + secret version + encryption key version`，防止密文跨对象替换。明文使用 `[]byte` 短生命周期缓冲，不进入 string、全局 map、Redis、sync.Pool、日志、trace、panic 或 metric，使用后尽力覆写；文档承认 Go GC 下不能保证清除所有副本。

`W2CPAY_MFA_SECRET_KEY_VERSION` 当前唯一支持的值是 `1`；配置加载和 API
runtime 都拒绝其他版本并 fail fast。多版本读取、受控重加密和旧版本退役流程
尚未实现。

API、Worker、Watcher、Rate Ingestor、Matcher 已在配置加载前 fail closed 设置并回读验证
`RLIMIT_CORE=0` 与 `PR_SET_DUMPABLE=0`；Compose 公共安全锚点同时固定 core
soft/hard 为 0。生产继续禁止公开 pprof 和非授权 ptrace，swap 关闭或加密。
API Key 撤销对下一请求生效，不以长 TTL 缓存状态。Webhook Delivery 固定
Secret Version，旧 Secret/KEK/DEK 灾备材料保留到相关重试和最老备份过期。

其他敏感项通过 Secret 文件或 KMS/Vault：JWT key、PG/Redis、两个独立 TRON
Provider credential、Rate credential、Telegram token、对象存储 credential、
TLS private key。汇率 Endpoint 表只能保存不可逆推出 Secret 的 opaque
`credential_secret_ref` 和 32-byte fingerprint；实际 resolver 在 Rate
Ingestor composition boundary 把短生命周期 bytes 交给指定 adapter，禁止进入
string、evidence、metadata、日志或数据库。当前具体 resolver 尚未实现。KEK
不在数据库或数据库备份，灾备权限域与数据备份分离。

## 9. 数据库权限

这些是 V1 强制安全边界，不是可选增强：

| 角色 | 强制权限 |
|---|---|
| `w2cpay_table_owner` | NOLOGIN，拥有 schema/table；不被 runtime 继承 |
| `w2cpay_state_owner` | NOLOGIN，拥有窄状态函数所需 DML；不被 runtime 继承 |
| `w2cpay_owner`（部署登录） | 当前 Compose 的 PostgreSQL bootstrap/migrator；只在迁移、provision、恢复窗口使用 |
| `w2cpay_api` | NOLOGIN/NOINHERIT；商户/API 所需列权限和指定函数；可执行窄 access Session validator，不能执行 login/bootstrap 函数 |
| `w2cpay_auth` | NOLOGIN/NOINHERIT；仅可执行管理员登录、pre-auth 完成、hash-only refresh/logout 的精确函数白名单，无表 DML、无 access validator |
| `w2cpay_bootstrap` | NOLOGIN/NOINHERIT；只能执行永久一次性的初始 Super Admin 创建函数和初始管理员 TOTP load/activate 窄函数，无表 DML |
| `w2cpay_watcher` | NOLOGIN/NOINHERIT；当前 Watcher 只执行 v27 的目标列表、配对窗口 claim/commit/fail 窄函数；无 cohort/cursor/wallet/transaction/probe/payment/evidence 表直接 DML，commit 只能追加双来源 shadow witness/union、初始化 probe、记录 batch 并推进共同 cursor |
| `w2cpay_matcher` | NOLOGIN/NOINHERIT；无任何 relation DML，只能执行 `chain.process_pending_finality_for_matcher_v1(integer)` 与 `payments.process_finalized_tron_exact_matches_v1(integer)`；search path 固定 `pg_catalog, chain, payments`。仅有一条 `w2cpay_watcher → w2cpay_matcher` identification bridge，严格 `ADMIN FALSE/INHERIT FALSE/SET FALSE`，不能继承或切换到 Watcher |
| `w2cpay_worker` | NOLOGIN/NOINHERIT；Outbox/Delivery/通知及指定过期函数的最小权限；对 `auth.api_nonces` 和 `pricing.payment_intent_quote_candidates` 无直接表权限 |
| `w2cpay_rate_ingestor` | NOLOGIN/NOINHERIT；仅执行受信汇率 claim/complete/ingest 三函数；无 Provider/Endpoint/observation 表 DML，也不能读取 Secret material |
| `w2cpay_readonly` | NOLOGIN/NOINHERIT；排除敏感密文列的报表/诊断只读 |
| `w2cpay_backup` | NOLOGIN/NOINHERIT；备份所需只读权限，可读取加密态字段 |

`db/provision-runtime-logins.sql` 创建 9 个 LOGIN：`w2cpay_api_login`、
`w2cpay_auth_login`、`w2cpay_bootstrap_login`、`w2cpay_watcher_login`、
`w2cpay_worker_login`、`w2cpay_rate_ingestor_login`、`w2cpay_matcher_login`、
`w2cpay_readonly_login`、`w2cpay_backup_login`。
每个只继承同名 capability，membership 使用 `SET FALSE`，不能切换到
capability 或 owner；bootstrap LOGIN 额外设置 `CONNECTION LIMIT 1`。
Provision 每次同时把 2 个 owner、10 个 capability（含未自动创建 LOGIN 的
Finality Attestor）收敛为 `NOLOGIN/NOINHERIT` 且无提权属性，把 9 个通用 LOGIN
收敛为无提权属性和无限有效期，并清除所有触及这 21 个角色的非预期双向
membership；最终只允许 9 条 LOGIN→同名 capability membership（SQL
`GRANT capability TO login`，严格
`ADMIN FALSE, INHERIT TRUE, SET FALSE`）及 Matcher 的一条 non-inheriting
Watcher identification bridge。运行 LOGIN 若拥有对象、仍有跨库直接 ACL 或
无法安全撤权，则事务失败关闭，不使用 `DROP OWNED`。

staging/production 的 Worker 配置强制
`W2CPAY_DATABASE_URL` 使用 `w2cpay_worker_login`。该真实 LOGIN 对
`auth.api_nonces` 和 `pricing.payment_intent_quote_candidates` 都没有
`SELECT/INSERT/UPDATE/DELETE`；只可通过
`auth.purge_expired_api_nonces(integer)` 与
`pricing.purge_expired_payment_intent_quote_candidates_v1(integer)` 两个
`SECURITY DEFINER` 边界删除各自符合条件的过期行。Go 集成测试用该 LOGIN
验证两张表的 direct access 被 `42501` 拒绝、精确函数授权，以及多个 Worker
的 advisory-lock 竞争与接管。

`w2cpay_rate_ingestor_login` 对四张 Provider/Endpoint/Pair/runtime 表和 raw
observation 无直接 DML。它只可执行：

```text
pricing.claim_due_rate_provider_pairs_v1(uuid, integer, integer)
pricing.complete_rate_provider_poll_v1(uuid, integer, uuid, bigint, varchar, varchar, integer, integer)
pricing.ingest_exchange_rate_observation_v1(uuid, integer, uuid, integer, uuid, integer, uuid, bigint, varchar, numeric, timestamptz, timestamptz, jsonb)
```

claim 只返回公开 Provider/Pair/selected Endpoint 配置和 opaque
`credential_secret_ref`；它不返回 Secret material。`w2cpay_readonly` 的列级
投影不暴露该引用、credential fingerprint、raw evidence 或 observation hash。
`w2cpay_backup` 为完整数据库备份保留表读取，因此备份必须按 Secret-bearing
配置数据的级别加密、隔离权限并审计访问。
`000007_bootstrap_invariant_hardening` 另以不依赖用户和 binding 行的永久
singleton 记录 bootstrap 已发生；删除或停用初始管理员不能重新开放初始化。
`tests/sql/005_runtime_role_normalization.sql` 在隔离数据库中主动制造危险角色
属性、membership 和直接 ACL，再验证 provision 只留下精确白名单。

先撤销 runtime 整表 UPDATE，再按列授权；PostgreSQL 权限累加，保留 table-level UPDATE 会使列级撤权失效。runtime 对 Invoice 状态、received/confirmed、funding outcome、invoice_version 和状态时间无直接 UPDATE/INSERT 能力，也不得 SET ROLE 到 owner。

状态函数使用 `SECURITY DEFINER`，固定以 `pg_catalog` 开头、仅包含所需应用
schema、以 `pg_temp` 结尾的安全 `search_path`，并使用 schema-qualified 对象；
在同一 migration 中撤销 `PUBLIC EXECUTE` 后只授予明确角色。防御性 trigger
校验 current_user/迁移边/版本，deferred trigger 校验
History、Webhook/Outbox/证据。禁止开发者共享超级用户，禁止自定义 GUC
作为状态写授权开关。

`000008_auth_session_functions` 撤销 API 对 `auth_sessions`、
`auth_refresh_tokens` 和 `auth_security_events` 的直接写权限；在该版本 API
只能执行
`create_auth_session`、`rotate_auth_refresh_token` 和
`revoke_auth_session`；重复使用已经旋转的 refresh token 会在同一事务内把
session 标为 `COMPROMISED`、撤销 active family 并追加安全事件。
`tests/sql/006_auth_session_security.sql` 验证 ACL、输入边界、原子轮换、reuse
compromise、过期和幂等撤销。`000009` 再以 `credential_version` 绑定密码
阶段；`000010` 只允许 API 通过已消费的 `LOGIN/ADMIN_LOGIN` challenge
创建 Session，并在同一事务绑定 challenge、复位登录失败状态和写审计。
TOTP timestep 使用数据库唯一约束防重放，MFA Secret 强制 12-byte GCM
nonce、36–80 byte ciphertext 及跨全部历史状态的 `(key_version, nonce)`
唯一性。`000011` 撤销通用 API 对认证函数的执行权，把精确 8 函数白名单
授予 `w2cpay_auth`，并以独立 256-bit pre-auth/client-binding carrier 的
SHA-256 摘要替代外部 challenge UUID。pre-auth carrier 只经响应返回；
binding carrier 只经 `Secure; HttpOnly; SameSite=Strict` 的 `__Host-`
Cookie 传递。密码、Redis、AEAD 和 TOTP 运算在事务外完成，最后由单个
`complete_admin_login_mfa_preauth` 函数原子锁定用户、消费 timestep/challenge
并创建 Session；Session 冲突时该函数内部回滚全部消费。

`000012` 从所有 runtime role 移除 caller-scoped refresh 原语。Auth 调用方只
提交 presented/new token hash、请求期限、IP 和 user-agent 摘要，PostgreSQL
在锁内解析 Session/Family scope；USED、已 replacement 或 REVOKED carrier
重放会原子标记 Session `COMPROMISED` 并撤销 active family。函数返回受
Session 绝对期限约束的实际 refresh expiry；该值与存储/返回的 MFA pre-auth
expiry 都规范为 UTC 整秒，未来 Cookie 必须使用该返回值。迁移 up/down 都会
使未完成管理员登录和活跃 Session/token 失效。

`000013` 从 Auth 移除 caller-scoped logout 原语，只授予
`revoke_admin_session_by_refresh_hash`。调用方提交 presented refresh hash、IP
和 user-agent 摘要，PostgreSQL 按 Session→token 锁序解析并复核 scope，固定
使用 `LOGOUT` 调用 owner primitive。ACTIVE/USED/REVOKED/EXPIRED carrier
都只能撤销所属 Session；重复 logout 在终态短路，不升级为 `COMPROMISED`，
也不放大 revoked/expired 事件。迁移 up/down 同样使未完成管理员登录和活跃
Session/token 失效。

`000014` 增加不可变的 `initial_admin_mfa_enrollments` singleton，并只向
bootstrap capability 授予初始管理员 TOTP load/activate 函数。离线 CLI 在
本机生成 QR/手工密钥并先验证当前六位码；数据库随后原子插入 ACTIVE TOTP
method、消费 timestep、递增 `credential_version`、使 PENDING login challenge
失败、撤销旧 Session/token，并写安全/审计证据。永久 marker 使后续撤销 method
也不能重开 enrollment；升级时发现既有 TOTP 会以迁移证据回填并执行同样的
登录状态失效。marker 非空时 `000014` down 必须 fail closed。

`000015` 为每个新 Session 数据库写入创建时的 `credential_version`，升级时
撤销既有活跃 Session，并用 trigger 拒绝旧凭据 Session 发行 refresh。只有
API capability 能执行窄 `validate_admin_access_session`，Auth capability
不能执行它，也没有直接认证表读取权。

`000016` 增加管理员 Step-up challenge 和一次性 grant。challenge 最长 5 分钟、
最多 5 次验证码尝试；grant 最长 2 分钟。challenge、browser binding 和 proof
均只在传输时出现，数据库只保存 SHA-256 摘要。授权上下文绑定当前 user、
Session、客户端 IP、action、服务端解析得到的资源内部 UUID 和未来写请求
body hash；TOTP timestep 消费、challenge 消费与 grant 创建由一个数据库函数
原子完成。只有 owner 可执行 `consume_admin_step_up_grant`；`000018`–`000020`
的八个受控 Tenant/API Key `SECURITY DEFINER` 写函数已在自己的写事务内调用并确认
`AUTHORIZED` 后才提交，并在该事务复核当前 scoped permission，不能只信 challenge
创建时的 RBAC 快照。`SQL014` 覆盖 ACL、期限、尝试耗尽、重放、上下文错配、回滚和严格
一次性消费。迁移同时撤销 API 对旧
`payments.resolve_manual_review_no_valid_payment` 的 `EXECUTE`，避免复用已
消费 challenge；当前没有替代的人工复核或支付状态变更路由，因此不能据此
宣称人工复核或支付链路可用。

`000017` 再把 Tenant Admin 当前能力收敛为 metadata-only read：API 无法直接
INSERT/UPDATE/DELETE Merchant、Store、Origin、IP Rule 或 API Key，无法读取
API Key Secret material，也无法直接伪造 Audit；只保留 Tenant reader 所需列。
新增 API Key 约束在迁移前先预检旧数据，异常时整体 fail closed。安全单调的
down 不恢复宽权限，`SQL015` 覆盖 relation/column ACL 与真实 runtime denial。

`000018` 增加 `merchant.create`/`store.create` 表驱动 action、30 天
SHA-256-only Admin idempotency receipt，以及仅 API 可执行的两个 owner-owned
创建函数。首次执行把 proof 消费、Session/credential 与实时 RBAC 复核、幂等
claim、固定 `DISABLED` 的资源创建和 Audit 原子提交；相同 fingerprint 重放同一
公开结果，不同 fingerprint 冲突。pricing currency 可为启用的 `FIAT` 或
`CRYPTO`，与 settlement network/asset 分离。该迁移没有恢复直接 Tenant/Audit
DML 或 API Key Secret 读取；`SQL016` 覆盖 ACL、幂等唯一约束与竞争分支、撤权、
Audit 和继续拒绝直接访问。

`000019` 在 Merchant/Store 上增加单调递增的 `version`，并新增四个显式
configuration/activation action。配置命令要求 `expected_version` 和原因，只能
对 `DISABLED` 资源执行完整替换；activate 命令同样执行 version CAS，只允许
`DISABLED`→`ACTIVE`，不提供任意状态写入口。迁移先为既有 create receipt 回填
不可变响应快照，再开放 mutation，因此 create 或 mutation 在资源后续变化后重放
仍返回原始公开结果，不能从当前可变行重新拼装响应。`ACTIVE` 只表示受控的行政
配置状态，不等于钱包、API Key、Webhook 或支付轨道已经 payment-ready；创建
Payment Intent 时仍须执行独立、动态、fail-closed 的 readiness 校验。`SQL017`
覆盖对象形状/ACL、四函数实调、版本冲突、状态约束、快照不可变、重放与
v19→v18→v19 回环。真实 PostgreSQL/Redis HTTP E2E 已用两个独立登录和
Step-up 会话完成同版本双连接竞争，并覆盖四个 mutation 路由、不可变 create/
update 重放、实时 RBAC 撤权和公开响应 UUID 脱敏。

`000020` 开放 API Key create-once 和 CAS revoke，但不恢复直接 API Key DML
或 Secret projection。API 使用独立的外部 KEK keyring；每个版本恰好 32 bytes，
新 Secret 以 active version 派生的 AES-256-GCM key 加密。API 启动通过窄函数
检查数据库实际引用的全部 KEK version，缺失即拒绝启动。create 首次 `201`
才披露 `api_secret`；replay、数据库错误、超时或 issuance 不匹配都擦除本次
明文。v21 轮换仍使用新建 Key、调用方切换、CAS 吊销旧 Key；真正的 grace
version table 尚未部署。

`000021` 新增 eligible-only API credential lookup、PostgreSQL 权威 Nonce
consume 和 Worker 有界 Nonce purge。API runtime 仍无 API Secret 或
`auth.api_nonces` 的直接表访问权；lookup 以数据库时间和可信来源 IP 复核
Merchant/Store/API Key 状态、expiry 及 Store/API Key IP 规则交集。有效 HMAC
后按 Merchant→Store→API Key `FOR SHARE` 锁序重新验证，并用
`(api_key_id, nonce_hash)` 唯一约束落库。Redis 只缓存 PostgreSQL 已提交的
replay 事实；miss、错误、重启或多实例竞争均不能绕过数据库。API runtime
同时把该边界接到 `POST /api/v1/auth/probe` 和
`POST /api/v1/payment-intents`。Nonce 在认证事务中先持久化消费；随后 Tx-A
claim 与 Tx-B complete 各自重新验证 API Key/Merchant/Store UUID、version 和
status，数据库重检使认证后的 revoke/disable 竞态 fail closed。业务失败不会
回滚 Nonce；重试必须沿用 `Idempotency-Key` 并使用新的 Timestamp/Nonce。
`SQL019` 覆盖上述数据库边界。`000023` 又为同一 Worker 调度加入只删除过期、
未消费 `ACTIVE` Quote candidate 的有界函数。每批以
`pg_try_advisory_xact_lock` 非阻塞竞争 transaction-scoped cluster lock，取得
后在一个事务依次调用 Nonce purge 与 Quote candidate purge；两个函数都用
`FOR UPDATE SKIP LOCKED` 并返回独立计数，任一类满批都继续，第二类失败或
返回越界计数时整批回滚。每批显式事务按 context deadline 设置本地
`statement_timeout`，取消路径用独立 cleanup context rollback；未取锁只记录
peer observation 并短抖动，不刷新成功时间。首次尝试结束后才启动 heartbeat，
且只有 PostgreSQL、Redis 和最近 maintenance success 都健康才刷新 marker；
maintenance success 的 freshness 阈值为
`interval + run_timeout + min(interval, 1m)`。
短暂错误 full-jitter 退避；SQLSTATE class `42`（含 `42501`）、`3F000`、
`22023` 或结果契约错误使进程 fail fast。Redis 启动/运行故障不停止 purge，
但停止 marker 刷新，恢复后自动转健康。详见
[过期运行时证据维护运行手册](../operations/api-nonce-purge.md)。

Go auth 包已包含实时 PostgreSQL RBAC grant resolver，以及将 POST、精确
Origin、双提交 CSRF 与对应 carrier 合并校验的 MFA/refresh state-change
primitives。API runtime 已接通 `GET /api/admin/v1/auth/csrf` 以及 login、
MFA verify、hash-only refresh/logout 四个 POST handler、受保护的
`GET /api/admin/v1/me`，并接通
`POST /api/admin/v1/auth/step-up-challenges` 与
`POST /api/admin/v1/auth/step-up-challenges/verify`。Step-up challenge token
必须通过 verify 请求 JSON body 传递，不能置于 URL；proof 也只在成功响应 body
显示一次，browser binding 使用 `Secure; HttpOnly; SameSite=Strict` 的
`__Host-` Cookie。`/me` 和 Step-up 都经过 Bearer、API-pool 实时 Session 校验
及当前 RBAC/角色快照；同一 middleware 已用于六个租户只读路由声明精确
Platform/Merchant permission，实时撤权在下一请求生效。Auth pool 只用于
login/MFA/refresh/logout/Step-up TOTP 完成。CSRF bootstrap 当前要求
`Sec-Fetch-Site: same-origin`，所以 Admin 前端/API 必须同源；跨域 CORS 尚未
实现。`000014` 只完成初始 Super Admin 的 bootstrap-only 离线一次性
enrollment；常规管理员 enrollment、恢复码和离线重置仍未完成。Step-up 的
  challenge/verify 可签发受约束 grant，Merchant/Store 的 create、配置完整替换、
  显式 activate 和 API Key create/revoke 八路均已有同事务 consumer；其他业务
  写入仍未完成。
Access TTL 最多 15 分钟，Session TTL 最多 31 天；全部 MFA 操作默认
使用 10 秒 deadline。

验收测试必须以 API/Auth/bootstrap/Watcher/Worker/Rate Ingestor 真实角色连接：直接 UPDATE、
越权认证函数、Auth/bootstrap 表 DML、非 PENDING INSERT、非法迁移、同信任域
finality、缺 History/Outbox、search_path/临时表劫持都应失败；各自获授权的
窄函数调用必须成功。

## 10. 日志、指标和追踪

### 10.1 日志

应用向 stdout 输出 JSON，使用逻辑 `channel`：

```text
application
api
watcher
worker
rate-ingestor
webhook
security
audit
```

部署可由 Vector/Fluent Bit 按 channel 路由为需求中的：

```text
application.log
api.log
watcher.log
worker.log
rate-ingestor.log
webhook.log
security.log
audit.log
```

容器本身保持只读，不直接长期写文件。Audit 的权威记录仍在数据库和异地归档。

统一字段：

```text
timestamp, level, service, channel,
request_id, trace_id, merchant_no, store_no,
invoice_no, txid, event_id, delivery_id,
duration_ms, error_code
```

禁止记录 Secret、JWT、Cookie、完整 Authorization、签名、密码、TOTP、Telegram token、Checkout token、未过滤 metadata 和完整敏感 Webhook 响应。

### 10.2 指标

API：

- request rate、4xx/5xx、P95/P99；
- HMAC/Nonce/IP/重复头/限流失败；dummy auth 路径计数；
- 登录/MFA/refresh reuse/CSRF 失败；KMS/decrypt latency/error、DEK cache/stale reject；
- Rate out-of-bound、quote-before-consume expiry、invoice CAS/fencing conflict；wallet/amount bucket capacity。

Watcher：

- head/solidified/local cursor；
- lag、last success、按 trust domain 的 provider latency/error；健康独立 group 数、finality quorum waiting/conflict；
- scanned events、duplicates、unmatched、ambiguous、reorg；blacklist clear/unknown/conflict/incident；
- oldest confirming transaction。

Worker：

- 过期运行时证据维护 last attempt/success age、last peer observed、consecutive
  failures、是否取得锁、API Nonce/Quote candidate 独立 deleted counts、
  batches/saturation；当前成功/失败以结构化日志和进程内 snapshot 留证，
  尚未通过 `/health/worker` 或 metrics endpoint 暴露；
- 后续目标：Outbox backlog/oldest age、queue depth、Webhook
  success/retry/DLQ、Telegram failure 和 expiry lag。

Matcher：

- 当前进程内 snapshot/结构化日志记录 last attempt/success、consecutive
  failures、finality evaluated/satisfied/pending/conflict、
  match scanned/matched/skipped 和 saturation；
- 本地 marker 仅在 DB ping、运行身份/2PC 边界和完整 scheduler cycle 均成功且
  freshness 合格时刷新；当前没有 HTTP/Prometheus endpoint。

Rate Ingestor：

- 当前进程内 snapshot/结构化日志记录 last attempt/success、consecutive failure、
  claimed/ingested/replayed/provider-failure/conflict/stale 数；本地 marker 仅在首次
  cycle 完成后，且 DB Ping 与 scheduler freshness 同时健康时刷新；
- 数据库 runtime state 保存每 Pair 的 lease generation、source/circuit state、
  consecutive failure、next poll、最近成功/失败、受限错误码、HTTP status 与
  latency；旧 owner/config 会被窄函数拒绝；
- 当前没有 HTTP/Prometheus endpoint；按 Source/Endpoint 的细分 latency、
  failover 次数、独立 fresh trust-domain 数和 quote-unavailable age 是后续
  可观测性任务；
- observation 当前区分 `INGESTED/REPLAYED/INELIGIBLE/CONFLICT`，并分类
  future-skew/stale/validity/evidence 拒绝；
- Secret resolver 尚未实现；未来错误只按稳定分类计数，不把 ref、host、凭据
  指纹写入 label。

基础设施：

- PostgreSQL connection/locks/slow query/WAL/disk；
- Redis memory/eviction/AOF/queue；
- CPU/memory/disk/inode/restart；
- NTP drift、TLS expiry、last backup/restore drill、Recovery Mode/orphan count。

指标禁止把 `base_amount`、Invoice、Store、external order、txid 作为 Prometheus label。只输出 suffix probe histogram、aggregate conflict/exhaustion 和每钱包最大 bucket utilization；具体同 base 占用通过受权限保护的数据库 Top-N 报表查看。

## 11. 备份架构

### 11.1 范围

- PostgreSQL；
- migration/schema version；
- deploy/Nginx 配置；
- 加密后的应用设置；
- 钱包公开地址、Webhook、审计均已在数据库；
- 镜像 digest、应用版本和恢复 manifest；
- KEK/JWT key 独立受控灾备。

Redis 不是业务事实备份源。可备 AOF 改善恢复速度，但任务必须能从 PostgreSQL Outbox 重建。

### 11.2 最低方案

```text
pg_dump 一致性备份
→ zstd/自带 custom format 压缩
→ 使用离线持有私钥的 age/X25519 recipient 加密
→ SHA-256 + size + schema/app version manifest
→ 上传对象存储
→ 30 天生命周期 + versioning/Object Lock
→ 外部监控确认
```

备份主机只需要加密公钥，不保存解密私钥。对象存储凭据使用只写/受限删除策略。

### 11.3 生产 RPO 与恢复清单

每日全量备份不足以保护支付创建事实。生产至少启用持续 WAL 归档/PITR，目标 RPO ≤ 5–15 分钟；更高业务量使用独立同步/近同步 Standby。每周自动恢复到隔离数据库并运行 schema、row、Invoice/Allocation/Finality/Outbox/Cursor invariant；每季度完成从零恢复和 KEK/旧版本 Secret 演练。

每个备份 manifest 保存：

```text
backup id, database system identifier, start/end LSN and UTC time,
schema/app version, image digests, chain cursor snapshot,
asset/finality policy versions, object hashes/sizes, encryption recipient
```

商户 SDK 持久化 `payment_id/invoice_no/attempt_no/address/expected amount`；可选 creation receipt 使用独立 Ed25519/JWS 版本密钥签名，不能包含 Checkout/Secret，也不能单独证明已支付。

### 11.4 隔离恢复与 RPO Gap 对账

禁止把备份直接覆盖在线生产。流程：

当前 `restore-check.sh` 和 `restore.sh` 先把密文 archive、SHA-256 manifest、
签名、解密口令和签名公钥复制到私有目录，再把目录降为只读。签名/哈希验证、
解密、archive list 与实际 `pg_restore` 全部使用同一快照，不会在验证后重新
打开调用方可替换的源路径，从而关闭 verify/use TOCTOU。输入 symlink 和
非普通文件直接拒绝；清理前核对快照目录 device/inode，并只删除固定文件名。

fresh cluster 在 `pg_restore` 前必须先以 cluster administrator 执行：

```sh
docker compose exec -T postgres sh -c \
  'psql -v ON_ERROR_STOP=1 --username="$POSTGRES_USER" --dbname=postgres' \
  < db/bootstrap-cluster-roles.sql
```

V28 的生产恢复基线是独立 fresh PostgreSQL cluster/postmaster。同一 postmaster
中的 source database 与 side-by-side restore database 会共享 cluster role；
若 Finality/Matcher capability 已在源库留下对象 ACL/ownership dependency，
只读 SQL025/SQL032 必须 fail closed，不能为通过旁路恢复而忽略
`pg_shdepend`。应改用独立 cluster 恢复，而不是削弱该不变量。

该脚本只创建/归一化 2 个 owner 与 10 个 capability，共 12 个 `NOLOGIN`
cluster role；不创建密码、LOGIN、对象 ACL 或 ownership。固定授权集合按 21 个
managed name 归一化：2 个 owner、10 个 capability 和存在时的 9 个通用 matching
LOGIN。只要 membership 的 granted-role 或 member 任一端触及该集合（以及
Finality Attestor capability 作为 grantor 的边），且不是属性严格为
`ADMIN FALSE/INHERIT TRUE/SET FALSE` 的 9 条通用同名
LOGIN→capability 映射、严格
`w2cpay_watcher → w2cpay_matcher` 且
`ADMIN FALSE/INHERIT FALSE/SET FALSE` 的 identification bridge，或同样严格且名称匹配
`w2cpay_finality_*_login` 的 purpose-specific Finality Attestor 映射，就必须
删除；脚本本身不创建 Finality Attestor LOGIN，同时清除非许可的跨数据库角色
GUC。

restore preflight 还会拒绝被提权的既有 LOGIN，并在 `pg_restore` 前撤销目标库
PUBLIC/所有显式非超级用户 CONNECT、终止活跃会话。撤权后必须用 PostgreSQL
权限求值枚举每个非 superuser role 的有效 CONNECT；继承 membership 或
database owner 隐式权限造成的任何剩余路径都 fail closed，不能仅因 ACL 表面
已清空就声明隔离成功。
恢复与迁移兼容性确认后，再由支持 v11–v28 通用安全边界的当前 provisioner
建立或归一化 9 条
LOGIN→capability membership；其中 API/Auth/Worker/Watcher/Rate Ingestor/
Matcher/read-only/backup 八个持久账号一起轮换，bootstrap 独立离线保管；当前
provisioner 不创建 purpose-specific Finality Attestor LOGIN。provision 之后到
强制验证完成之前由 `EXIT/INT/TERM` guard 保护。`restore-verify` 要求
`public.schema_migrations` 精确为 `28:clean`，并由 `SQL023` 对
`w2cpay_rate_ingestor` 做全 capability 审计：直接 ACL 必须恰好是当前数据库
`CONNECT`、`pricing` `USAGE` 与三条窄函数 `EXECUTE`，不得保留应用
relation/column/sequence/type/large-object/default ACL，不得拥有数据库对象，
且除扩展 routine 外不得有效执行其他应用 routine。再以真实
`w2cpay_rate_ingestor_login` 在回滚事务中执行 claim，并要求故意传入无效参数的
ingest/complete 返回 `INVALID_ARGUMENT`，同时验证 `w2cpay_api_login` 没有 claim
执行权。只读 `SQL025` 还验证 v25 finality schema/ownership、固定 Mainnet
checkpoint、两组 quorum、Attestor capability、直接 DML 拒绝和
Watcher/Attestor/Matcher 函数分权；随后只读 `SQL032` 验证 exact clean-v28、
Matcher role/search path/两函数 ACL、无 relation DML、non-inheriting Watcher
identity bridge、V28 Allocation evidence 列/约束/trigger、`READ COMMITTED`、
锁后重验、exact-only source contract 和保留的 V27 discovery capability。
`SQL025` 与 `SQL032` 都不创建 Attestor、fixture 或 discovery collector LOGIN，
也不证明真实扫描/匹配已运行；destructive SQL029 与 SQL031 都不进入 restore，
历史 exact-v27 SQL030 也不能替代当前 V28 审计。
`restore-verify` 还对所有非 superuser
role 的有效 CONNECT 集合做双向差集，结果必须恰好是 9 个通用 capability 加其
9 个 matching LOGIN；Finality Attestor capability/purpose-specific LOGIN 不由
通用恢复链自动开放，多一个或少一个都失败。验证失败或中断会重新撤销
CONNECT 并终止目标库会话。即使全部检查通过，primary 和 non-primary 目标
也都会再次隔离；restore 本身永远不把数据库留在可接流量状态。

Finality Attestor 身份使用独立的
[`db/provision-finality-attestors.sql`](../../db/provision-finality-attestors.sql)
与
[`deploy/postgres/provision-finality-attestors.sh`](../../deploy/postgres/provision-finality-attestors.sh)，
具体流程见
[Finality Attestor identity provisioning](../operations/finality-attestor-provisioning.md)。
该入口不属于 `provision-runtime-logins`、restore、promotion 或 Compose 启动链；
只有 clean-v25、clean-v26、clean-v27 或 clean-v28 数据库已登记至少两个经独立性审核的
ACTIVE Provider Group，
并由操作员提供显式 manifest/独立密码时，才会创建或轮换 group-bound LOGIN。
Manifest 是期望保持 `ACTIVE` 的完整权威集合；遗漏 principal 会终态
`REVOKED`，后续 manifest 不能复活。既有 `DISABLED/REVOKED` 也不能被普通预配
静默激活。接收 Secret 前只验证 direct superuser 与
`max_prepared_transactions=0`；manifest/密码经 COPY 进入 temporary、non-WAL
表，不写应用表。Phase F 先提交所有 `datallowconn=true` 数据库的 CONNECT/
membership 与 capability runtime-function fence、遗漏 principal `REVOKED`，
再按更保守的规则终止 capability、managed LOGIN 及其递归入向 membership 闭包
中的会话，不论边上的 `INHERIT`/`SET ROLE` 选项；Phase Q
持 role-catalog 锁提交
`NOLOGIN`/无密码姿态。之后 Phase A 才验证 exact capability、ownership/ACL 和
跨库隔离，并只恢复当前 W2C 数据库的 capability `CONNECT`；所有其他可连接
数据库，包括 `template1` 与标准 `postgres` maintenance database，都必须拒绝
`PUBLIC` 与 Finality Attestor capability 的有效 `CONNECT`，只有
`datallowconn=false` 豁免。普通 self-ALTER 由 F/Q 收敛且不单独阻止 A；
unexpected capability ACL、managed-LOGIN object ownership 与连接边界漂移只
阻止重新激活，不能阻止 Phase-F 紧急 fence。F 若记录到既有连接漂移，本次 A
会故意失败，须审查已提交 fence 后重跑。精确 membership、密码与 LOGIN 状态也
只能在最终 verifier 成功时
随同一 Phase-A 事务持久化。pre-F trusted-control gate 从 capability/managed
identity 种子递归计算可通过实际 `INHERIT`/`SET ROLE` 入向到达种子的
session-authority 闭包，再检查该闭包向外可继承/SET 的全部角色；任一可达角色有
高权属性或为数据库 owner，或 capability 有 object ownership，均属于
trusted-control-plane compromise。普通 proxy 只有 `LOGIN`/`CONNECT` 不触发该
拒绝，但会被 Phase F 纳入会话终止闭包。脚本在持久变更/激活前拒绝且不自动接管；
必须外部隔离/停 Attestor，并由第二 privileged admin 终止会话、修复 membership
路径、属性和 ownership 后重跑。生产必须在 PostgreSQL 配置中硬钉该
postmaster 参数并在每次重启后监控。Migration/provision 拒绝非零值，runtime
还会在每次 claim 前复核 2PC 设置、`session_user=current_user` 与 capability
membership；任何漂移都作为 fatal contract error 停止进程。预配不依赖
PostgreSQL advisory lock；生产编排必须外部串行化，同一 manifest 的并发密码
轮换为 last-writer-wins。
它不会创建 Provider Group、填充 Compose A/B Secret、安装宿主机出口规则、
启动容器或证明两个上游在经济与基础设施上真正独立。
`tests/sql/026_finality_attestor_provisioning_security.sh`
用于明确指定的 disposable PostgreSQL 16 clean-v25、clean-v26、clean-v27 或 clean-v28
环境，覆盖 2PC=0、
`pg_shdepend`、按 `datallowconn` 判定的跨库 effective CONNECT、Phase-F
fence/self-alter containment、Phase-Q capability/identity quiescence、旧
advisory key 不影响流程、capability/proxy-session、managed-LOGIN ownership
fail-closed/recovery、authoritative A/B→A/C，以及出向
B→NOLOGIN CREATEROLE、入向 NOLOGIN CREATEROLE→B 两条 graph-aware pre-F
拒绝路径；它不声称 superuser、database-owner 或 capability-object-owner 动态
fixture 覆盖。`2026-07-31` fresh PostgreSQL 16.14 `_005` 的
SQL024→SQL025 pre→SQL026→SQL025 post 全序列已逐项 PASS，末态无测试会话/control
role，容器/网络/匿名卷已清理；
同日 clean-v27 专用库的完整 SQL026 也已 PASS，随后 SQL025 与 SQL030 均
PASS，证明 A/B→A/C 轮换没有扩大 v27 discovery ACL/函数/角色；clean-v28
专用库的完整 SQL026 也已 PASS，重新 provision Matcher 后 SQL025/SQL032 均
PASS，并已在另一套全新 PostgreSQL 16 集群完成 archive restore 与相同只读
验证。生产库禁止运行 destructive SQL026/SQL031。

完成 migration compatibility、全地址补扫、RPO-gap reconciliation、orphan
处理和人工审批后，使用两个显式声明执行独立 promotion：

```sh
export W2CPAY_PROMOTE_CONFIRM=PROMOTE:w2cpay_restore_20260728
export W2CPAY_RPO_RECONCILED=RPO_GAP_RECONCILED
make promote-restore TARGET=w2cpay_restore_20260728
unset W2CPAY_PROMOTE_CONFIRM W2CPAY_RPO_RECONCILED
```

`promote-restore.sh` 先再次隔离目标，随后临时 provision 精确 runtime
LOGIN→capability/CONNECT，重跑包含 clean-v28、`SQL023` capability
ACL/ownership/effective-routine 全量审计、Rate Ingestor 正向 claim/API
反向 claim、ingest/complete `INVALID_ARGUMENT` 探针，以及只读 `SQL025`
finality 与 `SQL032` Matcher/V27 retained-discovery capability/evidence 审计的完整
`restore-verify`。`EXIT/INT/TERM` guard
在任何失败或中断时重新撤销 CONNECT 并终止目标会话；只有全部验证成功才保留
恰好 9 个通用 capability + 9 个 matching LOGIN 的有效 CONNECT 图，不允许其他
非 superuser role。`W2CPAY_RPO_RECONCILED` 只是操作员对已完成链补扫和对账
证据的高风险声明，不能替代证据本身。Promotion 不启动 API、Worker、
Watcher、Rate Ingestor 或 Matcher；服务启动和流量切换必须另行评审。对
configured primary 执行 promotion 时，只要五者任一仍在运行就拒绝。

v27 的 `SQL029` 与 v28 的 `SQL031` 会持久化固定业务 fixture，禁止挂入
restore 或 promotion；V28 restore/promotion 只能使用无 fixture、read-only
transaction 的 `SQL025` 与 `SQL032`。历史 v26 SQL027/SQL028、v27 SQL030
都不能替代当前 V28 审计。

```text
创建私有只读输入快照 → 在同一快照验证 manifest/hash + 解密材料
→ 新 PostgreSQL/PITR 恢复
→ 校验 migration 和业务不变量
→ 平台进入 RECOVERY_MODE
→ 暂停 create/reissue/Webhook/manual confirm
→ 计算 recovery start block
→ 对全部活跃和隔离钱包幂等重扫
→ 重建可匹配链事实，未匹配生成 ORPHANED_RECOVERY
→ 核对 merchant creation evidence 和重复发货风险
→ 生成 reconciliation report + 双人批准
→ 显式 promote，重跑安全验证后有效 CONNECT 图恰好为 9 capability + 9 LOGIN
→ 人工启动 API/Worker/Watcher/Matcher；Rate Ingestor 在 runtime 闭合后再单独启用
→ Webhook 投递实现后再恢复 Outbox/Webhook，并退出 RECOVERY_MODE
→ 明确切换流量
```

Recovery start 取“恢复 cursor - reorg depth”“最早未终态 Invoice 起始区块”“恢复点时间对应区块 - safety window”的最早值。Watcher Cursor 与批次交易在同一事务，因此回滚不能推进 Cursor。

数据库备份点后创建、随后丢失的 Invoice 无法仅从链上的地址/金额还原 external order。此类转账只能进入 orphan case；creation receipt 只允许重建候选 PaymentIntent/Invoice 并进入 MANUAL_REVIEW，服务器仍须验证链、finality quorum、Store、金额、重复订单和 Webhook 状态，绝不能直接 PAID。无 WAL/副本/商户证据时必须承认无法自动归属，不猜单、不自动退款。

## 12. 更新与回滚

### 12.1 更新

1. 读取 release notes、SBOM 和 migration plan；
2. 确认备份及最近恢复演练；
3. 拉取固定 digest 镜像；
4. 停止所有 API/Auth 实例，先把 `w2cpay_api_login` 与
   `w2cpay_auth_login` 提交为 `NOLOGIN`，再终止并确认其数据库 backend 为零；
5. 运行向后兼容的 expand migration 和 migration smoke check；
6. provision 精确 runtime role graph，重新开放新版本所需 LOGIN；
7. 更新并启动 API/Worker/Watcher/Rate Ingestor/Matcher/Web；更新脚本必须等待
   API、Rate Ingestor 与 Matcher container health；
8. 检查 health、Rate observation freshness/provider failure、cursor、Outbox、
   Webhook；Rate 进程健康不替代生产 Provider 审批或新鲜 evidence；
9. 完成 contract/e2e smoke；
10. 稳定窗口后执行 contract cleanup migration。

支付 schema 采用 expand/contract，避免把“回滚应用”与“回滚破坏性数据库 DDL”绑在一起。
认证边界迁移即使包含失效 Session 的 SQL，也不能与旧认证事务并发：
SQL 只能处理其快照可见的行。仓库的 `make update` 因此在迁移前执行数据库级
`quiesce-admin-auth`；任何失败都保持停服/禁止登录的 fail-closed 状态。单机
Compose 之外的多副本部署必须将全部实例纳入同一维护窗，不能仅停止本机容器。
宿主机更新同时使用私有、校验 inode 身份的目录锁串行化；只有确认不存在运行中
的 updater 后才可人工移除崩溃遗留锁。应用镜像回滚也必须同时等待 API、
Rate Ingestor 与 Matcher 健康；任一不健康都使回滚失败，且不会自动执行
schema down。V28 回滚脚本还会在打标签或停止当前服务前，以无网络、只读、
drop-all-capabilities、non-root 探针确认目标镜像含可执行 `/app/matcher`；旧镜像
缺失该 binary 时明确拒绝，并保持当前 runtime 不变。

### 12.2 回滚

- 应用回滚到上一固定 digest；
- 只在旧版与当前 expand schema 兼容时执行；
- destructive down migration 默认禁止自动运行；
- `000028` down 前先停止 Matcher，并只允许从完全未产生 V28 settlement evidence
  的边界退出；任何 `match_contract_version=1` Allocation、
  `match_status=ALLOCATED` Transaction、V28 Invoice History 或 Outbox evidence
  都会使 down fail closed，不能删除匹配/付款证据伪造 V27 兼容；
- `000027` down 只允许从未配置或使用的 dual-source discovery 边界；先停止
  Watcher。任何 cohort/cursor、paired lease、dual batch、block/event witness、
  source-neutral decision、conflict witness、v27 transaction provenance 或
  probe evidence 都使 down fail closed，不能删除链证据来伪造兼容；
- `000026` down 只允许从未配置或使用的 shadow discovery 边界；先停止
  Watcher。任何 cursor、discovery batch 或带 v26 provenance 的 transaction
  都使 down fail closed，不能删除链证据来伪造兼容；
- `000025` down 只允许用于完全未使用的 finality 边界：先停止所有
  purpose-specific Finality Attestor，再由迁移持排他锁检查；任何
  Provider Group/Provider/Endpoint/Policy/principal/probe/Attestation/
  Decision/evidence，或已带 `SATISFIED/CONFIRMED` finality 事实的
  transaction/allocation 都会使其 fail closed，绝不为降级删除安全/资金证据；
- `000024` down 前停止所有 Rate Ingestor，但保留 cluster-scoped
  `w2cpay_rate_ingestor` capability 与唯一安全 login mapping；down 只撤销
  database-local function/table/ACL，并在存在任何 Provider/Endpoint/Pair/runtime
  或 REGISTERED_PROVIDER evidence 时拒绝，不删除资金定价证据；仅当不存在
  v24 配置/运行态/证据且本次 up 写入的 LEGACY 撤销 marker、status、时间均未
  漂移时，才恢复相应 LEGACY 行和 pre-v24 Source/`observed_at` 唯一约束；
- v23/v22 down 只作为隔离空库兼容测试；一旦存在报价或支付证据就应 fail
  closed，不能作为生产回滚。历史 v21→v20→v21 仅是下层安全回归。
  `000021` down 会撤销商户
  credential lookup、Nonce consume 和 Worker purge，保留 Nonce 行、规范约束
  与 runtime 直接 DML 拒绝，也不恢复 API Secret 读取。随后 `000020` down 会禁用 API Key
  create/revoke action、撤销其 wrapper/startup preflight，并使对应活跃
  grant/pending challenge 终态化；它保留 API Key rows、加密材料、约束、
  receipt/snapshot/Audit 和 issuance 证据，且不恢复直接 DML/Secret 读取。
  `000019` down 会继续禁用四个
  configuration/activation action、撤销其函数，并使对应活跃 grant/pending
  challenge 终态化；它保留 resource version、不可变响应快照、action 行、
  Audit/幂等证据以及安全的 create-v2 能力，不把降级伪装成证据删除；
- 执行 `000021` down 前必须停止 Admin/API 流量和所有 Worker 副本，防止
  scheduler 与函数删除竞态；执行 `000020` 或 `000019` down 前也必须停止
  Admin/API 流量。到达 v18 后继续 down 穿过
  `000018`、`000016` 或更早边界均未经支持；不得因为旧 down 文件存在、当前
  provisioner 能识别旧边界，或可以使用 `CASCADE`/临时删除外键，就把深度降级
  视为已批准路径；
- 深度降级必须先完成独立评审的证据归档，并以专用 retirement migration
  保留或显式转换 receipt/Audit 证据链，再针对目标版本完成空库迁移、恢复与
  安全套件演练；旧 down 文件的存在不代表该降级路径已获支持；
- `000015` down 会移除 credential-version Session 绑定、refresh trigger 和
  API-only access validator；必须在 API/Auth 停流并 deprovision LOGIN 后才可
  进入隔离评审，不能作为在线应用回滚；
- `000014` 的永久 enrollment marker 非空时 down 会拒绝执行；即使 marker 为空，
  移除该边界也必须在隔离、显式评审的维护窗中完成；
- `000013` down 前必须停止 API/Auth/管理员登录并 deprovision LOGIN；该 down
  会使未完成登录和所有活跃 Session/token 失效，删除 hash-only logout
  boundary，并恢复 v12 caller-scoped logout 原语；
- `000012` down 同样必须保持停流；该 down
  会使未完成登录和所有活跃 Session/token 失效，并恢复 v11 caller-scoped
  refresh 原语；
- 当前通用 provisioner 支持 v11–v28 的 runtime graph，包括专用
  Auth/Rate Ingestor/Matcher role，但不创建 purpose-specific Finality Attestor LOGIN；正常部署
  必须保持当前 release 要求的 clean schema。Finality Attestor 专用身份预配
SQL 支持 exact clean-v25/clean-v26/clean-v27/clean-v28，且仍必须显式运行对应版本的 destructive
  SQL026 回归；它不会自动证明 A/B 独立性。所有低版本回环都只是隔离安全回归。v20 以下不是可从当前版本直接执行的正式
  降级路径，必须先经过上述证据 retirement 流程并保持停流、隔离和显式评审；
  低于 `000011` 的 schema 必须使用对应旧版 provisioner；
- 如 schema 不兼容，从新实例恢复备份/PITR，并执行明确切换；
- 回滚期间 Watcher 保持单 leader，避免两个版本同时推进同一 cursor；
- 每次更新/回滚写审计和部署日志。

## 13. 单机 Compose 的边界

V1 Compose 存在宿主机、磁盘、机房和公网出口单点故障。它适合首版私有部署，但不能宣称高可用。

扩展路径：

1. 外置托管/主备 PostgreSQL；
2. Redis Sentinel；
3. 多 API 副本；
4. Watcher leader lease；
5. 多 Worker；
6. 对象存储/WAL 异地；
7. 两节点 Nginx/负载均衡；
8. 自建 TRON 基础设施作为独立集群，不塞入业务 Compose。

无论是否高可用，支付正确性规则不变：不知道就等待/告警，不能把依赖故障当作付款成功。
