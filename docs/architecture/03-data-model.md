# 数据库 ER 图与核心数据表设计

## 1. 建模原则

1. PostgreSQL 是支付事实的唯一权威来源。
2. 内部主键使用应用生成的 UUIDv7；外部只暴露带前缀 ULID。
3. 订单计价币种与链上收款资产分离，不使用 `fiat_*` 把模型锁死。
4. 链上金额以原子单位整数为事实值，Decimal 字段用于报价、展示和报表。
5. 账单状态、交易确认状态、资金结果是三个不同维度。
6. Secret 保存 AEAD 密文；数据库之外的主密钥决定是否可解密。
7. 关键并发不变量由数据库唯一/排斥约束兜底。
8. 所有状态历史、Outbox、Delivery Attempt 和审计记录只追加，不覆盖历史。
9. `jsonb` 只承载有边界的扩展数据，不能代替应建立约束的核心字段。
10. 所有时间存 UTC `timestamptz`；Merchant 时区只用于展示和业务日分组。

## 2. 数据类型约定

| 语义 | PostgreSQL | Go | API |
|---|---|---|---|
| 内部 ID | `uuid` | UUID | 不公开 |
| 公共 ID | `varchar(40)` | string | `pi_`、`inv_`、`evt_`、`dlv_` |
| 时间 | `timestamptz` | `time.Time` | RFC 3339 UTC |
| 计价/展示金额 | 
umeric(38,18)` | Decimal | 普通十进制字符串 |
| 链上原子金额 | 
umeric(78,0)` | `big.Int` | 必要时十进制整数字符串 |
| 区块高度 | `bigint` | uint64（边界检查后） | 字符串或安全整数 |
| IP | `inet` / `cidr` | 
etip.Addr/Prefix` | 字符串 |
| 扩展数据 | `jsonb` | typed struct/map | JSON object，最大 16 KiB |
| Secret 密文 | `bytea` | `[]byte` | 不返回 |

金额输入禁止 JSON number、科学计数法、正号、负数、NaN、Infinity 和超过币种精度的静默截断。服务端只接受如 `"129.99"` 的规范字符串。

TRON 地址同时保存：

- 展示值：Base58Check；
- 比较值：校验并规范化后的 21-byte 地址；
- EVM-style event topic 解码后补 `0x41` 前缀再规范化；
- 所有唯一约束和匹配使用规范值，不使用大小写或字符串表现做判断。

## 3. ER 图

### 3.1 身份、商户和配置

```mermaid
erDiagram
    USERS ||--o{ USER_ROLE_BINDINGS : has
    ROLES ||--o{ USER_ROLE_BINDINGS : assigned
    ROLES ||--o{ ROLE_PERMISSIONS : grants
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : contains
    USERS ||--o{ AUTH_SESSIONS : owns
    AUTH_SESSIONS ||--o{ AUTH_REFRESH_TOKENS : rotates
    USERS ||--o{ USER_MFA_METHODS : enrolls
    USERS ||--o{ MFA_USED_TIMESTEPS : consumes
    USERS ||--o{ MFA_CHALLENGES : verifies
    AUTH_SESSIONS ||--o{ ADMIN_STEP_UP_GRANTS : authorizes
    MFA_CHALLENGES ||--o| ADMIN_STEP_UP_GRANTS : completes
    USERS ||--o| INITIAL_ADMIN_MFA_ENROLLMENTS : anchors
    USER_MFA_METHODS ||--o| INITIAL_ADMIN_MFA_ENROLLMENTS : closes

    MERCHANTS ||--o{ STORES : owns
    MERCHANTS ||--o{ USER_ROLE_BINDINGS : scopes
    STORES ||--o{ API_KEYS : authenticates
    STORES ||--o{ WEBHOOK_ENDPOINTS : registers
    STORES ||--o{ STORE_ALLOWED_ORIGINS : allows
    STORES ||--o{ STORE_IP_RULES : restricts

    MERCHANTS ||--o{ WALLETS : owns
    WALLETS ||--o{ STORE_WALLETS : authorized
    STORES ||--o{ STORE_WALLETS : uses
    CHAIN_ASSETS ||--o{ WALLETS : receives
    WALLETS ||--o{ WALLET_VERIFICATION_CHALLENGES : proves
    WALLETS ||--o{ WALLET_COMPLIANCE_CHECKS : checks
    CURRENCIES ||--o{ CHAIN_ASSETS : represents

    USERS {
        uuid id PK
        varchar username UK
        varchar email UK
        text password_hash
        varchar status
        boolean two_factor_enabled
        timestamptz last_login_at
    }
    ADMIN_STEP_UP_GRANTS {
        uuid id PK
        uuid challenge_id FK
        uuid user_id FK
        uuid session_id FK
        bytea proof_token_hash UK
        bytea request_hash
        varchar status
        timestamptz expires_at
    }
    MERCHANTS {
        uuid id PK
        varchar merchant_no UK
        varchar name
        varchar status
        varchar timezone
        uuid default_pricing_currency_id FK
    }
    STORES {
        uuid id PK
        uuid merchant_id FK
        varchar store_no
        varchar name
        varchar status
        varchar domain
        jsonb checkout_settings
    }
    API_KEYS {
        uuid id PK
        uuid store_id FK
        varchar key_id UK
        bytea secret_ciphertext
        varchar status
        timestamptz expires_at
    }
    WALLETS {
        uuid id PK
        uuid merchant_id FK
        uuid chain_asset_id FK
        bytea address_canonical UK
        varchar status
        varchar health_status
        varchar ownership_status
        varchar compliance_status
        integer current_pending_count
    }
```

### 3.2 计价、账单、链交易和投递

```mermaid
erDiagram
    CURRENCIES ||--o{ PAYMENT_INTENTS : prices
    EXCHANGE_RATE_PAIRS ||--o{ EXCHANGE_RATE_QUOTES : constrains
    RATE_PROVIDERS ||--o{ RATE_PROVIDER_ENDPOINTS : exposes
    RATE_PROVIDERS ||--o{ RATE_PROVIDER_PAIR_CONFIGS : supplies
    RATE_PROVIDER_ENDPOINTS ||--o{ RATE_PROVIDER_PAIR_CONFIGS : selected_by
    EXCHANGE_RATE_PAIRS ||--o{ RATE_PROVIDER_PAIR_CONFIGS : polls
    RATE_PROVIDER_PAIR_CONFIGS ||--|| RATE_PROVIDER_RUNTIME_STATES : leased_as
    RATE_PROVIDER_PAIR_CONFIGS ||--o{ EXCHANGE_RATE_OBSERVATIONS : produces
    PAYMENT_INTENTS ||--o{ INVOICES : attempts
    EXCHANGE_RATE_QUOTES ||--o| INVOICES : consumed_by
    CHAIN_ASSETS ||--o{ INVOICES : denominates
    WALLETS ||--o{ INVOICES : receives
    INVOICES ||--|| INVOICE_AMOUNT_RESERVATIONS : reserves
    INVOICES ||--o{ INVOICE_STATUS_HISTORY : changes

    CHAIN_ASSETS ||--o{ BLOCKCHAIN_TRANSACTIONS : emits
    BLOCKCHAIN_TRANSACTIONS ||--o| PAYMENT_ALLOCATIONS : allocated
    INVOICES ||--o{ PAYMENT_ALLOCATIONS : receives
    INVOICE_AMOUNT_RESERVATIONS ||--o| PAYMENT_ALLOCATIONS : proves_exact
    CHAIN_DUAL_DISCOVERY_BATCHES ||--o{ PAYMENT_ALLOCATIONS : proves_discovery
    CHAIN_FINALITY_DECISIONS ||--o{ PAYMENT_ALLOCATIONS : proves_finality
    WALLET_COMPLIANCE_CHECKS ||--o{ PAYMENT_ALLOCATIONS : proves_compliance
    INVOICES ||--o{ MANUAL_REVIEW_CASES : reviews

    INVOICES ||--o{ WEBHOOK_EVENTS : emits
    WEBHOOK_EVENTS ||--o{ WEBHOOK_DELIVERIES : delivers
    WEBHOOK_ENDPOINTS ||--o{ WEBHOOK_DELIVERIES : targets
    WEBHOOK_DELIVERIES ||--o{ WEBHOOK_DELIVERY_ATTEMPTS : attempts
    OUTBOX_EVENTS }o--|| WEBHOOK_EVENTS : dispatches

    CHAIN_PROVIDER_GROUPS ||--o{ CHAIN_PROVIDERS : contains
    CHAIN_PROVIDERS ||--o{ CHAIN_PROVIDER_HEALTH : reports
    BLOCKCHAIN_TRANSACTIONS ||--o{ CHAIN_FINALITY_ATTESTATIONS : attested
    BLOCKCHAIN_TRANSACTIONS ||--o| CHAIN_FINALITY_DECISIONS : finalizes
    CHAIN_FINALITY_DECISIONS ||--o{ CHAIN_FINALITY_DECISION_EVIDENCE : cites
    CHAIN_PROVIDERS ||--o{ CHAIN_FINALITY_ATTESTATIONS : proves
    CHAIN_ASSETS ||--o{ CHAIN_SCAN_CURSORS : scans
    CHAIN_SCAN_CURSORS ||--o{ CHAIN_DISCOVERY_BATCHES : commits
    CHAIN_PROVIDER_GROUPS ||--o{ CHAIN_DISCOVERY_BATCHES : sourced_by
    CHAIN_PROVIDERS ||--o{ CHAIN_DISCOVERY_BATCHES : fetched_by

    PAYMENT_INTENTS {
        uuid id PK
        varchar payment_id UK
        uuid store_id FK
        uuid pricing_currency_id FK
        numeric pricing_amount
        varchar external_order_id
        uuid current_invoice_id FK
        integer invoice_attempt_count
        char request_fingerprint
    }
    INVOICES {
        uuid id PK
        varchar invoice_no UK
        uuid payment_intent_id FK
        uuid wallet_id FK
        uuid chain_asset_id FK
        integer attempt_no
        numeric expected_amount_atomic
        numeric received_amount_atomic
        numeric confirmed_amount_atomic
        varchar status
        varchar funding_outcome
        bigint invoice_version
        timestamptz expires_at
    }
    BLOCKCHAIN_TRANSACTIONS {
        uuid id PK
        varchar network
        varchar txid
        integer event_index
        bigint block_number
        numeric amount_atomic
        varchar confirmation_status
        varchar finality_status
        varchar match_status
    }
    PAYMENT_ALLOCATIONS {
        uuid id PK
        uuid invoice_id FK
        uuid blockchain_transaction_id FK
        uuid reservation_id FK
        uuid finality_decision_id FK
        uuid discovery_batch_id FK
        uuid wallet_compliance_check_id FK
        numeric allocated_amount_atomic
        varchar match_method
        varchar status
        smallint match_contract_version
        bytea match_evidence_sha256
        timestamptz confirmed_at
    }
    WEBHOOK_EVENTS {
        uuid id PK
        varchar event_id UK
        uuid invoice_id FK
        bigint invoice_version
        varchar event_type
        bytea payload_bytes
    }
```

## 4. 身份与权限

### 4.1 `users`

| 字段 | 类型 | 规则 |
|---|---|---|
| `id` | uuid | PK，UUIDv7 |
| `username` | citext | 唯一，规范化长度 3–64 |
| `email` | citext | 唯一 |
| `password_hash` | text | Argon2id PHC 格式 |
| `role` | varchar(32) | 可空的平台粗粒度角色；最终权限以绑定表为准 |
| `status` | varchar(20) | `ACTIVE/LOCKED/DISABLED` |
| `two_factor_enabled` | boolean | 与有效 MFA method 一致 |
| `failed_login_count` | integer | 非负 |
| `locked_until` | timestamptz | 可空 |
| `last_login_ip` | inet | 可空 |
| `last_login_at` | timestamptz | 可空 |
| `created_at/updated_at` | timestamptz | 必填 |

补充表：

- `user_mfa_methods`：TOTP secret 密文、key version、验证时间、状态；
- `initial_admin_mfa_enrollments`：不可变 singleton，永久记录初始管理员 TOTP
  enrollment 已关闭；仅 bootstrap-only 离线激活或迁移回填可创建；
- `user_recovery_codes`：目标模型为每个恢复码独立强哈希和使用时间；当前尚未
  迁移或实现，不能作为初始管理员 TOTP 的恢复手段；
- `auth_sessions`：用户、session family、设备/IP 摘要、MFA 满足时间、创建时
  由数据库写入且不可由调用方伪造的 `credential_version` 快照，以及
  `ACTIVE/COMPROMISED/REVOKED/EXPIRED`；旧凭据版本的 Session 不得通过 access
  校验或签发新 refresh token；
- `auth_refresh_tokens`：只保存 token hash，记录 family/parent/replacement、`ACTIVE/USED/REVOKED/EXPIRED`；已使用 token 重放时撤销整个 family；
- `mfa_challenges`：绑定 user/session/purpose/action/resource/request hash，
  单次消费、过期和尝试上限；`ADMIN_LOGIN` 的 PENDING 行必须同时持有 32-byte 非零
  `preauth_token_hash/client_binding_hash`，两列分别全局唯一，客户端不可见
  challenge UUID；`ADMIN_STEP_UP` 还持有独立 challenge hash、browser binding
  hash、来源 IP、最多 5 次尝试和最长 5 分钟有效期；
- `admin_step_up_grants`：仅保存 proof SHA-256，绑定 challenge、user、Session、
  来源 IP、browser binding、action、内部 resource UUID 和最终 request hash；
  `ACTIVE/CONSUMED`，最长 2 分钟且只能精确消费一次。runtime 无表读写权及消费
  函数执行权；`000018` 的 Merchant/Store create、`000019` 的完整配置
  替换/显式激活和 `000020` 的 API Key create/revoke owner 函数已把消费与目标
  变更放在同一事务，未来其他高风险
  函数也必须如此；
- `mfa_used_timesteps(user_id, totp_time_step)`：数据库主键保证同一成功 TOTP 时间步跨节点只使用一次；
- `auth_security_events`：refresh reuse、MFA replay、rate limited 等追加式事件；
- `login_attempts`：账号/IP/结果/时间，设保留期限；
- `roles`、`permissions`、`role_permissions`；
- `user_role_bindings(user_id, role_id, merchant_id nullable)`。

`merchant_id IS NULL` 表示平台级角色；非空表示只在该 Merchant scope 内生效。Store 级限制可放在 binding 的 `scope` JSON 或后续独立绑定表，不在 handler 中硬编码。

当前 `000015`/`000016`/`000018`/`000019`/`000020` 数据库边界与受保护 Admin 请求不把 access token 中的角色视为
授权事实：API pool 先通过
窄 `auth.validate_admin_access_session(user_id, session_id)` 复核实时
Session/account/MFA/credential version，再从 `roles`、`permissions`、
`role_permissions` 与 `user_role_bindings` 解析本请求不可变的角色和 permission
快照。Auth pool 只承担 login、MFA completion、refresh、logout 和 Step-up
credential 窄操作，不具有该 access validator。普通
`GET /api/admin/v1/me` 仅要求认证；六个 Merchant/Store/API Key metadata GET
已对同一快照执行精确 Platform/Merchant permission 判断。Step-up challenge 也先用
API pool 解析公共 resource reference、内部 Merchant scope 和当前 permission，
Auth pool 只负责 challenge/grant 的窄函数。当前 Merchant/Store create-v2、
核心配置替换、activate 和 API Key create/revoke 窄函数会在真实业务事务消费
grant；其他 mutation 尚未开放。

## 5. Merchant、Store、API Key 和 Endpoint

### 5.1 `merchants`

| 字段 | 类型 | 规则 |
|---|---|---|
| `id` | uuid | PK |
| `merchant_no` | varchar(32) | 全局唯一、不可预测 |
| `name` | varchar(160) | 必填 |
| `status` | varchar(20) | `ACTIVE/SUSPENDED/DISABLED` |
| `timezone` | varchar(64) | 有效 IANA 名称 |
| `default_pricing_currency_id` | uuid | FK → currencies |
| `default_markup_bps` | integer | 有范围 CHECK |
| `version` | bigint | 从 1 开始的配置/生命周期 CAS |
| `created_at/updated_at` | timestamptz | 必填 |

原需求的 `default_currency` 改为 `default_pricing_currency_id`。不在 Merchant 行保存可复用的明文 `webhook_secret`；Webhook Secret 归属 Store Endpoint。
`000018` 的 Admin create-only 路径只接受已启用、`kind IN
('FIAT','CRYPTO')` 的 pricing currency，并把新 Merchant 固定创建为
`DISABLED`。它不接受 settlement network/asset；链上收款轨道由独立资产与支付
方法模型选择。
`000019` 将数据库默认状态也收紧为 `DISABLED`。核心配置 PUT 只允许
`DISABLED` 且 `version = expected_version`，成功后版本加一；activate 只允许
`DISABLED → ACTIVE`，Merchant activate 仅限 Platform。`ACTIVE` 不是支付就绪
证明。

### 5.2 `stores`

| 字段 | 类型 | 规则 |
|---|---|---|
| `id` | uuid | PK |
| `merchant_id` | uuid | FK |
| `store_no` | varchar(32) | `UNIQUE(merchant_id, store_no)` |
| `name` | varchar(160) | 品牌名称 |
| `domain` | varchar(253) | 规范化 hostname，不含 scheme/path |
| `status` | varchar(20) | `ACTIVE/SUSPENDED/DISABLED` |
| `default_webhook_endpoint_id` | uuid | 可空，必须属于本 Store |
| `success_url` | text | 必须匹配已验证 origin |
| `cancel_url` | text | 同上 |
| `logo_asset_id` | uuid | 使用平台托管资源 |
| `default_pricing_currency_id` | uuid | FK → currencies |
| `allowed_payment_asset_ids` | uuid[] | V1 仅官方 TRON USDT |
| `matching_mode` | varchar(24) | `SHARED_EXACT/EXCLUSIVE_ADDRESS` |
| `invoice_ttl_seconds` | integer | 有上下限 |
| `late_payment_window_seconds` | integer | 默认 86400 |
| `markup_bps` | integer | Store 加价 |
| `version` | bigint | 从 1 开始的配置/生命周期 CAS |
| `checkout_settings` | jsonb | 受 schema/大小限制 |
| `created_at/updated_at` | timestamptz | 必填 |

原需求中的 `callback_url` 由 `webhook_endpoints` 和 `default_webhook_endpoint_id` 取代；`allowed_ips` 和允许域名分别正规化到子表。
`000018` 的 Admin create-only 路径同样把新 Store 固定创建为 `DISABLED`，
只写入强类型 name/domain/pricing/matching/TTL/markup 字段；品牌 URL、
`checkout_settings` 和安全子表均不在该边界内。`000019` 的完整核心配置 PUT
继续只覆盖上述强类型字段且只允许 `DISABLED`；Store activate 还按
Merchant→Store 顺序锁行并要求父 Merchant 已 `ACTIVE`。

### 5.2.1 Admin command idempotency receipt 与响应快照

`infra.admin_command_idempotency` 是 Tenant/API Key Admin 写命令的哈希 receipt，
不是 Merchant API 的 PaymentIntent 幂等表。唯一键为
`(scope_type, scope_id, route_scope, idempotency_key_hash)`；数据库只保存
32-byte `idempotency_key_hash` 与 `request_fingerprint`，从不保存
`Idempotency-Key` 原文。状态只允许 `PROCESSING/COMPLETED`，完成时必须关联创建
资源、2xx response status 与完成时间；receipt 固定保留 30 天且约束不超过
31 天。首次 claim、Step-up 消费、实时授权、资源/Audit 创建和 receipt 完成位于
同一事务，因此失败回滚不会留下孤立 claim；相同 fingerprint 重放同一公开
结果，不同 fingerprint 冲突。配置/激活命令的 `route_scope` 包含目标
`merchant_no`，Store 还包含父 Merchant 与目标 `store_no`，不会把不同资源或
不同商户下同名 Store 合并到一个幂等空间。

`000019` 的 `infra.admin_command_response_snapshots` 与完成 receipt 一对一；
`000020` 将其 allow-list 扩展到 API Key metadata。该表保存无 Secret、字段
allow-list、最大 16 KiB 的公开 JSON。UPDATE/DELETE 被
触发器拒绝，API 没有表权限；只有完成回执、精确 action/resource Audit 和当前
资源公开形状完全一致时才可由触发器插入。create-v2 和四个配置/激活函数均从
该快照返回结果，因此后续行变化不会使旧请求重放漂移。down 保留 snapshot、
receipt、Audit、consumed grant 和 version 作为不可变证据。

### 5.3 Store 安全子表

`store_allowed_origins`

- `store_id`
- `scheme`（只允许 HTTPS）
- `host`
- `port`
- `status`
- `verified_at`
- `created_at`
- 唯一 `(store_id, scheme, host, port)`

`store_ip_rules`

- `store_id`
- `cidr`
- `action`（V1 只允许 ALLOW）
- `description`
- `created_at`

API Key 的有效来源 IP 是 Store 规则和 Key 规则的交集，不是并集。

### 5.4 `api_keys`

| 字段 | 类型 | 规则 |
|---|---|---|
| `id` | uuid | Go 生成 UUIDv7；PK；进入 v1 envelope AAD |
| `issuance_id` | uuid | Go 生成 UUIDv7；全局唯一；仅内部首次披露关联 |
| `merchant_id/store_id` | uuid | 复合归属校验 |
| `key_id` | varchar(48) | `w2c_pk_live_` + 20-byte Base32 小写无 padding；全局唯一 |
| `secret_envelope_version` | smallint | v20 固定 `1` |
| `secret_ciphertext` | bytea | 完整 Secret carrier 的 AES-256-GCM 密文；v1 精确 71 bytes |
| `secret_nonce` | bytea | 12-byte 随机 nonce；与 KEK version 组合唯一 |
| `secret_key_version` | integer | 外部 KEK 版本 |
| `secret_hash` | bytea | 完整 carrier SHA-256；全局唯一；不用于 HMAC 验签 |
| `secret_fingerprint` | varchar(16) | hash 前 8 bytes 的小写 hex |
| `permissions` | text[] | v20 精确 `["payment_intent.create"]` |
| `allowed_ips` | cidr[] | 最多 64 个规范 CIDR；Key 级限制 |
| `status` | varchar(20) | v20 仅 `ACTIVE/REVOKED`；过期由 `expires_at` 动态判断 |
| `expires_at/last_used_at/revoked_at` | timestamptz | 可空 |
| `version` | bigint | create 为 1；CAS revoke 后为 2 |
| `created_at/updated_at` | timestamptz | 必填；生命周期一致 |

Secret 使用 32-byte CSPRNG 创建，只显示一次。只允许轮换/撤销，不物理删除。单向 `secret_hash` 不能替代 `secret_ciphertext`，因为 HMAC 是对称验证。
`000020` 在 `000017` 的直接 DML/Secret projection denial 上增加 create-once
和 CAS revoke 窄函数。API runtime 仍只有 allow-listed metadata 列 SELECT；
Secret ciphertext、nonce、hash、envelope/KEK version 和 issuance ID 不进入
公开查询、Audit 或响应快照。新 Secret 使用独立外部 KEK keyring 的 active
version 加密，历史版本只用于解密；启动时窄函数只返回数据库实际引用的版本
集合，缺少版本即拒绝启动。

只有数据库返回 `CREATED`、非 replay，且 issuance/key ID/fingerprint/config
全部与本次内存尝试相符时才披露一次 `api_secret`。精确 replay 只返回原始
metadata 快照。v20 的凭据轮换是创建新行、切换调用方、CAS 吊销旧行；不允许
原地替换密文。v21 已实现商户 HMAC/Nonce 与 unknown-key dummy path；grace
version table 仍属于后续边界。两者都不能成为恢复整表 Secret 读取的理由。

### 5.5 `webhook_endpoints`

| 字段 | 类型 | 规则 |
|---|---|---|
| `id` | uuid | PK |
| `store_id` | uuid | FK |
| `endpoint_no` | varchar(40) | 公共引用 |
| `url_normalized` | text | 唯一于 Store，HTTPS |
| `host` | varchar(253) | IDNA 规范值 |
| `secret_ciphertext/nonce/key_version` | bytea/integer | 可恢复加密 |
| `secret_version` | integer | Webhook header/审计 |
| `status` | varchar(20) | `PENDING_VERIFY/ACTIVE/DISABLED` |
| `last_resolved_ips` | inet[] | 只作审计，发送时重解析 |
| `failure_count` | integer | 非负 |
| `validated_at/disabled_at` | timestamptz | 可空 |
| `created_at/updated_at` | timestamptz | 必填 |

`webhook_secret_versions` 是必需子表，保存 endpoint、secret_version、AEAD 密文/nonce/KEK version、状态、valid/grace/revoked 时间。Delivery 创建时固定实际 `secret_version`，所有重试沿用该版本；协议版本与 Secret 版本是不同概念。旧版本至少保留到所有 Delivery/人工重发窗口和相关备份生命周期结束，但 Receiver 只尝试 header 指定的当前或明确 grace 版本，不遍历全部历史密钥。

## 6. 多货币和链资产注册表

### 6.1 `currencies`

这张表统一订单计价货币和数字资产标识：

| 字段 | 类型 | 规则 |
|---|---|---|
| `id` | uuid | PK |
| `code` | varchar(20) | 唯一；如 USD、USDT、BTC |
| `kind` | varchar(12) | `FIAT/CRYPTO` |
| `name` | varchar(80) | 展示名 |
| `symbol` | varchar(16) | 展示用 |
| `display_decimals` | smallint | UI 默认精度 |
| `calculation_decimals` | smallint | 报价计算精度 |
| `status` | varchar(20) | `ACTIVE/DISABLED` |
| `metadata` | jsonb | 标准/发行方等非关键数据 |

代码不以 `kind=FIAT` 决定能否创建订单。任何启用币种只要存在当前收款资产的有效报价路径，就可作为 `pricing_currency`。

### 6.2 `chain_assets`

| 字段 | 类型 | 规则 |
|---|---|---|
| `id` | uuid | PK |
| `currency_id` | uuid | V1 指向 USDT |
| `network` | varchar(20) | `TRON` |
| `chain_id` | varchar(64) | Mainnet identity |
| `asset_code` | varchar(20) | `USDT` |
| `token_standard` | varchar(20) | `TRC20` |
| `contract_address` | varchar(64) | Base58 展示 |
| `contract_address_canonical` | bytea | 唯一比较 |
| `decimals` | smallint | V1 为 6 |
| `finality_policy` | varchar(24) | V1 `SOLIDIFIED` |
| `status` | varchar(20) | `ACTIVE/DISABLED` |
| `config_version` | integer | 资产定义版本 |
| `created_at/updated_at` | timestamptz | 必填 |

约束：

- `UNIQUE(network, chain_id, contract_address_canonical)`；
- `UNIQUE(network, chain_id, asset_code)`；
- V1 seed migration 只加入 Tether 官方 TRON Mainnet USDT；
- Merchant/Store 不能修改合约、decimals 或 finality。

### 6.3 `exchange_rate_pairs`

每个计价/收款组合的 Platform 安全边界：

- `pricing_currency_id/payment_chain_asset_id`，唯一组合；
- 固定方向 `PRICING_UNITS_PER_PAYMENT_UNIT`；
- `min_rate/max_rate`、`max_quote_age_seconds`；
- `min_source_count/max_source_deviation_bps/max_total_markup_bps`；
- `quote_commit_margin_seconds`；
- `status/config_version/updated_by/updated_at`。

普通 Pair 满足 `0 < min_rate < max_rate`；Identity Pair 只允许同资产且 `min_rate=max_rate=1`。来源、倒数、交叉价和人工固定价规范化方向后都必须通过绝对边界；超界拒绝而非 clamp。Merchant/Store 不得覆盖，Platform 修改要求 step-up、reason 和审计。

### 6.4 `rate_providers`、`rate_provider_endpoints` 与 Pair Config

v24 不再用一张含凭据密文的泛化 `exchange_rate_sources` 表。Source 的受信身份、
传输 Endpoint、Pair 采集策略和运行时租约分别建模：

#### `rate_providers`

| 字段 | 类型 | 规则 |
|---|---|---|
| `id/provider_code` | uuid/varchar(40) | PK；平台控制的稳定唯一 code |
| `display_name` | varchar(120) | 展示名 |
| `trust_domain` | varchar(120) | 平台登记的小写独立经济信任域；响应方不能覆盖 |
| `provider_type` | varchar(24) | `MARKET_API/MANUAL_FIXED` |
| `status/status_reason_code` | varchar | `ACTIVE/DISABLED/QUARANTINED`；非 ACTIVE 必须有 reason code |
| `config_version` | integer | 从 1 开始；每次配置变化必须 `+1` |
| `public_metadata` | jsonb | object、最大 8 KiB、递归禁敏感 key |
| `created_at/updated_at/status_changed_at` | timestamptz | 数据库时间 |

一个 Provider/Source 表示一个独立经济来源，不是一个 URL。多个 Provider 即使
URL 不同，只要共用同一上游或 `trust_domain`，也不能共同满足独立来源数。

#### `rate_provider_endpoints`

| 字段 | 类型 | 规则 |
|---|---|---|
| `id/provider_id/endpoint_code` | uuid/uuid/varchar | Provider 内 code 唯一 |
| `endpoint_kind` | varchar(24) | V1 仅 `HTTPS_JSON/INTERNAL_FIXED` |
| `host/port/base_path` | varchar/int/text | HTTPS 只允许规范 DNS host、`443`、绝对 path |
| `auth_scheme` | varchar(24) | `NONE/API_KEY_HEADER/BEARER_TOKEN/HMAC_SHA256` |
| `credential_secret_ref` | text | 外部 Secret Store 的不透明引用，不是 Secret material |
| `credential_fingerprint_sha256` | bytea | 有凭据时必填 32 bytes，用于变更关联 |
| `tls_spki_sha256` | bytea | 预留的 32-byte pin；当前 runtime 尚未执行 SPKI 校验，V1 强制为 `NULL`，非 `NULL` 配置 fail closed |
| `connect_timeout_ms/request_timeout_ms` | integer | 默认 `2000/3000`；范围 `100..10000` / 不小于 connect 且不大于 `30000` |
| `max_response_bytes/max_redirects` | integer/smallint | 默认 `65536/0`；范围 `1024..1048576`，V1 强制零跳转 |
| `status/status_reason_code/config_version` | varchar/varchar/integer | 版本化启停或隔离 |
| `public_metadata` | jsonb | object、最大 8 KiB、递归禁敏感 key |

Endpoint 表不保存 API key、Bearer token、HMAC secret 或 Authorization header。
`credential_secret_ref` 只允许专用 Rate Ingestor 的 claim 结果投影；普通 API、
Watcher、Worker、read-only 均不能读取该列。Backup 为完整归档保留读取但不
属于运行时消费方，备份必须加密和隔离。实际 Secret resolver 和
需认证的 HTTP adapter 当前尚未实现。现有 Coinbase/Kraken adapter 只调用
固定的公开 endpoint，不接受 credential；Manual Fixed 不发 HTTP。当前
`Claim.ValidateV1` 只接受 `auth_scheme=NONE`、空 Secret reference/fingerprint；
任何 credential-bearing claim 均 fail closed。`tls_spki_sha256` 也只是预留列，
在 pin verifier 落地前该列必须为 `NULL`，非 `NULL` 配置 fail closed。

#### `rate_provider_pair_configs`

| 字段 | 类型 | 规则 |
|---|---|---|
| `provider_id/provider_endpoint_id/rate_pair_id` | uuid | 绑定受信 Source、选定 Endpoint 和 Pair |
| `provider_config_version/endpoint_config_version/rate_pair_config_version` | integer | 创建时引用的精确依赖版本 |
| `source_name` | varchar(80) | Pair 内唯一、规范大写名称 |
| `poll_interval_seconds` | integer | `5..86400` |
| `max_observation_age_seconds` | integer | `1..86400` 且不小于 poll interval |
| `max_future_skew_seconds` | integer | `0..300` |
| `max_validity_seconds` | integer | `1..86400` |
| `failure_threshold` | smallint | `1..20` |
| `base_backoff_seconds/max_backoff_seconds` | integer | 有界指数退避 |
| `fixed_rate` | numeric(38,18) | 仅受控固定价语义使用；严格正数 |
| `status/status_reason_code/config_version` | varchar/varchar/integer | 版本化策略状态 |
| `public_metadata` | jsonb | object、最大 8 KiB、递归禁敏感 key |

v24 持久化模型对同一 `provider_id + rate_pair_id` 只允许一条 Pair Config，因此
当前数据库驱动配置选择一个 Endpoint。Go 的 provider-neutral Registry 已有
“同一 Source 多 Backend 按优先级故障切换且只算一票”的 primitive，但有序
Endpoint 集合的持久化/管理及 composition 映射尚未接通。当前 scheduler 每次
claim 只使用 Pair Config 选定的单一 Endpoint；如要承诺同源 Endpoint 自动
故障切换，上线前必须补齐该映射，不能
通过复制 Provider 行来绕过该缺口或膨胀来源数。

### 6.5 `rate_provider_runtime_states` 与 `exchange_rate_observations`

`rate_provider_runtime_states` 每个 Pair Config 一行，保存
`source_status`、连续失败数、`next_poll_at`、`lease_owner`、
`lease_generation`、`lease_expires_at`、最近成功/失败/observation 时间、
受限错误码、HTTP 状态和 latency。claim 使用 `FOR UPDATE SKIP LOCKED`，
lease 为 `5..300` 秒、单次领取 `1..100`；新 owner 取得更高 generation，旧
owner 的 ingest/complete 必须失败。成功清零失败状态；失败按配置退避/熔断；
`CIRCUIT_OPEN` 自动撤销该配置的 ACTIVE observations。

`exchange_rate_observations` 是追加式行情证据。v24 在原有
Pair/source/trust-domain/kind/rate/observed/valid/evidence 字段上增加：

| 字段 | 说明 |
|---|---|
| `ingestion_origin` | `REGISTERED_PROVIDER` 或仅供审计的 `LEGACY` |
| `provider_id/provider_config_version` | 已登记 Provider 与精确版本 |
| `provider_endpoint_id/endpoint_config_version` | 已登记 Endpoint 与精确版本 |
| `provider_pair_config_id/provider_pair_config_version` | 被 claim 的 Pair Config 与版本 |
| `external_observation_id_sha256` | 应用层 v2 observation key 的数据库端 SHA-256；key 绑定 Pair Scope key/config、Pair、Source 与 Provider event ID |
| `ingestion_fingerprint_sha256` | rate、观察/有效时间、evidence 和精确配置 provenance 等规范内容的数据库端 SHA-256 |
| `received_at` | 数据库接收时间 |
| `legacy_migration_revoked_at` | v24 对旧证据的 fail-closed 撤销时间 |

ingest 函数根据租约与已登记配置派生 `source_name`、`trust_domain`、kind 和
版本；调用方不能传入受信身份。它校验数据库时间下的 future skew、最大 age、
validity、quote margin、18 位 Decimal，以及 V1 TRON Mainnet 官方 USDT 六位
结算边界，并由服务端规范化 evidence、计算摘要。Coinbase/Kraken 以 Provider
`trade_id` 作为 `ExternalEventID`；Kraken cursor 只校验、不进入 evidence。
Manual Fixed 以 Pair Scope config version + collector timestamp 形成 event ID。
应用 v2 key 将 Pair Scope opaque key/config version、payment/pricing Pair、
Source 和 event ID 绑定；rate、`observed_at`、`valid_until`、trust/kind 与
evidence digest 属于内容 fingerprint。相同
`provider_pair_config_id + external_observation_id_sha256` 且内容完全相同，
只有原 observation 仍 ACTIVE 才返回 `REPLAYED`；原行已 REVOKED 时返回
`INELIGIBLE`，不得复活。身份相同而 fingerprint 不同是 `CONFLICT`，不得覆盖
原行。同一 `observed_at` 的不同 event ID 是不同 observation，可以并存。
`000024` up 因此移除旧的 Pair/config/Source/`observed_at` 唯一约束，改用
Pair Config + event-key digest 唯一；down 只有在没有 v24 配置、runtime 或
REGISTERED_PROVIDER evidence，且 LEGACY 撤销 marker 未漂移时才恢复旧约束。
Provider、Endpoint 或 Pair Config 更新必须严格 `config_version + 1`，
同时清 lease 并撤销旧 ACTIVE evidence；Rate Pair 的 status/version/安全字段
变化也会撤证并把 runtime 标为 `STALE_CONFIG`。升级前的 LEGACY ACTIVE
observation 自动变为 REVOKED。

### 6.6 `exchange_rate_quotes`

每张 Invoice 引用不可变报价快照：

| 字段 | 类型 | 说明 |
|---|---|---|
| `id/quote_no` | uuid/varchar | 内部/公共追踪号 |
| `pricing_currency_id` | uuid | 订单计价币种 |
| `rate_pair_id/pair_config_version` | uuid/bigint | Pair 与配置版本快照 |
| `payment_chain_asset_id` | uuid | 实际收款资产 |
| `rate` | numeric(38,18) | `pricing units per 1 payment asset` |
| `source_id/source_name` | uuid/text | 来源快照 |
| `source_rates` | jsonb | 多来源证据，受限大小 |
| `min_rate_snapshot/max_rate_snapshot` | numeric(38,18) | 绝对边界快照 |
| `source_observed_at/source_valid_until` | timestamptz | 原始行情新鲜度 |
| `platform_markup_bps` | integer | 平台加价 |
| `merchant_markup_bps` | integer | Merchant 加价 |
| `store_markup_bps` | integer | Store 加价 |
| `rounding_mode` | varchar | 默认 `CEILING` |
| `quoted_pricing_amount` | numeric(38,18) | 输入金额 |
| `calculated_payment_amount` | numeric(38,18) | 未加尾数结果 |
| `expires_at/created_at/consumed_at` | timestamptz | `expires_at` 只限制创建时消费；成功消费后一对一锁定 |

同币种 USDT → USDT 使用 rate `1`，source_name=`IDENTITY`，仍保存完整快照。

`exchange_rates` 可作为原始行情缓存/历史表，但不能在 Invoice 查询时动态重算历史账单。Quote 通过 `UNIQUE(invoice_id)` 或 Invoice 侧唯一 FK 一次性消费；提交必须满足数据库时间严格小于 `expires_at` 且覆盖 commit margin。消费后 quote 过期不改变 Invoice，reissue 创建新 quote。

## 7. 钱包

### 7.1 `wallets`

| 字段 | 类型 | 规则 |
|---|---|---|
| `id` | uuid | PK |
| `merchant_id` | uuid | FK |
| `chain_asset_id` | uuid | FK |
| `network/asset/address` | varchar | 人类可读快照 |
| `address_canonical` | bytea | `UNIQUE(chain_asset_id, address_canonical)` |
| `label` | varchar(120) | 可空 |
| `priority` | integer | 默认 0 |
| `status` | varchar(20) | `ACTIVE/PAUSED/QUARANTINED/DISABLED` |
| `health_status` | varchar(20) | `UNKNOWN/HEALTHY/DEGRADED/UNHEALTHY` |
| `ownership_status` | varchar(20) | `PENDING/VERIFIED/EXEMPTED/FAILED` |
| `ownership_verified_at/method` | timestamptz/varchar | 签名验证或受控例外 |
| `compliance_status` | varchar(20) | `CLEAR/BLACKLISTED/UNKNOWN` |
| `compliance_checked_at/valid_until` | timestamptz | blacklist 新鲜度 |
| `quarantined_at/quarantine_reason` | timestamptz/text | 隔离证据 |
| `daily_limit` | numeric(38,18) | 可空 |
| `minimum_amount/maximum_amount` | numeric(38,18) | 可空 |
| `max_pending_count` | integer | 容量 |
| `current_pending_count` | integer | 可修复缓存 |
| `assignment_sequence/version` | bigint | 并发/轮询 |
| `last_assigned_at/health_checked_at` | timestamptz | 可空 |
| `disabled_reason` | text | 可空 |
| `created_at/updated_at` | timestamptz | 必填 |

同一链资产地址全平台唯一，防止跨 Merchant 重复注册造成归属混乱。

`store_wallets(store_id, wallet_id, status)` 显式授权 Store 使用 Merchant 钱包。缺少授权时禁止分配。

### 7.2 `wallet_daily_counters`

- `wallet_id`
- `business_date`
- `timezone_snapshot`
- `reserved_amount`
- `confirmed_received_amount`
- `invoice_count`
- `updated_at`
- 唯一 `(wallet_id, business_date)`

日限额定义为 `confirmed_received + 当前有效 reserved + 本次基础金额`。它只能阻止系统继续分配，不能阻止外部直接转账。定期 reconciliation 从 Invoice/Allocation 重算并告警差异。

### 7.3 钱包验证与合规证据

`wallet_verification_challenges` 保存 wallet、域隔离 message hash、nonce hash、method、expiry、attempt/status、验证签名或链事件摘要；challenge 一次性消费。无法签名的交易所/托管地址只能产生 `EXEMPTED`，要求 step-up、双人审批、reason 和 Audit，不能伪装成 VERIFIED。

`wallet_compliance_checks` 是追加式证据：wallet、chain asset、`TETHER_BLACKLIST`、`CLEAR/BLACKLISTED/UNKNOWN`、provider/trust-domain、block ref、evidence hash、checked/valid-until/error。分配事务重新校验钱包当前快照与未过期 CLEAR；后台页面显示它不是完整 AML/制裁筛查。

`wallet_incidents` 记录 blacklist、Provider conflict、控制权争议和资金可用性影响。Wallet 变为 BLACKLISTED 时停止新分配并处理开放 Invoice；已 PAID Invoice 不反向改写支付事实。

## 8. Payment Intent 与 Invoice

### 8.1 为什么拆分

`payment_intents` 表示 Store 的稳定外部订单支付意图；`invoices` 表示一次具体的链、资产、地址、报价和到期 attempt。V1 从一开始就是 1:N：首次创建 attempt 1，显式 reissue 创建后续 attempt；普通重复创建绝不隐式重开。

### 8.2 `payment_intents`

| 字段 | 类型 | 规则 |
|---|---|---|
| `id` | uuid | PK |
| `payment_id` | varchar(40) | `pi_` ULID，全局唯一 |
| `merchant_id/store_id` | uuid | 复合归属 |
| `external_order_id` | varchar(128) | `UNIQUE(store_id, external_order_id)` |
| `pricing_currency_id` | uuid | FK → currencies，可为 FIAT 或 CRYPTO |
| `pricing_currency_code` | varchar(20) | 不可变快照 |
| `pricing_amount` | numeric(38,18) | `> 0` |
| `description` | varchar(500) | 可空、输出编码 |
| `webhook_endpoint_id` | uuid | 可空，必须属于 Store |
| `return_url` | text | 可空，已验证 origin |
| `metadata` | jsonb | object，最大 16 KiB |
| `current_invoice_id` | uuid | 当前 attempt，FK；延迟建立以避免循环插入 |
| `invoice_attempt_count` | integer | 非负、单调递增，Store 上限 |
| `request_fingerprint` | char(64) | 规范化命令 SHA-256 |
| `created_at/updated_at` | timestamptz | 必填 |

### 8.3 `invoices`

| 字段 | 类型 | 规则 |
|---|---|---|
| `id` | uuid | PK |
| `invoice_no` | varchar(40) | `inv_` ULID，全局唯一 |
| `payment_intent_id` | uuid | FK，允许多个 attempt |
| `attempt_no` | integer | 从 1 开始；`UNIQUE(payment_intent_id, attempt_no)` |
| `supersedes_invoice_id` | uuid | 可空，指向前一 EXPIRED/CANCELLED attempt |
| `reissue_reason` | text | attempt > 1 必填 |
| `merchant_id/store_id` | uuid | 查询隔离和一致性 |
| `wallet_id/chain_asset_id` | uuid | FK |
| `network/asset/token_contract` | varchar | 创建时资产快照 |
| `asset_decimals` | smallint | V1 6 |
| `base_payment_amount` | numeric(38,18) | 不含唯一尾数 |
| `expected_payment_amount` | numeric(38,18) | 页面应付 |
| `received_payment_amount` | numeric(38,18) | canonical allocation 总和 |
| `confirmed_payment_amount` | numeric(38,18) | finalized allocation 总和 |
| `base_amount_atomic` | numeric(78,0) | 精确整数 |
| `expected_amount_atomic` | numeric(78,0) | 精确整数 |
| `received_amount_atomic` | numeric(78,0) | 非负 |
| `confirmed_amount_atomic` | numeric(78,0) | `<= received` |
| `payment_address` | varchar(64) | Checkout 快照 |
| `payment_address_canonical` | bytea | 匹配 |
| `exchange_rate_quote_id` | uuid | 不可变且一对一消费的 UNIQUE FK |
| `exchange_rate/rate_source` | numeric/text | 便于审计的快照 |
| `quote_valid_until_at_creation` | timestamptz | 仅审计创建时有效截止；不得驱动账单重价/过期 |
| `status` | varchar(24) | 公共十状态 |
| `funding_outcome` | varchar(16) | `NONE/PARTIAL/EXACT/OVERPAID` |
| `review_required` | boolean | 默认 false |
| `invoice_version` | bigint | 乐观并发/Webhook 排序 |
| `checkout_token_hash` | bytea | 唯一查找 |
| `checkout_token_ciphertext` | bytea | 仅授权重取/幂等响应，AEAD |
| `checkout_token_key_version` | integer | 包装密钥版本 |
| `client_ip` | inet | 最小保留 |
| `metadata_snapshot` | jsonb | 受限；Checkout 不返回 |
| `created_at/detected_at/paid_at` | timestamptz | 可空规则 |
| `expires_at/expired_at/cancelled_at` | timestamptz | 状态规则 |
| `matching_until/reuse_after` | timestamptz | 迟到隔离 |
| `updated_at` | timestamptz | 必填 |

核心 CHECK：

```text
base/expected > 0
received/confirmed >= 0
confirmed <= received
expires_at > created_at
matching_until >= expires_at
reuse_after >= matching_until
invoice_version >= 1
status IN (PENDING, DETECTED, PARTIAL, CONFIRMING, PAID, OVERPAID, EXPIRED, CANCELLED, MANUAL_REVIEW, REFUNDED)
```

`exchange_rate/rate_source/quote_valid_until_at_creation` 若为查询性能保留，必须与 Quote 在同一 INSERT 从同一 QuoteCandidate 生成并由 trigger 禁止后续单独更新；Quote FK 是唯一价格事实，出现漂移即回滚。

公共查询索引：

```text
(store_id, created_at DESC)
(store_id, status, created_at DESC)
(wallet_id, status, expires_at)
(payment_address_canonical, chain_asset_id, created_at, matching_until)
(status, expires_at)
  WHERE status IN ('PENDING','DETECTED','PARTIAL','CONFIRMING')
```

一个 PaymentIntent 同时最多一张可收款 attempt：

```sql
CREATE UNIQUE INDEX uq_current_receivable_invoice
ON invoices(payment_intent_id)
WHERE status IN ('PENDING','DETECTED','PARTIAL','CONFIRMING','OVERPAID');
```

reissue 事务同时锁 PaymentIntent/current Invoice；仅 EXPIRED/CANCELLED、零 active Allocation、零 received/confirmed、无开放 Review、Watcher 追平且 `operating_mode=NORMAL` 时创建下一 attempt。旧 Reservation 继续到 `reuse_after`。

### 8.4 `invoice_amount_reservations`

| 字段 | 类型 | 规则 |
|---|---|---|
| `id/invoice_id/wallet_id/chain_asset_id` | uuid | Invoice 一对一 |
| `base_amount_atomic` | numeric(78,0) | bucket key |
| `expected_amount_atomic` | numeric(78,0) | 唯一金额 |
| `base_bucket_id/suffix_config_version` | uuid/bigint | 容量与历史配置 |
| `suffix_units/suffix_scale` | integer/smallint | 可审计 |
| `reserved_at/expires_at/reuse_after` | timestamptz | 窗口 |
| `released_at` | timestamptz | 可空 |
| `release_reason` | varchar | 可空 |

P0 简化约束：

```sql
CREATE UNIQUE INDEX uq_active_wallet_amount
ON invoice_amount_reservations
  (wallet_id, chain_asset_id, expected_amount_atomic)
WHERE released_at IS NULL;
```

只有到达 `reuse_after` 且 reconciliation 确认没有待处理链事件后才释放。不能在 Invoice 刚 PAID、EXPIRED 或 CANCELLED 时立即复用。

增强版可启用 `btree_gist`，对 `tstzrange` 使用 exclusion constraint，允许未来安全复用不重叠窗口。

### 8.5 `amount_allocation_buckets`

- `wallet_id/chain_asset_id/base_amount_atomic/suffix_config_version` 唯一；
- suffix min/max/step、`theoretical_capacity`、`active_reservation_count`、`next_cursor/version`；
- counter 仅用于调度和限流，Reconciler 从 Reservation 权威事实修复；
- 同 base 软上限不超过理论容量约 80%，硬上限保留安全余量；有界探测失败后换钱包，不在持锁事务 O(N) 全扫。

`invoice_amount_reservations` 对 `base_amount_atomic` 建普通索引，支持 Store/base Top-N 占用报表；Prometheus 不使用 base amount 作为 label。

### 8.6 `invoice_status_history`

- `id/invoice_id`
- `from_status/to_status`
- `invoice_version`
- `cause_type`：`CHAIN_EVENT/EXPIRY/ADMIN/REORG/SYSTEM`
- `cause_id`
- `actor_type`：`SYSTEM/USER`
- `actor_user_id`
- `reason_code/reason`
- `snapshot`：金额和关键 guard 的受限快照
- `created_at`

每个状态迁移版本唯一 `(invoice_id, invoice_version)`。`invoice_version` 还覆盖状态不变的金额/Allocation/公开摘要变化，因此 Status History 允许版本空洞；状态变化时 History 必须与 Invoice 同事务，禁止 UPDATE/DELETE 历史。

## 9. 链上交易与分配

### 9.1 `blockchain_transactions`

| 字段 | 类型 | 规则 |
|---|---|---|
| `id` | uuid | PK |
| `network` | varchar(20) | `TRON` |
| `chain_asset_id` | uuid | 官方资产 |
| `txid` | char(64) | 小写 hex |
| `event_index` | integer | receipt log 数组序号 |
| `block_number` | bigint | 非负 |
| `block_hash` | varchar(128) | 规范值 |
| `token_contract` | varchar(64) | 快照 |
| `from_address/to_address` | varchar(64) | Base58 展示 |
| `from_address_canonical/to_address_canonical` | bytea | 匹配 |
| `amount` | numeric(38,18) | 展示 |
| `amount_atomic` | numeric(78,0) | `> 0`，事实值 |
| `token_decimals` | smallint | 6 |
| `execution_status` | varchar(16) | `SUCCESS/FAILED/UNKNOWN` |
| `confirmation_status` | varchar(20) | `UNCONFIRMED/SOLIDIFIED/REORGED`，协议观察摘要 |
| `finality_status` | varchar(20) | `PENDING/SATISFIED/CONFLICT/REVOKED` |
| `finality_decision_id` | uuid | 可空，指向双来源 decision |
| `confirmation_count` | integer | 仅展示/诊断 |
| `canonical` | boolean | 当前规范链 |
| `match_status` | varchar(20) | `UNMATCHED/MATCHED/AMBIGUOUS/IGNORED` |
| `block_timestamp` | timestamptz | 权威链时间 |
| `source_provider` | varchar | 仅首见/discovery 来源，不可单独作为 PAID 证据 |
| `raw_payload` | jsonb | 脱敏、可压缩/归档 |
| `first_seen_at/last_verified_at/confirmed_at/reorged_at` | timestamptz | 可空 |
| `created_at` | timestamptz | 必填 |

唯一和索引：

```text
UNIQUE(network, txid, event_index)
INDEX(chain_asset_id, to_address_canonical, block_timestamp)
INDEX(block_number, event_index)
INDEX(match_status, block_timestamp)
```

不要对 `txid` 单列唯一；一个交易可产生多个 Transfer logs。

v26 shadow discovery 在现有交易表增加受约束的 provenance：

```text
discovery_contract_version = 1
discovery_provider_group_id/config_version
discovery_provider_id/config_version
discovery_endpoint_id/config_version
discovery_event_fingerprint_sha256
raw_response_digest_sha256
last_seen_at
```

这些字段必须全空或全套有效；`raw_response_digest_sha256` 是 network/header/
transaction-count/receipt 响应摘要的 domain-separated 聚合，不是单个 HTTP body
hash。新发现行固定为成功、`OBSERVED/PENDING/UNMATCHED`，不能由 discovery
commit 直接变成 final、allocated 或 paid。相同 `(network, txid, event_index)`
只有全部不可变事件字段与 fingerprint 一致才算 replay；任何差异返回 conflict
并回滚整个窗口。

### 9.2 `payment_allocations`

| 字段 | 类型 | 规则 |
|---|---|---|
| `id` | uuid | PK |
| `invoice_id` | uuid | FK |
| `blockchain_transaction_id` | uuid | FK |
| `allocated_amount_atomic` | numeric(78,0) | 必须为完整 event 原子金额 |
| `match_method` | varchar(24) | V28 自动路径固定 `EXACT_AMOUNT`；schema 另保留 `EXCLUSIVE_ADDRESS/MANUAL_VERIFIED`，但尚无运行入口 |
| `status` | varchar(20) | V28 自动路径只写 `CONFIRMED`；schema 另保留 `PROVISIONAL/REJECTED/REVOKED`，但 reconciliation 尚未实现 |
| `created_by_user_id/reason` | — | 人工路径的目标字段；V28 表尚未加入，不能伪装成已审计的手工 Allocation |
| `finality_decision_id` | uuid | `CONFIRMED` 时必填且必须 SATISFIED |
| `reservation_id` | uuid | V28 FK → `invoice_amount_reservations`；绑定被精确命中的未释放 reservation |
| `discovery_batch_id` | uuid | V28 FK → committed V27 dual-discovery batch |
| `wallet_compliance_check_id` | uuid | V28 FK → 匹配时唯一、新鲜、`CLEAR` 的钱包证据 |
| `match_contract_version` | smallint | V28 自动路径固定 `1` |
| `match_evidence_sha256` | bytea | 32-byte domain-separated 规范证据摘要 |
| `created_at/updated_at` | timestamptz | 基础时间 |
| `confirmed_at` | timestamptz | V28 自动路径必填且不早于 `created_at`；reversal 时间仍未建模 |

约束：

```sql
CONSTRAINT uq_payment_allocations_event
UNIQUE (blockchain_transaction_id);

CREATE UNIQUE INDEX uq_v28_exact_reservation_allocation
ON payment_allocations(reservation_id)
WHERE match_contract_version = 1;
```

V1 一条 Transfer event 不拆给多个 Invoice。反向/拒绝保留原记录，不物理删除。
V28 对 `reservation_id WHERE match_contract_version=1` 另有唯一索引，并要求
reservation、dual-discovery batch、finality decision、wallet compliance check、
contract version、evidence hash 与 `confirmed_at` 同时存在；deferred constraint
trigger 在提交时重新计算 hash 并复核 Transaction/Invoice/Allocation 一致性。
`pricing_currency_id`、pricing amount、Currency `kind=FIAT/CRYPTO` 都不进入这组
匹配证据；它们只解释订单计价，settlement match 只比较链资产、地址、时间和
原子金额。

## 10. 链提供方、终局性证明与 Cursor

### 10.1 `chain_provider_groups`

- `id/network/operator_name/trust_domain/assurance_type/status`；
- `assurance_type=SELF_HOSTED/EXTERNAL_OPERATOR`；
- 同一供应商不同 Key、域名、区域仍归入同一 group；
- group/trust-domain 的历史快照写入每份证明，配置变更不改写旧证据。

### 10.2 `chain_providers`

- `id/name/network/provider_type/provider_group_id`；
- `base_url`（Platform 配置、HTTPS）；
- `credential_ciphertext/nonce/key_version`；
- `priority/status/connect_timeout/read_timeout`；
- `rate_limit_config/circuit_breaker_config/network_identity`；
- `created_at/updated_at`。

### 10.3 `chain_finality_attestations`

每次独立 finality 查询的不可变证据：

```text
id, blockchain_transaction_id, provider_id, provider_group_id_snapshot, trust_domain
observation_result, observed_at, network_identity
provider_head_number/hash, solidified_head_number/hash
transaction_block_number/hash, block_timestamp, txid, event_index
receipt_success, token_contract, from/to canonical, amount_atomic
event_fingerprint, parser_version, raw_response_hash, validation_status/error
UNIQUE(blockchain_transaction_id, provider_id)
```

`event_fingerprint` 规范化绑定 network、tx/event、交易区块、时间、回执、合约、from/to、amount。Solidified head 作为独立 guard，不进入 fingerprint。原始 payload 可受限存储或保存只追加对象引用。

### 10.4 `chain_finality_decisions`

- `blockchain_transaction_id/policy_version/required_independent_groups`；
- `agreed_event_fingerprint`；
- `status=PENDING/SATISFIED/CONFLICT/REVOKED`；
- `reason/decided_at`。

`chain_finality_decision_evidence(decision_id, attestation_id, provider_group_snapshot)` 对 `(decision_id, provider_group_snapshot)` 唯一。`SATISFIED` 至少引用两个不同 group 的新鲜、一致 attestation；同 group 两份不计 quorum。Allocation 进入 CONFIRMED 与 Invoice 进入 PAID 都只能引用 SATISFIED decision。

### 10.5 `chain_scan_cursors`

- identity/config：`id/chain_asset_id/scanner_name/start_block_number`，
  唯一 `(chain_asset_id, scanner_name)`；v27 scanner 固定
  `TRON_USDT_DUAL_RECEIPTS_V2`；
- paired cohort：`discovery_cohort_id/discovery_cohort_config_version`；
- progress：`next_block_number/rewind_blocks/max_batch_blocks/next_claim_at`；
- generation-fenced lease：`lease_owner/lease_generation/lease_expires_at/leased_at`
  与 `leased_scan_from/through_block`；
- leased cohort/review：cohort ID/version、独立性证据 SHA-256 与有效期；
- leased provenance：A/B 各自的 Provider Group/Provider/Endpoint ID +
  config version；两个 slot 固定来自 cohort，不得由第三个 group 补位；
- target fence：`leased_target_count/leased_target_fingerprint_sha256`，摘要覆盖所有
  登记钱包的 ID、展示/规范地址和 version，包含暂停/隔离/禁用钱包以发现迟到
  转账；
- failover：A/B 各自的 last failed endpoint，加共同
  `consecutive_failures/last_error_at/code`；每个 slot 只能在同一个固定 group
  内切 endpoint。正常 peer-behind/`HEAD_NOT_READY` 释放租约但不把尚未到达的块
  当作空观察；
- last commit：batch ID/fingerprint、from/through/hash、Provider latest/solidified、
  event count、success time 与 row version。

Cursor 只能由特权数据库 operator 初始化/恢复；Watcher 无表 DML，只能经
generation/cohort/review/config/target-fenced 窄函数领取和完成窗口。可提交的
非空连续前缀不得超过 A/B 两方 solidified height 的较小值；每套 manifest、
source-neutral 链事实、finality probe、双来源 ledger/witness 与 cursor 在同一
事务提交。任一来源在首块前落后、不完整或发生硬冲突均不推进。Redis 不保存或
镜像权威 cursor。

claim 明确返回 `has_committed_history`、nullable
`last_committed_through_block` 与 `last_committed_block_hash`。两来源
solidified head 低于该数据库权威 baseline 时属于历史回退，不是 caught-up：
不能刷新成功/readiness，也不能把 lag 归零。该 height/hash 同时是数据库
commit 的 committed-history continuity fence：提交窗口包含 baseline height
时必须复核该高度 block hash；紧邻其后开始时必须复核首块 parent hash，因此
`rewind=0` 或从 V1 迁移且还没有 V2 observation 也不能绕过历史连续性。钱包
目标列表函数同时要求 cursor/lease owner/generation，锁定并复核未过期 paired
lease、cohort 和 leased target snapshot；持有 stale lease 或只有 Watcher
LOGIN 不能跨租约枚举。

### 10.6 `chain_discovery_cohorts`

owner-configured 固定配对：

```text
id, chain_asset_id, scanner_name
source_a_provider_group_id/config_version
source_b_provider_group_id/config_version
independence_evidence_sha256, independence_checked_at, independence_valid_until
status/status_reason_code, config_version, created_at/updated_at
```

A/B group 必须不同并按稳定顺序保存；cohort 只能指向官方 TRON USDT asset 与
`TRON_USDT_DUAL_RECEIPTS_V2`。独立性摘要必须对应平台外部审核记录，至少覆盖
实际控制人、API/云账号、credential、DNS/CNAME/地址、ASN、TLS SPKI、后端和
出口路径。数据库里的不同 UUID、`operator_key`、`trust_domain` 或 hostname
只是必要约束，不能证明真实运营独立。

### 10.7 `chain_dual_discovery_batches`

每次配对比较的不可变幂等/provenance ledger：

```text
batch_id, cursor_id, chain_asset_id, discovery_cohort_id/config_version
lease_generation, target count/fingerprint, independence evidence/expiry
A/B group/provider/endpoint id + config_version
network_identity, scan_from/through_block
A/B latest and solidified block number/hash
comparison_status = AGREED/DISPUTED/HEADER_CONFLICT/EVENT_CONFLICT/
                    SOURCE_DRIFT/REORG_SUSPECTED/TRANSACTION_CONFLICT
outcome_status = COMMITTED/RECORDED_CONFLICT
union/shared/A-only/B-only/diverged-block counts
inserted/replayed transaction count, initialized probe count
A/B observation fingerprint, replay-scope fingerprint,
comparison fingerprint, batch fingerprint
committed_next_block_number, created_at
```

同一个 `batch_id` 和完全相同证据返回 `REPLAYED`；相同 batch identity 但不同
证据返回 `CONFLICT`。此外，正常 comparison 有独立于 batch/lease provenance
的稳定 replay key 和唯一索引：默认 rewind 在链尖再次得到完全相同的
manifest/event 语义时，数据库重验当前 lease/cohort/target snapshot 后释放
lease、返回 `REPLAYED`，但不追加 batch/witness/decision/transaction/probe，也
不改变 cursor；语义不同或历史事实漂移不能命中此路径。硬冲突仍保存有界
batch/witness，但不产生该次比较的 transaction/probe/cursor 进展。表拒绝
UPDATE/DELETE/TRUNCATE。该 ledger 不包含 Invoice、Allocation 或 Webhook 状态。

### 10.8 双来源 block/event witness 与 decision

`chain_dual_discovery_block_observations` 每 `(batch, source_slot, block_number)`
一行，绑定该 slot 的 group/provider/endpoint/config 快照、header/parent/time、
完整交易/receipt 计数、raw digest 与规范 `event_set_fingerprint_sha256`。空目标
事件集合仍必须有一行 block witness。

`chain_dual_discovery_event_observations` 每
`(batch, source_slot, txid, event_index)` 一行，绑定相同 slot 和 block witness，
保存官方合约、from/to canonical、原子金额及规范 fact/observation fingerprint。

`chain_dual_discovery_event_decisions` 是 source-neutral union：

- 两边事实完全相同为 `SHARED`；
- 只在 A 或 B 出现为 `SOURCE_A_ONLY/SOURCE_B_ONLY`；
- decision 必须反向绑定实际 observation fingerprint 和
  `blockchain_transactions` 的同一规范事实；
- source-only 不表示真实或虚假，只表示必须继续独立 finality 验证。

`chain_dual_discovery_conflict_witnesses` 追加保存 header/parent、immutable event
fact、同 group 历史 hash/event-set 漂移或 reorg suspicion 的有界证据和完整比较
fingerprint。所有这些证据表禁止 UPDATE/DELETE/TRUNCATE。

相同 header 但完整集合计数或目标事件集合不同不是 header conflict；它保留两套
witness、生成 union 并把 batch 标为 `DISPUTED`。raw JSON digest 只作
provenance，规范事实相同而序列化字节不同仍可 `AGREED`。

### 10.9 `chain_provider_health`

追加式采样：provider/group、时间、latest/solidified height、latency/error、rate-limit、network identity、status。派生健康必须区分 discovery 可用与 finality quorum 可用；独立 group 少于 2 超过宽限期后停止新建账单，现有 Invoice 保持确认中。

## 11. Webhook、Outbox 和通知

### 11.1 `webhook_events`

业务事件不可变：

- `id/event_id`
- `merchant_id/store_id/invoice_id`
- `invoice_version`
- `event_type`
- `payload_json`（查询）
- `payload_bytes`（实际签名和发送的确定字节）
- `created_at`
- 唯一 `(invoice_id, invoice_version, event_type)`

签名必须对 `payload_bytes` 计算，不能从 JSONB 重新序列化后再签。

### 11.2 `webhook_deliveries`

- `id/delivery_id`
- `webhook_event_id/webhook_endpoint_id`
- `callback_url_snapshot`
- `secret_version`
- `status`：`PENDING/RETRYING/DELIVERED/DEAD_LETTER/DISABLED`
- `attempt_count`
- `next_retry_at`
- `last_error_category`
- `delivered_at/created_at/updated_at`
- 唯一 `(webhook_event_id, webhook_endpoint_id)`
- `delivery_id` 在所有自动和人工重试中保持不变

### 11.3 `webhook_delivery_attempts`

每个 HTTP 请求一行：

- `delivery_id/attempt_no`
- `request_timestamp`
- `protocol_signature_version/secret_version`
- `resolved_ip/remote_ip`
- `started_at/completed_at/duration_ms`
- `response_status`
- `response_body_truncated`（最多 64 KiB、脱敏）
- `error_category/error_message_safe`
- 唯一 `(delivery_id, attempt_no)`

原需求 `webhook_deliveries` 中的响应字段逻辑上移动到 Attempt 表，Delivery 行只保留聚合状态。

### 11.4 `outbox_events`

- `id`
- `aggregate_type/aggregate_id/aggregate_version`
- `event_type`
- `payload`
- `status`
- `available_at`
- `attempt_count`
- `claimed_by/claimed_until`
- `published_at/last_error`
- `created_at`
- 业务去重唯一键

Dispatcher 发布失败不删除；修复任务会重新入队。

### 11.5 Telegram
`notification_channels`

- scope（Platform/Merchant/Store）；
- type=`TELEGRAM`；
- bot token/chat id 密文；
- 订阅事件；
- status。
`notification_deliveries` 保存 event、channel、attempt、结果和时间。Telegram 失败绝不能回滚或改变 Invoice 状态。

## 12. 幂等、Nonce、人工复核和退款记录

### 12.1 `idempotency_records`

| 字段 | 说明 |
|---|---|
| `store_id/route_scope` | 隔离键 |
| `idempotency_key_hash` | 不保存客户端原 key |
| `request_fingerprint` | 规范化业务命令 SHA-256；所有状态不可换请求 |
| `state` | `IN_PROGRESS/RETRYABLE/COMPLETED` |
| `lease_owner` | 每次 attempt 的随机 UUID |
| `lease_generation` | 单调递增 fencing token |
| `locked_until/attempt_count` | 数据库时间 lease 与尝试次数 |
| `last_error_code` | RETRYABLE 脱敏原因 |
| `resource_type/resource_id` | Payment Intent |
| `response_status/response_headers_subset` | 原 HTTP 结果 |
| `response_body_ciphertext/response_digest` | Checkout bearer 响应加密和摘要 |
| `expires_at/created_at/completed_at` | 时间 |

唯一 `(store_id, route_scope, idempotency_key_hash)`，至少保留 30 天。claim 使用短事务；过期或 RETRYABLE 只能通过 CAS 替换 owner 并递增 generation。heartbeat、release、complete 都同时匹配 owner + generation；旧 owner 即使恢复也不能提交。COMPLETED 永久不可变并精确重放，所有临时 5xx 不标记 COMPLETED。

### 12.2 `api_nonces`

- `api_key_id`
- `nonce_hash`
- `request_timestamp`
- `expires_at`
- `created_at`
- 唯一 `(api_key_id, nonce_hash)`

`created_at` 与 `request_timestamp` 均为整秒，后者必须处于数据库写入时间
`±5m` 闭区间；`expires_at` 固定等于 `created_at + 660s`。Redis 可镜像已提交
结果以加速，但 PostgreSQL 唯一约束始终是持久化防重放证据。

已落地的 Worker 调度每批先执行 cluster-wide
`pg_try_advisory_xact_lock`；显式事务先按本轮 context deadline 设置本地
`statement_timeout`。只有取得 transaction-scoped lock 的副本才在同一事务依次
调用 `auth.purge_expired_api_nonces(limit)` 与
`pricing.purge_expired_payment_intent_quote_candidates_v1(limit)`。两个函数
分别按 `expires_at/id` 与 `consume_before/id` 排序并用
`FOR UPDATE SKIP LOCKED` 领取候选；后者只删除已过期、未消费的 `ACTIVE` 行。
任一函数返回完整 batch 都继续下一批；第二个函数失败或任一计数不在
`0..limit` 时整批回滚。batch 必须在 `1..10000`，单轮 batches 必须在
`1..100`，因此每类证据每轮删除量都有硬上限；未取得 advisory lock 的副本
不删除，只记录 peer observation 并短抖动重试，不刷新 `LastSuccess`。失败或
取消用独立有界 cleanup context rollback。真实 `w2cpay_worker_login` 只有所需
schema `USAGE` 和两个函数的精确 `EXECUTE`，没有两张证据表的直接读写权限。
日志只允许聚合 `api_nonces_deleted_count`、`quote_candidates_deleted_count`、
`batch_count`、`saturated`，不得记录 Nonce 原文、hash 或 candidate evidence。

### 12.3 `manual_review_cases`

- `case_no`
- `merchant_id/store_id/invoice_id/transaction_id`
- `reason_code`
- `status`
- `risk_snapshot`
- `assigned_user_id`
- `opened_from_status/resolution_type/resolution_code/resolution_reason`
- `created_at/resolved_at`

歧义链交易可以没有 `invoice_id`，直到人工建立经验证的 allocation。复核判定“无有效付款”时，在无 active Allocation、received/confirmed 为零、Watcher 已越过安全窗口且无待处理链查询的 Guard 下，使用 step-up 和受控状态函数恢复到 `PENDING`（尚未到期）、`EXPIRED`（已到期）或恢复原合法 `CANCELLED`；保留公共十状态，不新增 CLOSED。

### 12.4 `refund_records`

V1 不发送退款，只记录商户从外部钱包完成的交易：

- `invoice_id`
- `refund_no`
- `amount/amount_atomic`
- `refund_txid/event_index`
- `status`
- `verified_at`
- `created_by_user_id/reason`
- `created_at`

只有完整退款并完成链验证时 Invoice 才进入 `REFUNDED`。部分退还多付款只更新 refund record，不把整张 Invoice 标记为 REFUNDED。

### 12.5 灾难恢复与孤儿转账

- `disaster_recovery_runs`：backup/LSN、recovery_from_block、target_safe_block、status、operator、started/completed、report；
- `orphan_transfer_cases`：transaction、recovery run、`ORPHANED_RECOVERY` reason、wallet、candidate receipt hash、状态和人工 resolution；
- `payment_creation_receipts`：未来可选的网关签名恢复证据模型，包含 invoice、
  key version、payload hash、signature；v23 创建响应和 OpenAPI 不返回该字段，
  该表也尚未落地。它不含 Checkout/Secret，且永远不能直接触发 `PAID`；
- `platform_operating_state`：`NORMAL/RECOVERY`、version、changed_by/reason/time。

Recovery Mode 下数据库 Guard 拒绝新建、reissue、Webhook 投递和人工补单。Cursor/链事实批次原子提交；恢复从 manifest 与安全窗口重扫所有已知地址，无法映射到已恢复 Invoice 的交易只建 orphan case，不按金额猜测。

## 13. 审计与系统设置

### 13.1 `audit_logs`

| 字段 | 说明 |
|---|---|
| `id` | UUIDv7 |
| `user_id/merchant_id/store_id` | 可空 scope |
| `action` | 稳定 action code |
| `resource_type/resource_id` | 目标 |
| `old_data/new_data` | 已脱敏 JSONB |
| `reason` | 高风险操作必填 |
| `mfa_step_up_id` | 高风险操作必填 |
| `ip_address/user_agent` | 来源 |
| `request_id` | 关联日志 |
| `prev_hash/entry_hash` | 可选哈希链增强 |
| `created_at` | 只追加 |

运行时数据库角色只允许 INSERT/SELECT 自己 scope 的审计，不允许 UPDATE/DELETE。定期把审计摘要和日志归档到独立存储。

### 13.2 `system_settings`

- `id`
- `scope_type/scope_id`
- `setting_key`
- `setting_value`（JSONB 或密文）
- `is_encrypted`
- `key_version`
- `version`
- `updated_by/updated_at`
- 唯一 `(scope_type, scope_id, setting_key)`

官方合约、网络 identity 等安全不变量不能由普通 Merchant setting 覆盖。

## 14. 核心数据库不变量

| 不变量 | 数据库保护 |
|---|---|
| Store 外部订单唯一 | `UNIQUE(store_id, external_order_id)` 位于 PaymentIntent |
| Invoice attempt 唯一 | `UNIQUE(payment_intent_id, attempt_no)` + current receivable 部分唯一索引 |
| API 幂等唯一与 fencing | `UNIQUE(store_id, route_scope, key_hash)`；owner + generation 条件完成 |
| Nonce 不重复 | `UNIQUE(api_key_id, nonce_hash)` |
| 钱包不可跨商户重复注册 | `UNIQUE(chain_asset_id, address_canonical)` |
| 有效地址金额组合不重复 | Reservation 部分唯一/排斥约束 |
| 同 base 容量可控 | bucket unique + Store/base limit；Reservation 仍为权威 |
| 链事件不重复 | `UNIQUE(network, txid, event_index)` |
| Transfer 不重复分配 | Allocation 部分唯一索引 |
| Finality 来源独立 | Decision evidence 对 provider group 唯一；SATISFIED 至少两个 group |
| Rate 来源独立 | Quote candidate 按已登记 `trust_domain` 去重；同源 Endpoint/Backend 只计一个 Source |
| Rate lease 防旧写 | claim 每次递增 generation；ingest/complete 同时匹配 owner、generation、Pair Config version 和有效期限 |
| Rate observation 不被覆盖 | Pair Config + v2 Provider-event key 摘要唯一；ACTIVE exact replay=`REPLAYED`，REVOKED exact replay=`INELIGIBLE`，同事件但 ingestion fingerprint 不同=`CONFLICT`；同 timestamp 不同 event ID 可并存 |
| Rate 配置变更撤证 | Provider/Endpoint/Pair Config 只能 `config_version + 1`；Rate Pair 安全字段/version/status 也受监控；更新原子清 lease、标记 `STALE_CONFIG` 并 revoke 旧 ACTIVE evidence |
| Rate Secret 不入库 | Endpoint 仅存 opaque `credential_secret_ref` + fingerprint；evidence/metadata 递归禁敏感 key |
| CONFIRMED/PAID 有证据 | Allocation 引用 SATISFIED decision；状态函数重算 Guard |
| Invoice Aggregate 有序 | `invoice_version` 单调；History/Event/Outbox 使用同一版本空间 |
| Quote 一次消费且不重价 | Quote 唯一绑定 Invoice；创建时 expiry/config Guard，之后不可改 |
| 同一事件端点只有一个 delivery | `UNIQUE(webhook_event_id, webhook_endpoint_id)` |
| Delivery Attempt 不覆盖 | `UNIQUE(delivery_id, attempt_no)` |
| TOTP 时间步一次性 | `PRIMARY KEY(user_id, totp_time_step)` |
| 管理员 pre-auth 不可枚举/重用 | 两个 256-bit carrier 仅存 SHA-256；digest 分别全局唯一；PENDING `ADMIN_LOGIN` 必须完整绑定 |

外键包含 Merchant/Store 归属一致性，关键父对象默认 `ON DELETE RESTRICT`。支付、链、Webhook、审计、证明和恢复记录不级联物理删除。

### 14.1 Invoice 受保护列

表由 `w2cpay_table_owner NOLOGIN` 持有，状态函数由独立
`w2cpay_state_owner NOLOGIN` 持有。`w2cpay_api`、`w2cpay_watcher` 和
`w2cpay_worker` 是 `NOLOGIN NOINHERIT` capability role；各自 LOGIN
principal 只继承匹配 capability，membership 禁止 `SET ROLE`。运行时先撤销
整表 UPDATE，再只授予业务所需列；不得拥有表、ALTER/TRIGGER、owner
membership 或切换到 owner 的能力。

受保护列至少包括：

```text
status, received_amount_atomic, confirmed_amount_atomic, funding_outcome,
invoice_version, detected_at, paid_at, expired_at, cancelled_at, review_required
```

运行时只能调用撤销 `PUBLIC EXECUTE` 的窄 `SECURITY DEFINER` 函数，例如
`apply_confirmed_chain_payment`、`expire_invoice`、`cancel_unfunded_invoice`、
`accept_verified_overpayment`、`resolve_manual_review`。函数固定安全
`search_path`：`pg_catalog` 在首位，只加入该函数实际需要的应用 schema，
`pg_temp` 在末位；对象仍使用 schema-qualified 引用。函数从数据库
Allocation/Finality/Compliance 重算金额和证据，不接受调用方传入“已支付金额/paid_at”。

防御性 `BEFORE UPDATE OF` trigger 只允许 state owner 路径并验证合法边和版本递增；deferred constraint trigger 在 commit 检查保护列变化与相同版本的 History、必要 Webhook/Outbox/证据同时存在。禁止用会话可设置的自定义 GUC 作为授权开关。

## 15. 关键事务

### 15.1 幂等 Claim（Tx A）

短事务只锁/插入 `idempotency_records`，比较 fingerprint，取得 `lease_owner +
lease_generation + locked_until` 后立即提交。API 随后从 PostgreSQL 已保存的
ACTIVE、新鲜、独立 trust-domain observation 准备 QuoteCandidate；它不在请求
路径调用外部 Rate Provider。Decimal 计算和候选准备不占用核心账单事务的连接或
行锁，任何 DNS/RPC 则属于独立 Rate Ingestor。

### 15.2 创建账单 Complete（Tx B）

```text
锁 idempotency claim 并验证 owner/generation/lease
+ 校验 QuoteCandidate expiry/commit margin/Pair config
+ 插入不可变 ExchangeRateQuote
+ 锁 Wallet/Compliance/Bucket/Day Counter
+ Payment Intent（首次）或新 Invoice Attempt（reissue）
+ Invoice + Amount Reservation
+ Wallet/Bucket/Day Counter
+ Initial Status History
+ payment.created Webhook Event + Outbox
+ Idempotency COMPLETED + 加密响应
```

任一失败全部回滚。配置竞态、quote 过期或容量错误不会留下半成品，也不会把临时 5xx 标记 COMPLETED。

### 15.3 链发现、终局性与 V28 Matcher

当前 v27 discovery 事务只写以下事实：

```text
两来源严格 block/event manifest + source-neutral SHARED/DISPUTED decision
+ 目标 Transfer events
+ Blockchain Transaction exact insert/replay
+ 每个合格独立 Provider Group 的 Finality Probe（缺失时初始化）
+ Immutable dual-discovery Batch/Witness/Conflict evidence
+ Cursor advancement
```

它不读取/写入 Invoice，不创建 provisional Allocation，不写 History/Event/
Outbox，也不评估 finality quorum。目标地址集合或 Provider 配置在 lease
期间变化、任何块不完整、同键异证据或事务失败时，上述全部回滚。

Finality Attestor 在事务外从独立信任域查询，并经短事务追加 attestation。
V28 的 DB-only Matcher 每周期依次调用两个窄入口：第一条在独立
`READ COMMITTED` 事务中有界评估待处理 finality；第二条在另一个
`READ COMMITTED` 事务中选择 finalized exact candidate，并在锁后重新读取和
验证全部资金证据。Go 运行时只传 `1..100` 的 batch limit，不接收地址、金额、
pricing 或 finality 结论。成功的 exact-match 事务提交：

```text
已存在的 committed V2 SHARED discovery fact
+ SATISFIED Finality Decision 与独立 Attestation evidence
+ 当前 PaymentIntent/Invoice + 未释放 exact Reservation
+ 新鲜唯一 CLEAR Wallet Compliance Check
+ Payment Allocation CONFIRMED
   (reservation/discovery/finality/compliance IDs
    + match_contract_version=1 + 32-byte evidence hash)
+ Transaction match_status=ALLOCATED
+ Invoice received=confirmed=expected、funding_outcome=EXACT
+ DETECTED → CONFIRMING → PAID 的连续 invoice_version/History
+ payment.detected/payment.confirming/payment.paid Outbox facts
+ Wallet current_pending_count 重算
```

`DETECTED` 与 `CONFIRMING` 是该事务内连续写入的 History/Outbox 版本；其他事务
只能在 commit 后看到最终 `PAID` Invoice 行。V28 尚没有先提交
`DETECTED/CONFIRMING`、再等待后续 finality 的可观察中间阶段。

第二条入口使用 row lock、transaction-scoped advisory lock、唯一索引和
commit-time deferred trigger 关闭重复 event、重复 reservation、discovery
冲突与检查后竞态；它在写入前后都不读取 pricing schema。当前范围只接受一笔
完整 event 精确等于 expected amount；少付、多付、分次支付、EXCLUSIVE/manual
绑定、真正迟付/取消后付款、事件消失/reorg、已支付后矛盾或额外付款
reconciliation，以及 Outbox 的 Webhook 网络投递仍未实现。因此已有
`PAID`/Outbox 事实不等于端到端生产收款闭环。

### 15.4 过期、Review 结案与 Reissue

过期函数锁 Invoice 并重新聚合：无按时证据 `PENDING→EXPIRED`；已有资金 `PARTIAL→MANUAL_REVIEW`；Watcher 延迟但 block time 在窗口内按正常路径处理；Reservation 到 `reuse_after` 才释放。

`resolve_manual_review_no_valid_payment` 在无 active Allocation、金额为零、Watcher/Finality 工作完成和 step-up/audit Guard 下，只能转 `PENDING/EXPIRED` 或恢复原合法 `CANCELLED`。reissue 再锁 PaymentIntent/current attempt，验证正常运行模式与安全条件后创建下一 attempt；旧 attempt 迟付会把旧、新 attempt 原子转 Review。

## 16. 数据保留与分区

V1 可先不分区，但迁移需预留：

- `blockchain_transactions` 按 `block_timestamp` 月分区；
- `webhook_delivery_attempts`、`audit_logs`、`login_attempts` 按月分区；
- 原始 payload 可在完整审计期后压缩归档，只保留哈希和规范字段；
- 幂等记录建议 30 天；
- Nonce 固定保留 660 秒；未消费 Quote candidate 仅在
  `consume_before <= clock_timestamp()` 后可清理，`CONSUMED` candidate 和
  Quote provenance 保留。Worker 在同一事务限批维护两类证据；外层 transaction
  advisory lock 串行化批次，两个函数内都使用 `SKIP LOCKED`，单轮还有最多
  批次数；
- Webhook/Audit/Invoice 的法定保留期由运营地区决定；
- 任何清理任务都要限批次、可暂停、记录审计，不能阻塞支付热路径。
