# V1 开发任务、验收门槛与风险清单

## 1. 实施原则

- 不按页面数量推进，按“支付不变量被实现和验证”推进。
- 每一阶段都必须能构建、迁移、启动、测试和回滚。
- 关键链路先写领域测试和数据库约束，再接 UI。
- 外部依赖使用接口与录制 fixture；CI 不依赖不稳定公网。
- PostgreSQL 事务是正确性边界，Redis/Asynq 只提供调度和性能。
- V1 只实现 USDT-TRC20 收款，但订单计价币种从第一天就是通用 Currency Registry。
- 任何临时 TODO 都不得绕过签名、链验证、状态机、tenant scope 或 SSRF 控制。
- 主网发布分为 shadow、限制性小额和逐步扩容，不直接全量上线。

## 2. 关键路径

```mermaid
flowchart LR
    A["A0 架构基线"] --> B["A1 基础设施/身份"]
    B --> C["A2 Merchant/Store/API Key"]
    C --> D["A3 Currency/Rate/Wallet/Invoice"]
    D --> E["A4 Checkout"]
    D --> F["A5 TRON Watcher/Matcher"]
    F --> G["A6 Webhook/Notification"]
    E --> H["A7 SDK/WooCommerce"]
    G --> H
    H --> I["A8 Security/Failure/DR"]
    I --> J["Shadow Mainnet"]
    J --> K["小额灰度"]
    K --> L["V1 Production"]
```

阶段可以局部并行，但不得跨越 Exit Gate。例如 Admin UI 可与 Watcher 并行，真实支付回调不能在链验证 Gate 前上线。

## 3. 全局 Definition of Done

每个任务完成必须满足适用项：

- 代码已格式化、lint、静态分析；
- 错误有稳定 error code 和安全日志；
- 所有外部调用有 context、连接/读取/总超时；
- SQL 有明确事务和锁顺序；
- 金额无 float；
- 输入 Schema、长度、枚举、精度已校验；
- tenant scope/RBAC 测试存在；
- migration 可在空库和上一版本库执行；
- OpenAPI/SDK/示例同步；
- 单元/集成/故障测试通过；
- metrics、health、runbook 已补充；
- Secret 不进入代码、镜像、日志、fixture；
- 安全或运维影响已写文档。

## 4. A0：需求与架构（本次交付）

### 4.1 已完成基线

- [x] 产品范围、参与者、非托管边界和 V1 非目标；
- [x] 模块化单体、API/Watcher/Worker/Rate Ingestor 四类通用进程边界、
  purpose-specific Finality Attestor 隔离目标和数据事实源；
- [x] 多货币计价与收款资产解耦；
- [x] 系统架构、支付流、链监听流、Webhook 流和信任边界；
- [x] ER 图、核心表、索引、唯一约束和事务边界；
- [x] Merchant、Checkout、Admin 和 Health API 清单；
- [x] HMAC、Nonce、Idempotency 和 Webhook 协议；
- [x] 严格账单状态机和人工补单路径；
- [x] 项目目录、Compose/Nginx、备份和更新架构；
- [x] 共享地址少付/多付歧义的安全处理策略；
- [x] Secret 只哈希无法验 HMAC 的模型修正；
- [x] V1 任务、测试、风险和上线门槛。

### 4.2 进入 A1 前要落 ADR

- [ ] ADR-001：模块化单体、四类通用进程与按 Provider Group 隔离的
  Finality Attestor 最小权限边界；
- [ ] ADR-002：PostgreSQL 事实源、Outbox + Asynq；
- [ ] ADR-003：通用 Currency Registry 和 Quote 方向；
- [ ] ADR-004：chain raw atomic amount + Decimal；
- [ ] ADR-005：TRON solidified + 两个独立 trust domain 的 finality quorum；
- [ ] ADR-006：共享精确金额与独占地址两种匹配模式；
- [ ] ADR-007：AEAD Secret + 外部 KEK；
- [ ] ADR-008：预注册 Webhook Endpoint + Safe HTTP Client；
- [ ] ADR-009：Compose 单机风险、PITR、RPO Gap 和 Recovery Mode；
- [ ] ADR-010：运行时列级撤权 + SECURITY DEFINER 状态函数 + 防御性 trigger；
- [ ] ADR-011：两阶段 Idempotency claim/complete fencing + API 仅消费 PG
  trusted observations，Provider I/O 由独立 Rate Ingestor 完成；
- [ ] ADR-012：Wallet ownership/Tether blacklist 合规状态；
- [ ] ADR-013：PaymentIntent 1:N Invoice Attempt 和显式 reissue；
- [ ] ADR-014：Rate Pair 绝对边界和 Quote 消费后锁价；
- [ ] ADR-015：Refresh family reuse、TOTP time-step 一次性和 Secret 内存策略。
- [ ] ADR-016：Rate Source/Trust Domain、同 Source Backend failover、
  generation-fenced lease、evidence provenance 与 opaque Secret reference；

Exit Gate：架构评审通过；P0 运行参数有负责人和截止点；没有仍以 `fiat_*` 限定订单的接口/表设计。

## 5. A1：项目基础、身份和数据设施

当前已验证的 A1–A3 子集（`2026-07-31`）：

- [x] `000001`→`000028` 可在 PostgreSQL 16 空库执行；正式支持的
  v21→v20→v21 与隔离 v24→v23→v24 安全回环已通过；`SQL001`–`SQL014` 通过
  最新 schema 门禁，版本绑定套件按 `SQL015@v17`、`SQL016@v18`、
  `SQL017@v19`、`SQL018@v20`、`SQL019@v21`、`SQL020@v22`、
  `SQL021@v23`、`SQL022@v24`、`SQL024@v25` 的隔离迁移矩阵通过；
  当前 restore/promotion 的 `SQL023` capability、可复用只读 `SQL025`
  finality 和 exact-v28 只读 `SQL032` Matcher/付款证据门禁已接线；
  `2026-07-31` 的隔离 PostgreSQL 16 clean-v27 中 `SQL025`/`SQL030` 均
  PASS；从 clean baseline 克隆的 disposable 库运行 destructive `SQL029`
  后 `SQL030` 再次 PASS，随后删除克隆。历史 clean-v26 的 `SQL028` 在空库
  与完整 `SQL027` fixture 后均 PASS；会故意破坏
  角色图的 `SQL005` 在另一独立数据库单独验证；
- [x] RBAC 双连接锁测试通过：授权事务锁定 Session、User、Binding、Role、
  RolePermission 与 Permission 后，并发撤销 Binding/RolePermission 或修改
  `role.scope_type`/`permission.code` 均须等待授权事务结束；
- [x] provision 9 个隔离 LOGIN：API、Auth、bootstrap、Watcher、Worker、
  Rate Ingestor、Matcher、read-only、backup；
- [x] Finality Attestor [身份预配 SQL/shell/runbook](../operations/finality-attestor-provisioning.md)
  与破坏性 `SQL026` fixture
  已落地；`2026-07-31` fresh PostgreSQL 16.14 `_005` 的
  SQL024→SQL025 pre→SQL026→SQL025 post 全序列已逐项 PASS，并在清理前确认无
  finality 测试会话/control role。clean-v27 的完整 SQL026 与其后置
  SQL025/SQL030 也均 PASS，且测试容器已删除。SQL026 包含出向
  B→NOLOGIN CREATEROLE 与入向
  NOLOGIN CREATEROLE→B 两条 graph-aware pre-F 拒绝路径，但不代表 superuser、
  database-owner 或 capability-object-owner 动态 fixture 覆盖。该工具可在
  clean-v25/clean-v26/clean-v27/clean-v28 且已有至少两个独立 ACTIVE Provider Group
  后由操作员显式创建/轮换 purpose-specific LOGIN；通用
  provision/restore/Compose 不会
  自动调用或启动 Attestor。Manifest 为权威 ACTIVE 全集，遗漏身份终态
  `REVOKED`、既有非 ACTIVE 身份不可静默恢复。接收 Secret 前只门禁 direct
  superuser 与 `max_prepared_transactions=0`，manifest/密码仅进入 temporary
  non-WAL 表；Phase F 提交全 cluster CONNECT/membership 与 capability
  runtime-function fence、terminal `REVOKED` 后终止 capability/managed identity
  及其递归入向 membership 闭包中的旧会话（不论边上的 `INHERIT`/`SET ROLE`
  选项），Phase Q 持
  role-catalog 锁提交 capability/managed identity 的 `NOLOGIN`/无密码姿态。
  Phase A 才验证 exact capability、
  ownership/ACL 和所有其他 `datallowconn=true` 数据库（包括 `template1`）的
  跨库隔离并尝试重新激活。普通 self-ALTER 由 F/Q 自动收敛；unexpected
  capability ACL、managed-LOGIN object ownership 与连接边界漂移只能阻止 A，
  不能阻止 F；
  pre-F trusted-control gate 从 capability/managed identity 种子递归检查实际
  `INHERIT`/`SET ROLE` 的入向 session-authority 闭包及其向外可达角色；可达高权
  属性、database ownership 或 capability object ownership 视为
  trusted-control-plane compromise。普通 proxy 的 `LOGIN`/`CONNECT` 本身不触发
  拒绝，但 Phase F 会终止其会话；事故须外部隔离并由第二 privileged admin 修复。
  预配不依赖 advisory lock，生产须外部
  串行化，同 manifest 并发轮换为
  last-writer-wins；postmaster 参数仍须
  由生产配置硬钉并在每次重启后监控，runtime 每个 claim 前也会复核 2PC 设置、
  session/current user 与 capability membership，漂移时 fatal stop；
- [x] bootstrap capability 与 API 分离，初始 Super Admin、Platform 绑定和审计原子写入，`000007` 永久拒绝第二次初始化；
- [x] managed role/LOGIN 属性、双向 membership 与直接 ACL 归一化，并由 `SQL005` 危险 fixture 验证 fail-closed 边界；
- [x] `000008` 认证会话窄函数、refresh rotation/reuse family compromise 和 `SQL006` ACL/原子性/重放负测；
- [x] `000009` credential-versioned 密码阶段与锁定记账；`000010` TOTP challenge、time-step replay fence、MFA Secret AEAD 约束和 challenge-bound Session wrapper；
- [x] `000011` hash-only 256-bit pre-auth/client-binding carrier、专用 Auth capability/DSN 和原子 TOTP/challenge/Session 完成函数；
- [x] `000012` hash-only refresh scope 数据库解析、USED/replaced/REVOKED replay family compromise，以及 pre-auth/实际 refresh Cookie expiry UTC 整秒规范；
- [x] `000013` hash-only logout scope 数据库解析、Session→token 锁序、四种 carrier 状态的所属 Session 撤销，以及重复 logout 终态/事件幂等；
- [x] `000014` 初始 Super Admin 的永久 enrollment marker、bootstrap-only
  TOTP load/activate 窄函数，以及本地 TTY CLI 的 5 分钟/5 次尝试边界；激活
  会递增 credential version 并撤销旧 Session/token；
- [x] `000015` Session credential-version 快照、旧凭据 refresh trigger、
  迁移时活跃 Session 强制重认证，以及仅 API capability 可执行的窄
  `validate_admin_access_session`；`SQL013` 覆盖精确 ACL 与实时失效；
- [x] `000016` hash-only 管理员 Step-up challenge/grant：challenge 最长
  5 分钟且最多 5 次尝试，grant 最长 2 分钟，绑定 user/Session/IP/action/
  服务端资源内部 UUID/body hash；TOTP timestep、challenge 与 grant 原子完成，
  grant 仅 owner 可消费；`SQL014` 覆盖 ACL、重放、错配、回滚与一次性消费；
  旧 manual-review resolver 的 API `EXECUTE` 已撤销；
- [x] `000017` Tenant Admin read boundary：撤销 API 的 Tenant 直接 DML、
  API Key Secret 全表读取和直接 Audit INSERT，只保留 allow-listed metadata
  SELECT；down 不恢复宽权限，`SQL015` 覆盖 ACL、runtime denial 与约束；
- [x] `000018` Tenant Admin create boundary：仅开放 Merchant/Store create-only
  窄函数，把 Step-up 消费、实时 RBAC、哈希幂等、固定 `DISABLED` 创建和 Audit
  原子提交；`SQL016` 覆盖 ACL、幂等唯一约束与竞争重放/冲突分支、撤权、
  FIAT/CRYPTO pricing 与继续禁止直接 DML/API Key Secret 读取；
- [x] `000019` Tenant Admin configuration/activation boundary：把 A2 扩展为
  六个受控写——两个 create、两个仅允许 `DISABLED` 资源执行的精确配置 PUT，
  以及两个显式 activate；四个 mutation 均要求 `expected_version` CAS、原因、
  完整 Audit 和不可变响应快照。Merchant activate 仅允许 Platform scope，
  Store activate 还要求父 Merchant 已为 `ACTIVE`；该 `ACTIVE` 只是管理生命周期，
  不等于 payment-ready。`SQL017` 覆盖 ACL、实时 RBAC 重放撤权、幂等、版本/
  状态/配置失败回滚、快照不可变及 v19→v18→v19；真实 PostgreSQL/Redis HTTP
  E2E 已覆盖四个 mutation、同版本双连接 CAS、不可变重放、实时 RBAC 撤权和
  公开响应脱敏；
- [x] `000020` API Key create-once/revoke boundary：独立外部 KEK keyring、
  AES-256-GCM v1 envelope、UUIDv7/key ID/issuance 一致性、首次 `201`
  `api_secret` 披露和 replay metadata-only；create 要求 ACTIVE 父对象，revoke
  不依赖父状态并使用版本 CAS。SQL018 覆盖精确 ACL、约束、Step-up/RBAC、幂等、
  Audit/快照脱敏和 v20→v19→v20；
- [x] `000021` Merchant API HMAC/Nonce boundary：eligible-only Secret
  envelope lookup、数据库时间窗、Store/API Key IP 规则交集、unknown/ineligible
  dummy HMAC、有效签名后的 Merchant→Store→Key `FOR SHARE` 复核，以及
  `(api_key_id, nonce_hash)` PostgreSQL 权威唯一约束；Redis 只缓存数据库已证明
  的 replay，`SQL019` 覆盖 ACL、fresh/replay/forbidden、竞态重验、Worker-only
  有界 purge 函数和 v21→v20→v21；
- [x] Worker 过期运行时证据维护：在同一事务依次调用 API Nonce 与 Quote
  candidate purge，记录独立计数，第二类失败时整体回滚；立即首次尝试、
  transaction-scoped advisory lock 与两个函数内的 `FOR UPDATE SKIP LOCKED`、
  每批/每轮上限、任一类满批继续、full-jitter 抖动退避、饱和让出、契约错误
  安全分类日志 + fail-fast、首次尝试/最近成功门控 heartbeat。显式事务设置
  context deadline 派生的本地 `statement_timeout`，取消时用独立 cleanup
  context rollback；peer 持锁只记 observation 并短抖动，不更新成功时间。
  Redis 启动或运行故障不停止 PostgreSQL purge，但停止整体 marker 刷新，恢复后
  自动转健康；真实 `w2cpay_worker_login` 集成覆盖锁竞争/接管、两张表权限拒绝
  和精确函数授权。该完成项只维护短期协调证据，不实现 PaymentIntent 查询、
  Checkout、链上付款确认或 Webhook；
- [x] 真实 Auth LOGIN 的 Go→PostgreSQL MFA 集成及同 pre-auth carrier 并发双建 Session 负测；
- [x] 纯 Go 短 access token、随机 refresh carrier、fail-closed Platform/Merchant RBAC evaluator、实时 PostgreSQL grant resolver、组合 MFA/refresh Origin+CSRF primitives 和 Redis 原子多维限流器；
- [x] Invoice 受保护列撤权、窄状态函数、合法边/deferred trigger 和真实 LOGIN 负测；
- [x] Nginx→API 使用仅二者加入的 `api-proxy /29`，Docker IPAM 与 API trusted-proxy CIDR 共用一项配置；
- [x] restore verify 与实际 restore 共享私有只读输入快照；恢复前收敛角色并
  隔离目标库连接，失败保持隔离；custom-format 备份完成 restore→provision→
  真实 LOGIN/MFA 复演；
- [x] 八个管理员浏览器端点（CSRF、login、MFA verify、hash-only
  refresh/logout、受保护 `/me`，以及
  `POST /api/admin/v1/auth/step-up-challenges` 和
  `POST /api/admin/v1/auth/step-up-challenges/verify`）已接入 Gin/API runtime；
  challenge token 通过 verify JSON body 而非 URL 传递；`/me` 与 Step-up 均实时
  复核 Session、角色和 permission，撤权下一请求生效；
- [x] `000022`/`SQL020` 与 Go PaymentIntent 边界已实现创建待支付账单：
  通用 `FIAT`/`CRYPTO` 计价、Tx-A/Tx-B 幂等 fencing、钱包轮询、唯一金额尾数、
  Checkout token AEAD、Invoice/history/Outbox 原子提交；
- [x] `000023`/`SQL021` 已把多源报价候选及最终消费放入 PostgreSQL 权威边界，
  API 无原始 rate evidence 权限，也不能向 Tx-B 注入自造 rate/source/amount；
  dependency-lock helper 对 Pair/Asset/Currency/Observation 采用确定顺序
  `FOR SHARE`，Tx-B 三次刷新 wall clock 执行期限栅栏，Worker-only 数据库函数
  可用 `SKIP LOCKED` 有界删除过期、未消费的 `ACTIVE` candidate；
- [x] `000024` 已建立受信任 Rate Provider/Endpoint/Pair Config、运行时租约、
  REGISTERED_PROVIDER provenance 和专用 Rate Ingestor 三函数数据库边界；旧
  LEGACY ACTIVE evidence 升级时撤销，配置 version 变化会清 lease/revoke 旧证据；
- [x] `internal/rates` provider-neutral primitives 已覆盖严格 Decimal、
  DIRECT/INVERSE、Source/Pair Scope、同 Source Backend 优先级 failover、
  timeout/circuit/half-open、独立 trust-domain Collect、新鲜度、canonical
  evidence hash、v2 Provider-event identity 和 observation
  `REPLAYED/INELIGIBLE/CONFLICT`；
- [x] `internal/rateproviders` 已实现并离线测试 `COINBASE_EXCHANGE`、
  `KRAKEN_SPOT`、`MANUAL_FIXED`；外部 adapter 固定官方 host/path、bounded
  response、严格 string Decimal/JSON、稳定 provider-specific evidence 和
  DIRECT/INVERSE；Coinbase/Kraken 以 provider trade ID 为 event identity；
  Kraken 以官方 `Trades` 最后一笔 price/timestamp 为行情时间与证据，cursor
  仅校验、不入 evidence；Manual event ID 绑定 config version 与 collector time；
- [x] `cmd/rate-ingestor`、DB repository/scheduler、adapter runtime、窄函数
  ingest/complete、本地 health marker 与有界优雅退出已接通，Compose/Dockerfile
  可构建该进程；
- [ ] Credential-secret resolver、认证型 Provider、生产 Source seed/审批、同源
  ordered Endpoint 持久映射与真实网络联调尚未实现；当前仅支持
  `COINBASE_EXCHANGE`（`coinbase.com`）、`KRAKEN_SPOT`（`kraken.com`）和
  `MANUAL_FIXED`，且 V1 auth 仅为 `NONE`；
- [x] `internal/finalityattestor` 已实现窄 PostgreSQL
  claim/ingest/complete repository、严格 TRON collector、lease/concurrency
  runner、失败分类与健康快照，并有 unit/security/PostgreSQL contract 测试；
- [x] `cmd/finality-attestor`、严格 config/process composition、readiness
  heartbeat、有界关闭与 Docker binary 已实现并通过 unit/race/Linux build；
  staging/production 强制 purpose-specific LOGIN，且进程不依赖 Redis/加密密钥；
  readiness 把数据库 poll 与 Provider observation 分开，启动/空 claim 不置绿，
  Provider failure 后的空队列不恢复，只有后续无失败且成功持久化的真实
  observation 才恢复；没有 due probe 的新/长期空闲实例会保持/最终变为
  not-ready，这是保守可用性限制；
- [ ] 除初始 Super Admin 的离线一次性 enrollment 外，常规管理员 enrollment、
  恢复码、离线重置、八个 Tenant/API Key 受控写以外的业务管理写入、跨域
  CORS/CSP 浏览器测试、外部汇率 Provider 接入与运营管理、Checkout 公共查询、
  Finality Attestor 的真实 Provider Group/LOGIN/DSN/宿主机出口规则、TRON
  扫描、支付匹配和 Webhook 尚未实现；默认关闭的 Compose A/B 容器槽位、现有
  finality 协议/数据库边界、单进程 runtime 与身份预配工具没有形成运行闭环；
  不能视为支付就绪。

当前 A2 已包含六个 Merchant/Store/API Key metadata GET，以及 Merchant/Store
各自的 create、`DISABLED`-only exact configuration PUT、显式 activate 和
API Key create-once/CAS revoke，共八个受控写。读路径已
接入 Bearer、实时 Session/RBAC 和 SQL 内 Platform/Merchant scope，并通过双
Merchant 的真实 PostgreSQL/Redis HTTP IDOR 隔离测试；写路径使用同源 CSRF、
Step-up、哈希幂等、`expected_version` CAS 与 owner-owned 数据库事务。Merchant
activate 为 Platform-only；Store activate 必须锁定并复核父 Merchant 已
`ACTIVE`。所有 create 响应及 mutation 响应都有不可变快照，避免资源后续变更
使幂等重放漂移。`ACTIVE` 仅代表管理激活，不代表凭据、汇率和钱包均已满足
payment-ready。API Key create 要求 ACTIVE 父对象，revoke 不依赖父状态。
该完成项不包含 callback/origin/IP/branding/security configuration、
suspend/delete、API Key grace rotation，以及 Wallet 管理、TRON 或 Webhook
能力。Merchant API HMAC/Nonce 已接通到
`POST /api/v1/auth/probe` 与 `POST /api/v1/payment-intents`；前者只是安全
边界探针，后者创建初始 `PENDING` Invoice，二者都不报告付款成功。真实双连接
CAS 和四个 mutation HTTP
E2E 已通过：两个独立登录和 Step-up 会话对同一 Merchant 版本竞争，严格得到
一个成功和一个 `VERSION_CONFLICT`。

下列任务仍按完整 Definition of Done 计数；“基础表或骨架已存在”不代表包含
后续 handler、策略、故障测试的复合任务已完成。

### 5.1 工程骨架

- [x] `FND-001` 初始化 Go module，固定 Go 小版本和依赖策略；
- [x] `FND-002` 建立 `cmd/api|worker|watcher|migrate|w2cpayctl`；
- [x] `FND-009` 建立可运行的 `cmd/rate-ingestor`，接入独立 DSN、scheduler、
  首次成功 cycle 门控的本地 heartbeat 和有界优雅退出；
- [x] `FND-003` 配置加载、环境分层、启动校验和 Secret file；
- [ ] `FND-004` 统一 request/trace ID、错误码和 JSON response；
- [ ] `FND-005` JSON 日志、脱敏器、metrics、liveness/readiness；
- [x] `FND-006` 优雅启动/退出、HTTP timeout 和 panic recovery；
- [ ] `FND-007` Makefile、lint、test、generate、migration 命令；
- [ ] `FND-008` CI：build、test、lint、govulncheck、frontend check。

### 5.2 PostgreSQL/Redis

- [ ] `DB-001` pgx pool、事务 helper、连接超时；
- [ ] `DB-002` sqlc 配置和 query 约定；
- [ ] `DB-003` migration runner、schema version、advisory lock；
- [x] `DB-004` 建立 NOLOGIN table/state owner、NOLOGIN/NOINHERIT capability、隔离 LOGIN、API/Auth 独立连接池和部署专用 migrator；
- [x] `DB-009` Invoice 受保护列撤权、窄 SECURITY DEFINER 函数、safe search_path；
- [x] `DB-010` 防御性/deferred trigger 与真实角色负向测试；
- [ ] `DB-005` Redis ACL client、Asynq server/client、AOF；
- [ ] `DB-006` Transactional Outbox schema/dispatcher/repair；
- [ ] `DB-007` Testcontainers/Compose integration harness；
- [ ] `DB-008` 数据库/Redis 故障和事务回滚测试。

### 5.3 通用 primitives

- [ ] `CORE-001` UUIDv7、前缀 ULID 和格式测试；
- [ ] `CORE-002` Decimal/atomic units、币种精度和舍入；
- [ ] `CORE-003` API/Webhook HMAC golden vectors；
- [ ] `CORE-004` 版本化 AEAD envelope 和 KEK 轮换；
- [ ] `CORE-005` canonical JSON request fingerprint；
- [ ] `CORE-006` URL、IDNA、IP、CIDR primitives；
- [ ] `CORE-007` 可注入 Clock 和时钟漂移监控；
- [ ] `CORE-008` strict singleton header parser + Nginx HTTP/1.1/2 smuggling tests；
- [ ] `CORE-009` dummy HMAC 路径与 401/503 依赖边界；
- [ ] `CORE-010` envelope AAD、无明文 Secret cache、有界 DEK cache/KMS 故障测试。

### 5.4 Admin 认证/RBAC

- [x] `AUTH-001` users/roles/permissions/bindings migrations；
- [x] `AUTH-002` Argon2id 密码阶段、失败限制、数据库锁定、credential version 与进程级并发闸门；
- [ ] `AUTH-003` TOTP、成功 time-step 数据库一次性、恢复码、绑定 action hash 的 step-up challenge；
  - [x] 登录 TOTP、AEAD Secret、credential/IP 绑定、成功 time-step 一次性和原子 Session 创建；
  - [x] 独立 256-bit hash-only pre-auth/client-binding carrier、全局唯一摘要、单次消费和并发重放拒绝；
  - [x] 初始 Super Admin 的 bootstrap-only、本地交互式一次性 TOTP
    enrollment；本机生成 QR，5 分钟内最多 5 次验证码尝试；
  - [x] 管理员 Step-up challenge/verify、hash-only carrier、5 分钟/5 次
    challenge、2 分钟一次性 grant，以及 user/Session/IP/action/资源内部 UUID/
    body hash 绑定；TOTP timestep、challenge 和 grant 原子完成；
  - [ ] 常规/后续管理员 enrollment、恢复码和离线重置；
  - [x] Merchant/Store/API Key 八个受控写已将 owner-only grant consume、实时权限
    复核、幂等、`expected_version` CAS、不可变响应快照与 Audit 嵌入真实业务
    写事务；
  - [ ] Wallet、Invoice 及 callback/origin/IP/branding/security
    configuration、suspend/delete 等高风险 mutation 仍无同事务 consumer；
  - [ ] MFA Secret 旧/新 key version 并存读取、受控重加密与退役；当前只支持
    `W2CPAY_MFA_SECRET_KEY_VERSION=1`，任何其他版本在配置/API runtime 启动时
    fail fast；
- [ ] `AUTH-004` 短 access JWT、refresh token family rotation/reuse detection/整族撤销；
  - [x] 纯 Go HS256 短 access token 的严格签发/校验，以及 256-bit 随机不透明 refresh carrier/摘要；
  - [x] `000008` 会话创建和会话撤销窄函数；`000012` 只凭 presented hash 在数据库解析 Session/Family、原子轮换，并把 USED/replaced/REVOKED replay 标记为 `COMPROMISED`/整族撤销；`000013` 只凭 presented hash 幂等撤销所属 Session，且任何 carrier 状态都不能借 logout 触发 replay compromise；
  - [x] 数据库返回受 Session 绝对期限约束的实际 UTC 整秒 refresh expiry，Go store 拒绝非规范结果；
  - [x] 每个 access request 的数据库 active Session/MFA/account 状态复核；
  - [x] Session 创建时 credential-version 绑定；密码/MFA 凭据变化使 access
    与 refresh 立即失效，迁移 `000015` 强制既有活跃 Session 重新登录；
  - [x] hash-only refresh/logout 数据库 transport 已接入 Gin Cookie handler
    和精确公开路由；
  - [x] 真实 PostgreSQL/Redis HTTP E2E、refresh 重放与 logout 幂等回归；
- [ ] `AUTH-005` CSRF、Cookie 安全、会话超时；
  - [x] `__Host-` Cookie、严格 Origin、双提交 CSRF，以及组合 POST+Origin+CSRF+carrier 的 MFA/refresh state-change validator primitives；
  - [x] CSRF bootstrap、login、MFA verify、refresh、logout 和两个 Step-up
    handler 已接入；
    bootstrap 当前明确要求 `Sec-Fetch-Site: same-origin`；
  - [x] Access TTL 最多 15 分钟、Session TTL 最多 31 天，全部 MFA 操作默认
    10 秒 deadline；
  - [ ] credentialed 跨域 CORS、CSP 浏览器测试；完成前只支持同源 Admin
    前端/API；
- [ ] `AUTH-006` Platform/Merchant scope authorization；
  - [x] 已实现不可变、默认拒绝的 scope evaluator，以及实时从 PostgreSQL 当前 role/binding/grant 解析权限并 fail closed 的 resolver；
  - [x] resolver 已接入受保护 Admin access middleware；每请求产生实时
    Session/RBAC/角色快照，普通 `/me` 无额外 permission，精确
    Platform/Merchant permission 和服务端 Merchant scope 策略有 HTTP 测试；
  - [x] Merchant/Store/API Key metadata read 已使用精确
    `merchant.read`/`store.read`/`api_key.read`，在资源 SQL 内应用服务端
    Platform/Merchant scope；双 Merchant 真实 PostgreSQL/HTTP E2E 覆盖跨租户
    与不存在统一 `404`；
  - [x] Merchant/Store/API Key 八个受控写在数据库事务中复核当前
    `merchant.write`/`store.write`/`api_key.create`/`api_key.revoke` scope；
    Merchant activate 额外要求 Platform-only，Store activate 复核父 Merchant
    为 `ACTIVE`；
  - [x] 真实双连接 CAS 和四个 configuration/activate mutation tenant/IDOR
    HTTP E2E 已覆盖独立会话、不可变重放、实时撤权和 UUID 脱敏；API Key
    create/revoke 真实 HTTP E2E 另覆盖一次性 Secret、精确重放脱敏、父对象
    停用后的事故吊销、版本冲突与持久化信封核验；
  - [ ] 将该边界继续应用于其余 tenant 写入、Invoice 等后续资源；
- [x] `AUTH-007` 使用专用 bootstrap LOGIN 的一次性初始化 Super Admin CLI，
  以及成功后永久关闭的离线初始 TOTP enrollment CLI；
- [ ] `AUTH-008` 横向/纵向越权测试和审计；
- [ ] `AUTH-009` login/TOTP/refresh/step-up 独立账号/challenge/IP/device 限流及 Redis fail-closed。
  - [x] 已实现 Redis TIME + Lua 原子多维滑动窗口 primitive；Redis/脚本/响应异常一律 fail closed；
  - [x] password login 的 account/IP/global、登录 TOTP 的 challenge/IP/global，
    以及 Step-up issue 的 user/Session/IP/global 和 verify 的
    challenge/Session/IP/global policy 已接入对应 HTTP handler；
  - [ ] refresh/device policy、Step-up 指标、告警和容量测试。

Exit Gate：

- 空库可一键迁移并初始化管理员；初始 TOTP 只能通过受信任本地 TTY 激活，
  激活后旧 Session/token 全部失效；
- API/Worker/Watcher 能启动并报告正确 health；
- PostgreSQL commit 后 Redis 宕机，Outbox 仍可恢复；
- MFA/RBAC/CSRF/会话测试通过；
- 日志扫描无 Secret。

## 6. A2：Merchant、Store、API Key 和管理后台基础

### 6.1 后端

- [ ] `TEN-001` Merchant CRUD、状态、时区；
  - [x] Merchant list/detail metadata GET 与公开游标；
  - [x] create：严格输入、Step-up、哈希幂等、实时 Platform
    `merchant.write`、Audit，初始固定 `DISABLED`；
  - [x] exact configuration PUT：仅 `DISABLED` 可修改 name、timezone、
    default pricing currency 和 markup；要求 `expected_version` CAS、原因、
    Step-up、实时 RBAC、Audit 与不可变响应快照；
  - [x] 显式 activate：仅允许 `DISABLED`→`ACTIVE`，且必须是 Platform scope；
    `ACTIVE` 不是 payment-ready 证明；
  - [ ] suspend/delete 及其他状态 mutation；
- [ ] `TEN-002` Store CRUD、品牌、matching mode、TTL；
  - [x] Merchant 嵌套的 Store list/detail metadata GET；未定义强类型 allow-list
    前不返回任意 `checkout_settings` JSON；
  - [x] create：严格 domain/pricing/matching/TTL/markup、Step-up、哈希
    幂等、实时 scoped `store.write`、Audit，初始固定 `DISABLED`；
  - [x] exact configuration PUT：仅 `DISABLED` 可修改 name/domain/pricing/
    matching/TTL/late-window/markup；要求 `expected_version` CAS、原因、Step-up、
    实时 scoped RBAC、Audit 与不可变响应快照；
  - [x] 显式 activate：仅允许 `DISABLED`→`ACTIVE`，并按父 Merchant→Store→
    pricing currency 顺序锁定，父 Merchant 必须已 `ACTIVE`；Store `ACTIVE`
    仍不等于 payment-ready；
  - [ ] callback/origin/IP/branding/security configuration、suspend/delete；
- [ ] `TEN-003` allowed origins、Store/API Key IP 规则交集；
- [ ] `TEN-004` Webhook Endpoint 注册模型（发送在 A6）；
- [ ] `TEN-005` API Key 创建、一次显示、密文、轮换、撤销；
  - [x] API Key metadata list/detail GET；响应不含 UUID、ciphertext、nonce、
    hash 或 encryption key version；
  - [x] Secret create-once：CSPRNG、独立外部 KEK 多版本 keyring、
    AES-256-GCM/AAD、issuance 精确关联、首次 `201` 和 replay metadata-only；
  - [x] CAS revoke：API Key UUID Step-up、实时 scoped RBAC、幂等/Audit/不可变
    快照；父 Tenant 停用不阻塞事故吊销；
  - [x] v21 运维轮换：创建新行、切换调用方、CAS 吊销旧行；
  - [x] Merchant HMAC eligible-only load 与 unknown/revoked/expired/ineligible
    dummy path；
  - [ ] 真正的 grace/version-table rotation；
- [x] `TEN-006` API HMAC raw-body/raw-target middleware、五个单值 Header、
  重复/合并头拒绝和 unknown key dummy HMAC；当前保护 auth probe 与
  `POST /api/v1/payment-intents`；
- [x] `TEN-007` PostgreSQL 权威 Nonce + Redis 快速层；Redis miss/故障回落
  PostgreSQL，只有数据库持久化事实才能写缓存；Worker 已在同一事务使用
  advisory xact lock + `SKIP LOCKED` 限批清理过期 Nonce 与未消费 Quote
  candidate；
- [ ] `TEN-008` Store 级权限、限流、配额；
- [ ] `TEN-009` 高风险变更 step-up、原因和 Audit；
  - [x] Step-up challenge/grant 签发、严格 action/resource/body 绑定与
    owner-only 一次性 consume 基础；
  - [x] Merchant/Store 与 API Key 八个受控写在同一事务消费 grant、复核当前 permission、
    完成 reason/Audit、哈希幂等和不可变响应快照；四个 mutation 还执行
    `expected_version` CAS，不能只信 challenge 创建时 RBAC；
  - [ ] Wallet/Invoice 及 callback/origin/IP/branding/security
    configuration、suspend/delete 仍须完成相同 boundary；旧 manual-review
    resolver 已撤销 API `EXECUTE`；
  - [ ] 统一 User/Session/MFA/Challenge/Grant 全局锁序，并补双连接 grant
    消费、权限撤销后消费、凭据撤销交错及并发错误 TOTP 达到上限的测试；
- [ ] `TEN-010` Merchant/Store 数据隔离集成测试。
  - [x] 只读路径双 Merchant SQL scope、HTTP IDOR 与 `404` conceal；
  - [x] `SQL016`–`SQL018` 数据库测试覆盖八个受控写的 Platform/Merchant
    permission、实时撤权、幂等重放/冲突、单连接版本冲突、失败回滚、直接 DML
    拒绝及不可变响应快照；
  - [x] `SQL019` 覆盖商户 credential scope、父子状态/IP/timestamp/version
    复核、权限与 Nonce 隔离，以及 API/Worker 直接访问拒绝；
  - [x] 真实双连接 `expected_version` CAS 与四个 configuration/activate
    mutation HTTP tenant/IDOR E2E；
  - [x] API Key lifecycle 数据库/Go transport-service-repository 隔离；
  - [ ] API Key Admin UI 隔离与一次显示交互；

### 6.2 Admin Web

- [ ] `ADM-001` 登录、TOTP、会话；
- [ ] `ADM-002` Layout、权限路由、错误和空状态；
- [ ] `ADM-003` Merchant 管理；
- [ ] `ADM-004` Store、域名、IP 和品牌；
- [ ] `ADM-005` API Key 创建一次显示/下载安全提示；
- [ ] `ADM-006` Webhook Endpoint 列表和验证状态；
- [ ] `ADM-007` 用户/角色基础页面；
- [ ] `ADM-008` Audit 基础查询。

Exit Gate：

- 两个 Merchant/Store 的 key、查询和 UI 完全隔离；
- API Key 数据库中无明文，重启后仍能 HMAC 验签；
- timestamp/nonce/IP/权限/轮换 golden tests 全通过；
- Store 不能注册任意未验证回调作为订单端点。

## 7. A3：多货币、报价、钱包和 Invoice

### 7.1 Currency/Rate

- [x] `RATE-001` `currencies` Registry，FIAT/CRYPTO pricing 通用，并与
  `chain_assets` settlement asset 保持独立语义；
  - [x] 基础 schema、Tenant metadata、报价与 PaymentIntent admission 使用同一
    `FIAT`/`CRYPTO` 路径；Currency 管理写 API 尚未完成；
- [x] `RATE-002` `chain_assets` 受信资产注册表及 V1 官方 USDT-TRC20 强校验；
- [ ] `RATE-003` USD/EUR/GBP/CNY/HKD/BRL/USDT seed；
- [ ] `RATE-004` rate source adapter、固定价和主备；
  - [x] provider-neutral Source/Backend Registry、严格 Decimal、同 Source
    优先级 failover、timeout/circuit/half-open 与独立 trust-domain Collect；
  - [x] Coinbase Exchange、Kraken Spot、Manual Fixed adapter 的严格配置/
    解析/evidence 与 Provider event identity 离线测试；
  - [x] adapter 到 DB lease scheduler 的 composition 与窄函数入库/完成回报；
  - [ ] DB 驱动的同 Source ordered Endpoint 集合和真实生产联调；
- [ ] `RATE-005` exchange_rate_pairs 绝对 min/max、来源数/偏差、markup、config version 和熔断；
  - [x] Pair policy、版本绑定、来源数/信任域、绝对边界、偏差、状态开关已进入
    PostgreSQL；v24 runtime state 与 complete 函数已有退避/熔断/自动撤证契约，
    scheduler 与本地 health marker 已实现；告警、metrics endpoint 与运维 UI
    尚未实现；
- [x] `RATE-006` Platform/Merchant/Store markup 约束、合计上限与 Decimal 计算；
- [x] `RATE-007` USDT→USDT identity quote；
- [x] `RATE-008` 事务外候选准备、数据库权威不可变 snapshot、commit margin、
  一次消费和舍入/伪造/漂移测试；
- [ ] `RATE-010` Quote 创建后金额锁定、Checkout 不重价、reissue 取新 Quote；
  - [x] Invoice 创建后 quote/amount 锁定；Checkout 查询和 reissue 尚未实现；
- [ ] `RATE-009` 多货币 API/报表/Webhook 契约测试；
  - [x] PaymentIntent OpenAPI 与 `FIAT`/`CRYPTO` 创建测试；报表/Webhook 尚未实现。
- [x] `RATE-011` v24 registered Provider/Trust Domain/Endpoint/Pair Config、
  generation-fenced claim/complete/ingest、服务端 provenance/hash、exact
  replay/conflict、同 timestamp 不同 event ID 并存、旧 `observed_at` 唯一约束
  替换、旧 LEGACY 证据 fail-closed 撤销和最小数据库 ACL；
- [x] `RATE-012` Rate Ingestor DB repository/scheduler、stale-owner/config
  fencing、lease takeover、首次成功 cycle 门控的本地 heartbeat、组合健康检查
  与有界优雅退出；
- [ ] `RATE-013` opaque `credential_secret_ref` resolver、短生命周期 Secret
  bytes、日志/evidence 脱敏以及 resolver outage/rotation 测试；
- [ ] `RATE-014` 受控 Source/Endpoint 管理与审批、同 Source ordered Endpoint
  持久化、生产 Provider seeds、独立 trust-domain 归属审查和 runbook；
- [ ] `RATE-015` 生产 collector 故障域隔离 Gate。当前
  `COINBASE_EXCHANGE`、`KRAKEN_SPOT` 与 `MANUAL_FIXED` 共用一个
  `cmd/rate-ingestor` 进程和一个 `w2cpay_rate_ingestor_login`/数据库
  capability；独立 `trust_domain` 只证明上游经济来源独立，不隔离 collector
  进程或其数据库凭据被攻陷的风险。生产放行前必须选择并验证以下一种等价边界：
  - 每个 Source/Trust Domain 使用独立进程、独立 LOGIN/capability、独立
    Secret/network/deployment 故障域，数据库按 caller identity 将
    claim/ingest/complete 严格限制到允许的 `provider_id`；或
  - 每个 Source 使用隔离签名身份产生 attestation，由独立运行的 verifier 验签并
    将已验证 identity 绑定到 `provider_id`，共享 collector 无权自行声明来源。
  两种方案都必须完成凭据/签名密钥轮换与撤销、按 Source 的异常监控、单域攻陷
  故障注入和 quorum 不可被单一 collector 满足的安全测试；当前均未实现；

### 7.2 Wallet/Amount

- [ ] `WAL-001` Wallet CRUD、TRON 地址规范化和全局唯一；
  - [x] Base58Check/TRON mainnet 地址规范化、数据库全局唯一；管理 CRUD 尚未实现；
- [x] `WAL-002` Store wallet 授权关系与创建时 `ACTIVE` 复核；
- [x] `WAL-003` 健康、ownership VERIFIED/受控 EXEMPTED、Tether blacklist CLEAR、
  最小/最大、容量、优先级的创建 admission；
- [x] `WAL-004` Merchant timezone business date 权威日计数；
- [x] `WAL-005` 行锁 + `SKIP LOCKED` 轮询；
- [x] `WAL-006` atomic suffix 生成和 reservation 唯一约束；
- [ ] `WAL-007` quarantine/reuse release worker；
- [ ] `WAL-008` pending/daily counter reconciliation；
- [ ] `WAL-009` 同 base bucket、理论容量、软硬上限、跨钱包分散和低基数指标；
  - [x] bucket、理论容量、游标与硬容量拒绝；指标与跨钱包分散观测尚未完成；
- [ ] `WAL-011` 钱包控制权 challenge、合规证据、BLACKLISTED/UNKNOWN 隔离与 incident；
- [ ] `WAL-010` 高并发唯一性/公平性测试；
  - [x] 唯一金额与地址选择并发回归；长期公平性/容量压测尚未完成。

### 7.3 Payment Intent/Invoice

- [x] `INV-001` Payment Intent、Invoice、Quote、Reservation migrations；
- [x] `INV-002` 创建命令 Schema、严格 JSON/金额字符串和多货币验证；
- [x] `INV-003` Idempotency Tx-A claim/lease owner+generation
  fencing/RETRYABLE/Tx-B complete 和保留约束；
- [x] `INV-004` `(store, external_order_id)` 冲突与胜者不可变重放策略；
- [ ] `INV-005` 不含外部 I/O 的短核心创建事务、锁/statement timeout；
  - [x] API 从 PostgreSQL observation 在 Tx-B 外准备 candidate，核心创建为单个受 context deadline 约束的数据库
    statement；独立锁等待/statement-timeout 观测仍需故障测试；
- [x] `INV-006` 256-bit Checkout token、SHA-256 lookup、tenant-bound AEAD
  ciphertext 与幂等恢复；
- [x] `INV-007` 十状态 state machine、统一 invoice_version、初始 history/outbox
  连续版本；
- [ ] `INV-008` 到期、取消和 quarantine；
- [ ] `INV-009` Merchant 查询/list/cursor API；
- [ ] `INV-010` OpenAPI 3.1.0 和契约测试；
  - [x] 独立 PaymentIntent OpenAPI 3.1 文档与 handler/service 契约测试；
    全 API 聚合和 SDK 生成门禁尚未完成；
- [ ] `INV-011` PaymentIntent 1:N attempt、显式 reissue、旧 attempt 迟付双 Review；
- [ ] `INV-012` 无有效付款 Manual Review 受控回 PENDING/EXPIRED/原 CANCELLED；
- [x] `INV-013` 真实 runtime role 无法直接读写报价证据或直接 UPDATE
  状态/金额/version 的测试。

### 7.4 Admin Web

- [ ] `ADM-101` Currency/Rate source/quote 页面；
- [ ] `ADM-102` Wallet、授权、容量和健康页面；
- [ ] `ADM-103` Payment Intent/Invoice 列表、筛选和详情；
- [ ] `ADM-104` Status history、金额维度和差额展示；
- [ ] `ADM-105` Dashboard 静态指标骨架。

Exit Gate：

- USD、CNY、USDT、BTC（使用测试 quote）计价均可生成 USDT Invoice；
- 1000+ 并发创建下无重复地址金额组合；
- 相同幂等请求在 claim/quote/commit 崩溃边界仍返回唯一 payment/checkout；过期 lease 旧 owner 无法 complete；
- 所有金额 round-trip 无 float/精度丢失；
- 钱包 blacklist 未知、Rate 超界/过期/独立来源不足、同 base bucket/尾数耗尽均
  fail closed；Rate Provider I/O 只在独立 Ingestor，API 创建路径不得持有
  Provider 连接、idle-in-transaction 或钱包锁。

## 8. A4：托管 Checkout

- [ ] `CHK-001` 移动优先 Checkout 设计系统；
- [ ] `CHK-002` Token 查找、限流、no-store、no-referrer；
- [ ] `CHK-003` Store 名称/托管 Logo/订单号；
- [ ] `CHK-004` 计价币种金额与实际 USDT 金额清晰分区；
- [ ] `CHK-005` TRON/TRC20 强提醒、错误网络警示；
- [ ] `CHK-006` 地址 QR、复制地址、复制精确金额；
- [ ] `CHK-007` 倒计时、差额、交易和状态；
- [ ] `CHK-008` 短轮询退避/页面后台降频；
- [ ] `CHK-009` 可选 SSE 与断线恢复；
- [ ] `CHK-010` success/cancel URL allowlist；
- [ ] `CHK-011` CSP/XSS/无第三方资源测试；
- [ ] `CHK-012` 手机、桌面、无障碍和多语言基本测试。

Exit Gate：

- 页面不暴露 metadata/内部 ID/Secret；
- 复制和 QR 内容与 API expected amount/address 完全一致；
- 返回跳转不能改变付款状态；
- 过期后明确阻止继续付款提示；
- Checkout token 不进入日志/Referer。

## 9. A5：TRON Watcher、交易和付款匹配

### 9.1 Provider/Scanner

- [ ] `TRON-001` ChainAdapter 和规范化模型；
- [x] `TRON-002` Mainnet identity 和官方 USDT 资产校验；
- [ ] `TRON-003` FullNode/TronGrid client、超时、分页、限流；
- [ ] `TRON-004` Provider group/trust-domain、discovery/finality 健康、熔断和 failover；
- [ ] `TRON-005` 逐块 receipt 扫描；
- [x] `TRON-006` TRC20 Transfer topic/data/address 解码；
- [x] `TRON-007` receipt success、event index、多 logs；
- [x] `TRON-008` PostgreSQL cursor、generation-fenced leader lease、回退重扫；
- [x] `TRON-009` 整窗口完整后才推进 cursor，并与链事实/probe/batch 原子提交；
- [ ] `TRON-010` 两个独立 trust domain Finality Attestation/Decision quorum；
- [ ] `TRON-013` event fingerprint、同 group 不计 quorum、stale/NOT_FOUND/conflict 降级；
- [ ] `TRON-014` 官方合约 blacklist 只读查询、多来源一致和 wallet incident；
- [ ] `TRON-011` block hash、reorg 和 provisional reversal；
- [ ] `TRON-012` 录制 fixture 与 Provider contract tests。
- [x] `TRON-015A` 固定两个经 owner 审核的 discovery Provider Group，以配对
  lease 保存 A/B 完整 block/event witness 和 source-neutral union，检测一个
  来源内部自洽但删减的区块/receipt 视图；同一审核配置世代首次记录冲突后，
  old replay 与 new-scope commit 都由 PostgreSQL 闩锁为
  `REPLAYED_CONFLICT`，不得刷新健康或推进 cursor；
- [ ] `TRON-015B` 每个 discovery group 使用独立 LOGIN、collector 进程、Secret
  和出口策略；在 corroboration 可影响 finality 条件或不可逆状态前完成隔离
  compromise 测试；

v25 已完成 `TRON-002/006/007`，并完成 `TRON-003/010/013` 的第一批
fail-closed 基础：安全 HTTPS transport、固定 Mainnet checkpoint、solidified
receipt/block 查询、双 provider-group Attestation/Decision schema、字节级 event
fingerprint、同组只计一票、stale/NOT_FOUND/conflict 与提交时 guard。
`internal/finalityattestor` 进一步完成窄函数 repository、严格 collector 和
runner library；`cmd/finality-attestor`、严格配置、readiness heartbeat 和
Docker binary 已组装并测试。独立身份预配 SQL/shell/runbook 也已完成，并有
已在 fresh PostgreSQL 16.14 全序列通过的 `SQL026` 安全收敛 fixture。当前
readiness 不把空 claim 当成 Provider 健康，并保持
Provider failure 为红色直到后续真实 observation 成功。`TRON-003/010/013`
仍保持未勾选，
因为默认关闭的 Finality Attestor Compose A/B profile 只提供容器槽位、不同
命名 DSN Secret 与分开的 outward-facing bridge，专用预配入口也不会自动创建
Provider Group、LOGIN/DSN、宿主机目的地址规则或启动容器；完整 API
限流/认证、真实主网 contract tests 与双独立来源运行证据尚未落地。

v26 已完成 `TRON-008/009`：`chain_scan_cursors` 由 owner 选择起始高度，
PostgreSQL claim 返回 generation、Provider/Endpoint config version 和所有
登记钱包目标快照；`internal/chainscanner` 逐块复核 header、交易集合、receipt
集合、官方 USDT Transfer、地址和原子金额。commit 在一个事务保存候选
Blockchain Transaction、每个合格独立 Finality Group 的 probe、不可变
discovery batch 与 cursor。任一不完整区块、目标/配置漂移、stale lease 或
同键异证据均不推进。Watcher 只用 PostgreSQL+egress，不使用 Redis，不匹配
Invoice、不改变付款状态或写 Webhook。`TRON-001/003/004/005/012` 仍未勾选，
是因为通用 Adapter 契约、生产认证/限流、自动 quarantine、主网录制 fixture 和
完整多 Provider contract matrix 尚未完成。

v27 完成 `TRON-015A` 的 shadow 数据库/比较边界：cohort 固定 A/B group 与版本、
独立性审核摘要/有效期；配对 claim 绑定两套 endpoint/config 和相同 target
snapshot；每个来源对共同 solidified 前缀提交追加 block/event witness。相同
header 下事件集合/完整集合计数不同产生 `DISPUTED` union；header、parent、
immutable event fact 或同 group 历史 witness 漂移只追加冲突并停止 cursor。
target enumeration 已绑定 exact lease，正常 rewind comparison 走稳定无证据
replay；cursor 的 last-committed height/hash 在 commit 中以重叠 block hash 或
紧邻首块 parent hash 强制连续，包含 `rewind=0` 与尚无 V2 witness 的 V1 迁移。
同一 cursor/cohort/config/evidence/Provider Group 世代出现
`RECORDED_CONFLICT` 后，旧已提交视图和新的扫描范围均不能恢复正常提交；必须由
受信恢复面完成独立性复核并提升 cohort/config 世代后才能重新 claim。当前数据库
trigger 强制每次 cohort 更新的 `config_version` 精确加一，但“复核内容真实有效”
仍属于受信运营边界，后续需把证据轮换审批纳入管理工作流。
但是 A/B 仍由同一个 `w2cpay_watcher_login` 和 Watcher 进程读取，
`TRON-015B` 仍是 production payment-integration Gate。

即使 discovery 已有两个经审核的 ACTIVE Provider Group，它也只产生候选事实和
遗漏/伪造告警；不能把 A/B discovery 与 v25 Finality Attestor 票数相加。没有
至少两个已审核、group-bound LOGIN/进程实际隔离运行的 Finality Attestor，
现有 runtime/数据库边界仍不会产生可用于付款的最终资金证据。

### 9.2 Transaction/Matcher

- [ ] `PAY-001` Blockchain Transaction upsert/唯一索引；
- [ ] `PAY-002` 地址、合约、block time、atomic amount 查询；
- [ ] `PAY-003` exact reservation 唯一匹配；
- [ ] `PAY-004` exclusive address partial/overpaid；
- [ ] `PAY-005` shared address ambiguity → unmatched/review；
- [ ] `PAY-006` 多笔 allocation 聚合；
- [ ] `PAY-007` received/confirmed/funding outcome；confirmed 只来自 SATISFIED finality decision；
- [ ] `PAY-008` 状态历史 + Outbox 原子提交；
- [ ] `PAY-009` 迟到扫描与真实迟付区分；
- [ ] `PAY-010` reorg 前/后 PAID 行为；
- [ ] `PAY-011` 人工 tx 绑定使用同一 Chain Verifier；
- [ ] `PAY-012` Matcher reconciliation；
- [ ] `PAY-013` V1 删除 sender 自动归属；同 sender 多订单/交易所热钱包只作 Review 证据；
- [ ] `PAY-014` 所有 PAID 经数据库窄函数校验 finality quorum + blacklist CLEAR。

v26 已提供 `PAY-001/002` 所需的“严格候选 Transfer exact
insert/replay/conflict”底座。v28 又完成了
`PAY-001/002/003/007/008/009/013/014` 的一个严格子集：独立 DB-only Matcher
只能处理官方 USDT-TRC20、committed V2 `SHARED`、当前有效独立 finality quorum、
唯一 current Invoice/未释放 Reservation、完整原子金额、有效链上时间及最新
`CLEAR` 合规证据；同 tuple/window 的另一笔 committed `SHARED` 成功事实即使
finality 仍为 `PENDING` 也会阻断。成功时一个事务建立不可变 Allocation，并写
`DETECTED/CONFIRMING/PAID` 三个 History/Outbox 版本。双数据库会话并发回归
已证明同一批三个候选的合计结果严格为三笔，重放为零且持久化图无重复。

上列 PAY 任务仍保持未勾选，因为其完整验收还包括少付、多付、分次/多 Allocation、
歧义案件、reorg/额外付款 reconciliation、人工绑定和 Webhook Delivery。v28
不会使用 sender 或计价币种归属付款；`FIAT/CRYPTO` 只影响 Invoice 创建前报价。

### 9.3 Admin Web

- [ ] `ADM-201` 链交易列表、txid、event index、block；
- [ ] `ADM-202` Invoice allocations 和 confirmation；
- [ ] `ADM-203` Partial/Overpaid/Unmatched/Ambiguous；
- [ ] `ADM-204` Manual Review command UI；
- [ ] `ADM-205` Watcher/provider/cursor health。

Exit Gate：

- 错误合约、地址、失败 receipt、错误 event、单来源/同 trust-domain/stale/conflict/blacklist unknown 均不能 PAID；
- 同一 tx 多个 event 正确解析且不重复；
- Watcher 在每个提交点被 kill 后都可恢复；
- 多候选异常金额从不按最近金额猜单；
- reorg、分页重复、Provider trust-domain 切换/分歧、第二来源长期不可用、服务停机测试通过；
- 主网 shadow 模式仅记录、不改 Invoice 时对账结果可信。

## 10. A6：Webhook、Telegram 和运营可见性

### 10.1 Webhook

- [x] `WH-001` Webhook Event 确定性 payload bytes；
- [x] `WH-002` Event/Delivery/Attempt migrations；
- [x] `WH-003` stable delivery_id 和 invoice_version；
- [x] `WH-004` HMAC raw-body、严格单值头、协议版本与固定 Secret Version 分离；
- [ ] `WH-005` Endpoint 注册/验证；
- [x] `WH-006` Safe HTTP Client；
- [x] `WH-007` IPv4/IPv6/CNAME/DNS rebinding 保护；
- [x] `WH-008` redirect/timeout/size/decompression 限制；
- [x] `WH-009` `0/1m/5m/15m/1h/6h/24h` 调度；
- [x] `WH-010` PostgreSQL Outbox repair、at-least-once 和 DLQ；
- [ ] `WH-011` 手动重发沿用 delivery_id；
- [ ] `WH-012` 连续失败自动禁用和告警；
- [x] `WH-013` 接收方 delivery/event 去重、invoice_version 跳跃、发货 once-only、PAID 后高版本风险事件本地 golden examples；真实商户 E2E 仍是放行门槛。

### 10.2 Telegram

- [ ] `NTF-001` Channel credential 加密；
- [ ] `NTF-002` 事件订阅和最小化模板；
- [ ] `NTF-003` 到账、少付、多付、人工复核和故障通知；
- [ ] `NTF-004` 失败重试和后台可见性；
- [ ] `NTF-005` Telegram 失败不影响支付的测试。

### 10.3 Admin/Dashboard

- [ ] `ADM-301` Webhook Event/Delivery/Attempt 查看；
- [ ] `ADM-302` 安全的截断请求/响应展示；
- [ ] `ADM-303` 手动 retry、endpoint disable；
- [ ] `ADM-304` Telegram 管理；
- [ ] `ADM-305` Dashboard 真数据：订单/成功/金额/异常/钱包；
- [ ] `ADM-306` 日趋势按 Merchant 时区和计价币种分组；
- [ ] `ADM-307` 系统健康和队列积压。

Exit Gate：

- 状态 commit 后 Redis/Worker 崩溃不丢 Webhook；
- HTTP 成功后 Worker 崩溃可能重发，但 delivery_id 不变；
- SSRF 测试矩阵全部拒绝；
- 只有 2xx 成功，Attempt 审计完整；
- Merchant 示例按 delivery_id + invoice_version 幂等。

## 11. A7：SDK、示例和 WooCommerce

### 11.1 PHP SDK

- [ ] `SDK-PHP-001` PSR 兼容 HTTP client；
- [ ] `SDK-PHP-002` raw JSON/HMAC/timestamp/nonce；
- [ ] `SDK-PHP-003` Idempotency-Key；
- [ ] `SDK-PHP-004` 创建/查询/取消；
- [ ] `SDK-PHP-005` Webhook 验签 helper；
- [ ] `SDK-PHP-006` 多货币 value objects；
- [ ] `SDK-PHP-007` golden vectors、Composer package、README。

### 11.2 Node.js/TypeScript SDK

- [ ] `SDK-NODE-001` TypeScript types/build；
- [ ] `SDK-NODE-002` HMAC/raw body/idempotency；
- [ ] `SDK-NODE-003` 创建/查询/取消；
- [ ] `SDK-NODE-004` Express/原生 Webhook raw body helper；
- [ ] `SDK-NODE-005` golden vectors、npm package、README。

### 11.3 示例

- [ ] `EX-001` cURL 签名示例；
- [ ] `EX-002` 通用 PHP 接入；
- [ ] `EX-003` Node.js 接入；
- [x] `EX-004` Webhook receiver 原子去重、事件冲突和 Invoice Version fencing 参考；
- [ ] `EX-005` 多货币订单示例（USD/CNY/USDT/BTC pricing）；
- [ ] `EX-006` 错误、重试和时钟同步说明。

### 11.4 WooCommerce

- [ ] `WC-001` 独立插件骨架和许可证；
- [ ] `WC-002` API URL/Key/Secret/Webhook Secret/环境设置；
- [ ] `WC-003` WooCommerce currency → pricing.currency；
- [ ] `WC-004` Payment Intent 创建和本地 metadata 原子保存；
- [ ] `WC-005` Checkout redirect；
- [ ] `WC-006` raw body Webhook HMAC；
- [ ] `WC-007` delivery_id 去重表/order meta；
- [ ] `WC-008` 只有 payment.paid 更新 processing/completed；
- [ ] `WC-009` txid、USDT、计价金额、paid_at 记录；
- [ ] `WC-010` 调试日志脱敏；
- [ ] `WC-011` HPOS/Blocks 兼容性评估；
- [ ] `WC-012` WordPress/WooCommerce 版本矩阵 E2E。

Exit Gate：

- 三种 SDK/示例使用同一签名向量；
- WooCommerce 浏览器返回不能标记付款；
- 重复/乱序 Webhook 不重复发货或回退终态；
- Store 使用非 USD 货币创建和记录订单正确。

## 12. A8：安全、测试、运维和发布

### 12.1 安全

- [ ] `SEC-001` STRIDE/abuse case 更新；
- [ ] `SEC-002` SAST、dependency、container、Secret、license scan；
- [ ] `SEC-003` API HMAC replay/timing/body mutation、dummy path、重复/合并头和请求走私；
  - [x] v21 Go/SQL 子集覆盖 raw body/target、五头形状、real/dummy HMAC、
    timestamp/IP/permission、Nonce replay 与 Redis 非权威故障路径；
  - [ ] Nginx 前置的 HTTP/1.1 与 HTTP/2 framing/request-smuggling 专项环境测试；
- [ ] `SEC-004` RBAC/IDOR/tenant boundary；
- [ ] `SEC-005` CSRF/XSS/CSP/CORS/session fixation；
- [ ] `SEC-006` SSRF 完整矩阵；
- [ ] `SEC-007` 登录暴力破解、限流和 DDoS 容量；
- [ ] `SEC-008` Secret 创建/轮换/撤销、AAD 密文替换、无明文缓存、DEK TTL/KMS 故障、旧备份 KEK；
- [ ] `SEC-009` 钱包地址控制权、blacklist/freeze、篡改 step-up/双人审批/告警/冷静期；
- [ ] `SEC-010` 日志和导出脱敏/CSV 公式注入。

### 12.2 故障与恢复

- [ ] `RES-001` PostgreSQL 中断/恢复；
- [ ] `RES-002` Redis 清空/重启/AOF；
- [ ] `RES-003` Worker 任意点崩溃；
  - [x] 过期运行时证据维护子集已覆盖 API Nonce 与 Quote candidate 同事务顺序、
    第二类失败整体 rollback、独立计数、首次尝试门控、超时/取消、短暂故障恢复、
    fatal 契约错误退出、peer 不冒充成功、任一类满批饱和和副本接管；未来
    Outbox/Webhook 任意提交点仍待测；
- [ ] `RES-004` Watcher 任意点崩溃；
  - [x] shadow discovery 子集已覆盖：未完成窗口不 commit、stale generation
    不能提交、完整窗口后健康、Provider 失败不推进、服务重启可从 PostgreSQL
    cursor/rewind 重试；
  - [ ] Matcher/Allocation/Invoice/Outbox 任意提交点与 reorg 恢复仍待测；
- [ ] `RES-005` 两个独立 trust-domain 429/timeout/坏分页/高度或字段分歧；
- [ ] `RES-006` 汇率全源失败、绝对边界超界、Quote 提交前过期/配置竞态；
- [ ] `RES-013` Rate Ingestor lease 接管/旧 generation、Provider 429/timeout、
  同 Source Endpoint failover 只计一票、circuit open 自动撤证、observation
  ACTIVE exact replay=`REPLAYED`、REVOKED exact replay=`INELIGIBLE`、
  conflict、Secret resolver 故障和进程重启；
- [ ] `RES-007` 磁盘、NTP、证书告警；
- [ ] `RES-008` 加密备份、PITR、隔离恢复；
- [ ] `RES-009` 更新/回滚演练；
- [ ] `RES-010` 从零服务器重建；
- [ ] `RES-011` RPO Gap：恢复点后丢失 Invoice + 已到账，ORPHANED_RECOVERY 对账；
- [ ] `RES-012` Recovery Mode 禁止 create/reissue/Webhook/manual confirm，报告批准后恢复。

### 12.3 文档

- [ ] `DOC-001` 安装和升级；
- [ ] `DOC-002` Merchant API/HMAC；
- [ ] `DOC-003` Checkout/Webhook；
- [ ] `DOC-004` PHP/Node/WooCommerce；
- [ ] `DOC-005` 多货币报价与金额；
- [ ] `DOC-006` 钱包/匹配/少付多付；
- [ ] `DOC-007` 备份恢复；
- [ ] `DOC-008` 监控排错；
- [ ] `DOC-009` 安全加固；
- [ ] `DOC-010` 事件响应/人工补单。

Exit Gate：见第 16 节生产上线门槛。

## 13. 测试矩阵

| 类别 | 必测场景 |
|---|---|
| Money | 极小/极大、6/18 decimals、舍入、overflow、非法字符串、USDT identity |
| Multi-currency | FIAT/CRYPTO pricing 与 settlement asset 分离、pair direction、绝对 min/max、manual fixed、identity、markup、配置竞态、quote 消费后不重价 |
| Rate ingestion | Provider/Source/Trust Domain 受控注册；同 Source 多 Backend 只计一票；跨独立 domain quorum；DIRECT/INVERSE Decimal；fresh/future/validity；lease takeover/stale owner；Rate/Provider/Endpoint/Pair config-version 撤证；canonical evidence hash；ACTIVE replay/REVOKED ineligible/conflict；Secret-ref 脱敏；adapter/DB/resolver 故障 |
| API HMAC | body/query、timestamp/nonce、unknown/revoked dummy HMAC、KMS 503、重复/合并头、HTTP/1.1/2 请求走私 |
| Idempotency | 同/异 fingerprint、100 并发、lease 接管 generation、旧 owner fencing、claim/quote/commit kill、5xx RETRYABLE、响应重放 |
| Wallet | ownership challenge/例外、blacklist CLEAR/UNKNOWN/conflict、并发 quarantine、额度/范围、bucket 排序、counter reconciliation |
| Suffix | 同 base N/N+1、多钱包分散、soft/hard limit、有界 probe、跨 base 冲突、config version、quarantine、counter drift |
| State machine | 每个边、Manual Review 无付款出口、runtime 直接 UPDATE 拒绝、invoice_version 金额变化/连续历史、history/outbox/finality 原子性 |
| TRON | 错误网络/合约/address/decimals、失败 receipt、多个 logs、event index |
| Dual-source shadow discovery | owner-reviewed fixed A/B cohort；paired generation/cohort/review/config/target-set fencing；目标枚举仅在 exact lease 内；共同 solidified 前缀；低于 last-committed history baseline 不得报 caught-up/刷新 readiness；commit 以 baseline block hash 或紧邻首块 parent hash 强制 committed-history continuity（覆盖 rewind=0/V1 migration）；各来源连续完整 block manifest 与 event-set witness；同 header 的 count/event 差异 union + DISPUTED；header/immutable fact/historical drift conflict；同 tip+rewind 正常 comparison 稳定 replay 且不追加证据；同 group endpoint failover；peer-behind 不作空观察；4 MiB/交易/log ceiling 的主网最坏块容量；无 Redis；不触碰 Invoice/Allocation/Outbox/Webhook |
| Finality attestor | session_user/group 绑定、claim/lease fencing、严格 evidence 投影、并发上限、超时/失败分类、ingest replay/conflict、complete；poll/observation health 分离、启动/空 claim 不置绿、provider failure→circuit-open empty 仍红、真实 observation 恢复；专用 LOGIN 预配/轮换只在 `max_prepared_transactions=0` 的 disposable PG16 执行 |
| Duplicate | 重复区块、重复页、重复 tx event、重复 allocation |
| Payment | exact/partial/top-up/overpaid、shared ambiguity/exclusive；同 sender 多订单/交易所热钱包不自动归属；reissue 旧 attempt 迟付 |
| Time | watcher 延迟发现按时付款、真正迟付、到期竞态、NTP drift |
| Finality | 两个独立 group 一致、同 group 不计、单源/落后/NOT_FOUND/stale、每字段冲突、多笔逐 event quorum、PAID 后矛盾 |
| Webhook | raw-byte HMAC、Secret Version、重复头、2xx/timeout/retry、稳定 delivery、invoice_version 跳跃、PAID 后 Review/Refund、发货 once-only |
| SSRF | IPv4/6、private、metadata、CNAME、rebinding、redirect、encoded IP、proxy env |
| RBAC | 每角色每权限、跨 Merchant/Store、被撤销会话/key |
| Failure | PG/Redis/Provider/Worker/Watcher/Rate Ingestor restart、kill before/after commit |
| Backup | hash/解密/旧 KEK、LSN/cursor manifest、Recovery Mode、Watcher 全地址 rescan、RPO orphan、receipt 不能直接 PAID |
| WooCommerce | webhook duplicate/order race/browser return/currency mapping |

核心包覆盖率：

- `money/signature/encryption/state machine/matcher/webhook sender` ≥ 80%；
- 覆盖率不能替代不变量、并发、性质和故障注入测试；
- 链数据使用官方结构的合法/恶意 fixtures；
- CI 禁止依赖真实主网稳定性，主网 smoke 属于受控发布作业。

## 14. 风险清单

| ID | 优先级 | 风险 | 控制/缓解 | 上线 Gate |
|---|---|---|---|---|
| R-01 | P0 | 单一/被攻陷 Provider 伪造终局性导致发货 | 每 event 两个独立 trust domain 一致 attestation；冲突 Review | Finality quorum tests |
| R-02 | P0 | 共享地址少付/多付无法归属 | 唯一候选才绑定；独占模式；Review | Ambiguity tests |
| R-03 | P0 | 尾数并发碰撞/同 base 槽位耗尽 | PG 唯一约束、bucket 容量、跨钱包分散、限流 | Concurrency/capacity tests |
| R-04 | P0 | Secret 明文缓存/撤销延迟/KMS 故障 | AEAD+AAD、无明文 cache、有界 DEK、503 fail-closed、轮换 | Memory/revoke/KMS tests |
| R-05 | P0 | Webhook SSRF | 预注册、DNS/IP pin、安全 Dialer、出口阻断 | SSRF matrix |
| R-06 | P0 | 跨 Merchant 越权 | 只读路径已有 scope SQL、实时 RBAC、404 隐藏和双租户测试；八个受控写已在数据库边界复核实时 scope 并通过真实 HTTP E2E，Merchant activate 为 Platform-only；其余 mutation Gate 仍未关闭 | Tenant tests |
| R-07 | P0 | 收款地址被管理员/攻击者篡改 | MFA step-up、双人/冷静期、通知、审计 | Change drill |
| R-08 | P0 | 状态已提交但通知丢失 | Transactional Outbox + repair | Crash injection |
| R-09 | P0 | 恢复 RPO 窗口丢 Invoice 但链上已到账 | PITR/LSN manifest、Recovery Mode、全地址重扫、orphan review | RPO gap drill |
| R-10 | P1 | Chain Provider 限流/错误/相关性失效 | 独立 group、第三来源、熔断、完整窗口、cursor 不推进 | Failover/independence tests |
| R-11 | P1 | 极端链重组 | solidified、hash、re-scan、PAID 后 Review | Reorg test |
| R-12 | P1 | 汇率反向/极值/一致污染/Quote 到期误重价 | Pair 绝对边界+版本、偏差、多源、事务外 Quote、消费后锁价 | Quote boundary tests |
| R-13 | P1 | 多货币精度或显示混淆 | pricing/payment 分离、字符串、Currency Registry | Contract tests |
| R-14 | P1 | 同 base 地址/尾数容量被恶意耗尽 | Store/base/key/IP rate、bucket soft/hard limit、低基数告警 | Same-price abuse test |
| R-15 | P1 | Redis 丢失后重放/丢任务 | PG Nonce/Idempotency/Outbox | Redis wipe test |
| R-16 | P1 | Webhook 重复/乱序/版本不增导致漏更新或重复发货 | stable delivery + Aggregate invoice_version + 独立 once-only fulfillment | Receiver E2E |
| R-17 | P1 | 时钟漂移破坏签名/过期 | NTP、drift alarm、链 block time | Clock tests |
| R-18 | P1 | 日志/前端泄漏 Token/PII | 脱敏、CSP、no-referrer、扫描 | Log/browser review |
| R-19 | P1 | 依赖/镜像供应链 | 锁版本/digest、SBOM、扫描 | CI scan |
| R-20 | P1 | Compose 单机故障 | 明确 SLO、PITR、重建、后续 HA | DR sign-off |
| R-21 | P1 | 法律/税务/制裁义务不明确 | 上线地区法律审查、数据政策、风险模块 | Legal sign-off |
| R-22 | P2 | 钱包地址复用隐私 | 多地址轮询、最少展示、未来派生地址 | Accepted risk |
| R-23 | P0 | Runtime 直接 UPDATE Invoice 绕过状态机 | 列级撤权、NOLOGIN owner、窄 SECURITY DEFINER、trigger | Real-role DB tests |
| R-24 | P0 | 幂等 claim 与创建同事务，lease/崩溃语义矛盾 | Tx A claim + owner/generation fencing + Tx B complete | Crash/fencing tests |
| R-25 | P0 | Rate 网络调用占用 API 钱包/幂等锁 | 外部 I/O 仅 Rate Ingestor；API 只消费 PG observation；commit margin、事务时长 SLO | Slow-provider lock test |
| R-26 | P1 | Tether blacklist/freeze 或钱包控制权不实 | 合约查询、fresh CLEAR、ownership challenge/受控例外、incident | Compliance tests |
| R-27 | P1 | Refresh/TOTP 重放接管管理员会话 | token family reuse revoke、TOTP time-step unique、专用限流 | Auth replay tests |
| R-28 | P1 | 重新开票/旧 attempt 迟付造成双付双发货 | Intent 1:N、显式 reissue、旧新 attempt 同时 Review | Reissue race tests |
| R-29 | P1 | 重复认证头/代理合并造成验签歧义 | singleton parser、Nginx+应用双层、smuggling tests | HTTP/1.1/2 tests |
| R-30 | P0 | 同一经济 Rate Source 的多个 Endpoint/镜像被当作多个独立来源，污染报价 quorum | 平台登记 Source+trust_domain；同 Source backend 只计一票；禁止复制 Provider 绕过 | Rate independence tests |
| R-31 | P0 | Rate observation 过期、未来时间、已撤销重放、同 event ID 内容冲突，或仅按 `observed_at` 去重而折叠不同成交 | DB-clock freshness/future/validity、Pair Scope opaque key/config version + payment/pricing Pair + Source + Provider event ID 的 v2 key、独立 content fingerprint、ACTIVE revoke、REPLAYED/INELIGIBLE/CONFLICT fail closed | Observation identity/contract tests |
| R-32 | P1 | Rate Ingestor 崩溃/旧副本在配置变更后提交陈旧证据 | owner+generation+config-version lease fencing、更新清 lease/revoke、takeover tests | Lease/fencing tests |
| R-33 | P0 | Rate credential/ref 泄漏到 DB evidence/log 或被 Merchant 注入 | opaque secret_ref、专用 resolver、短生命周期 bytes、敏感 key recursive reject、最小 ACL | Secret-ref/redaction tests |
| R-34 | P1 | 操作员把已可构建的 Rate Ingestor 误当成已完成生产 Source 注册/真实网络验证，或配置当前不支持的 auth/SPKI pin/同源多 Endpoint | V1 仅允许三种 provider code 和 `auth=NONE`；credential ref/SPKI pin 非空 fail closed；生产注册审批、外部网络与 failover 演练为 Gate | Deployment/provider contract smoke |
| R-35 | P1 | 当前单一 Rate Ingestor 进程或其 DB LOGIN/capability 被攻陷后，可尝试同时伪造多个已登记 Rate domain 的 observation 并满足 quorum；不同 `trust_domain` 本身不隔离 collector compromise | 生产 Gate 要求每 Source/domain 独立进程、LOGIN/capability 并由 DB identity 限定 `provider_id`，或等价的隔离签名 attestation + 独立 verifier；同时实施隔离、轮换/撤销、按 Source 监控和单域攻陷演练 | Collector compromise/quorum-isolation tests |
| R-36 | P0 | 单一 Discovery Provider 返回内部自洽但删减的区块/receipt 视图，导致真实付款永不被发现 | v27 固定 A/B cohort、保存双 witness、对同 header 事件差异 union + DISPUTED；主网长期遗漏对账仍是 Gate | Dual-source omission and source-only alert tests |
| R-37 | P0 | 恢复流程误把 destructive SQL029/SQL031 当只读审计，或跳过 v28 Matcher/付款证据边界 | restore 强制 exact clean-v28，仅运行无 fixture 的 SQL023/SQL025/SQL032；SQL029/SQL031 只允许 disposable DB 且不挂载进 restore；独立 fresh cluster 恢复演练仍是上线 Gate | v28 read-only restore/promotion gate |
| R-38 | P0 | 同一 Watcher/capability 被攻陷后同时伪造 A/B discovery，团队误把两个 Provider Group 当成两个独立 collector 或 finality quorum | 明确 v27 只作 omission observability；任何最终付款仍要求 v25 group-bound Finality Attestor；在 discovery 可降低 finality 或直接驱动不可逆状态前完成 `TRON-015B` | Collector-compromise and capability-isolation tests |
| R-39 | P1 | A/B 同时回退到已提交历史高度以下却被当作 caught-up，错误维持 Watcher 绿色 | paired claim 绑定 last-committed height/hash；低于 baseline 为 non-advancing rollback/reorg failure，不刷新成功时间 | Historical-head regression/readiness tests |
| R-40 | P1 | 默认 rewind 在链尖反复写相同正常 witness，造成无界证据膨胀和发现服务 DoS | 正常 comparison 稳定指纹/唯一索引；验证当前 lease 后走 no-evidence `REPLAYED` 并释放 lease；两次 tip-cycle 基数测试 | Rewind replay/cardinality tests |
| R-41 | P1 | stale 或未获租约的 Watcher 利用目标列表函数枚举全量钱包 registry | list V2 必须同时绑定 cursor/lease owner/generation、未过期 lease、cohort 与 target snapshot；V1 入口全部撤销 | Real-login stale-lease target-list tests |
| R-42 | P1 | 主网极端块超过 4 MiB 单响应或 transaction/log ceiling，Watcher 在该高度永久停滞 | 双 Provider 主网最坏块 shadow 容量演练；超限 fail closed/告警；仅经内存和 DoS 评审调整 ceiling | Mainnet worst-block capacity gate |
| R-43 | P0 | 两来源提交一个内部一致但未连接到数据库最后已提交 hash 的新分支；`rewind=0` 或 V1→V2 迁移无旧 V2 witness 时尤易绕过 | commit 必须以窗口内 baseline block hash，或紧邻窗口首块 parent hash，绑定 cursor 的 last-committed height/hash；不连续只记录冲突且不推进/替换 baseline | Committed-history continuity tests: overlap, adjacent, rewind=0, V1 migration, mismatch |
| R-44 | P1 | 已记录的历史/solidified-head 冲突在重启后被旧视图正常 replay，或被新 scope 绕过并继续推进 cursor | exact audited-generation conflict latch；同世代后续无新冲突调用统一 `REPLAYED_CONFLICT` 且保留 lease，只有受信复核后的新 config generation 可恢复 | Head-only conflict, old replay and new-scope latch tests |
| R-45 | P0 | 同一地址/金额/账期已有第二笔 V2 `SHARED` 成功事实但 finality 尚为 `PENDING`，第一笔先被自动 `PAID` | competitor 检查不依赖第二笔 SATISFIED；任何另一笔 committed SHARED success 都阻断 exact 自动认款 | Pending-competitor and concurrent Matcher tests |
| R-46 | P1 | Matcher 在 `REPEATABLE READ` 等旧快照中等待冲突锁后仍看不到刚提交证据 | 两个 batch 入口强制 `READ COMMITTED`；冲突/竞争 helper 为 VOLATILE 并在锁后重验 | Isolation-level rejection and post-lock visibility tests |
| R-47 | P0 | 付款提交后才发现额外转账、相反 finality 或极端 canonicality 变化，但系统继续保持无告警 `PAID` | 上线前实现持续 Reconciler、MANUAL_REVIEW/商户通知和不可变 incident；v28 exact-only 明确不是生产放行 | Post-paid extra-payment/reorg reconciliation tests |
| R-48 | P1 | Schema/返回结构漂移被 Matcher 当作数据库暂时不可用而无限重试，隐藏账本约束故障 | 只有明确连接/超时/资源 SQLSTATE 和 transport error 可重试；未知 driver/Scan/constraint/ACL 错误 fatal stop | Error-classification and fatal-contract tests |
| R-49 | P1 | 证据态 down 虽被 SQL 拒绝，但迁移库已提前写入 dirty marker，扩大人工恢复风险 | Go runner 在跨越 V28 前只读预检 Allocation/Transaction/History/Outbox；证据存在时保持 `28:clean`，SQL 55000 守卫继续关闭竞态/绕过 runner | Evidence-bearing runner preflight and clean-version test |

## 15. 发布策略

### 15.1 环境

1. Unit/CI；
2. Integration Compose；
3. TRON 测试网或录制 fixture；
4. Staging；
5. Mainnet shadow；
6. Mainnet 小额限制；
7. Production。

### 15.2 Mainnet shadow

- 操作员审核并初始化固定 A/B cohort、独立性证据和起始 cursor；Watcher 通过
  数据库为两个固定 `DISCOVERY/BOTH` Provider Group 各选择一个 Endpoint 读取
  真实主网共同 solidified 前缀；
- 以 `OBSERVED/PENDING/UNMATCHED` 保存带 v27 双来源 witness/decision 的
  source-neutral 候选链事实、不可变 batch 与 finality probe；
- 不更新生产 Invoice、不发送 Webhook；
- 使用已知小额地址和独立第二 Provider/自建节点对账；浏览器页面只能辅助显示，
  不能作为机器真实性来源；
- 连续运行若干天，验证 cursor、lag、duplicate、遗漏、finality、Endpoint
  failover 和 restart；
- Mainnet shadow 通过不等于允许进入小额灰度；group-bound discovery collector
  隔离、reorg payment 处置、Matcher、Webhook 与 v27 read-only
  restore/Promotion Gate 仍必须先关闭。

### 15.3 小额灰度

- 仅一个内部 Store；
- 少量钱包；
- 单笔、每日、并发上限很低；
- 真实小额 exact、partial、overpaid、late 测试；
- 独立站测试环境收到真实 Webhook；
- 每一笔人工核对后再扩大。

### 15.4 扩容

按 Store、钱包和金额逐步提高。任何错误 `PAID`、无法解释 allocation、备份失败、Watcher 长时间 lag 或 Webhook 大量积压立即停止扩容。

## 16. 生产上线门槛

### 16.1 支付真实性

- [ ] 官方 USDT-TRC20 合约、Mainnet identity、6 decimals 固定并测试；
- [ ] receipt success、Transfer topic、地址、atomic amount、event index、block time 全验证；
- [ ] PAID 的每个 contributing event 都有两个不同 trust domain 的一致、未过期 finality 证明；同 group/单源/冲突不可放行；
- [ ] exact/partial/overpaid/multi/late/reorg/duplicate 全通过；
- [ ] 人工补单不能绕过 Chain Verifier；
- [ ] 共享地址歧义永不自动猜单，sender 不参与 V1 自动匹配；
- [ ] Wallet blacklist 为 fresh CLEAR；UNKNOWN/BLACKLISTED 不分配、不 PAID；已 paid 历史不被改写。

### 16.2 一致性

- [ ] Reservation、Transaction、Allocation 唯一约束；
- [ ] API/Watcher/Worker/Rate Ingestor 真实数据库角色不能直接修改受保护列或汇率证据表；所有合法转换经窄函数与 trigger；
- [ ] Invoice/History/Event/Outbox/finality evidence 原子提交，统一 invoice_version；
- [ ] Idempotency claim/quote/core commit 和 API/Worker/Watcher 任意提交点 kill 可恢复；旧 fencing owner 不能提交；
- [ ] Redis 清空不丢账、cursor、幂等和 Webhook；
- [ ] reissue 并发唯一、旧 attempt 迟付安全；reconciliation 无未解释差异。

### 16.3 安全

- [ ] API/Webhook/TOTP Secret AEAD+AAD、无明文 cache、撤销/Secret Version/DEK TTL/KMS 故障和轮换演练通过；
- [ ] refresh reuse 整族撤销、TOTP time-step 一次性、MFA/RBAC/CSRF/CSP/CORS 和专用限流启用；
- [ ] SSRF 矩阵通过且有出口纵深控制；
- [ ] 高风险操作 step-up、reason、Audit；
- [ ] unknown key dummy HMAC、重复头/走私、Rate Pair 绝对边界、Quote 锁价测试通过；
- [ ] Rate Source/Trust Domain 独立性、租约 fencing、freshness、evidence
  conflict、Secret reference/resolver 和 endpoint failover 测试通过；
- [ ] SAST/依赖/镜像/Secret/License scan 通过；
- [ ] 管理员钱包地址变更有告警。

### 16.4 运维

- [ ] 主机只开放受限 22、80、443；
- [ ] PG/Redis/内部服务无宿主端口；
- [ ] TLS、NTP、磁盘、cursor lag、Outbox、DLQ 告警实测；
- [ ] 加密异地备份成功；
- [ ] 从零/PITR/RPO Gap 恢复演练成功，orphan transfer 不自动归属；
- [ ] Chain Provider、Rate Provider/Ingress、Webhook、DB、证书 Runbook 完成；
- [ ] 固定镜像 digest 和 rollback 版本。

### 16.5 接入

- [ ] OpenAPI、PHP、Node、cURL golden vectors 一致；
- [ ] WooCommerce 只以 `payment.paid` 履约；
- [ ] Receiver delivery_id 去重、invoice_version 跳跃/PAID 后风险事件和独立发货 once-only 通过；
- [ ] USD/CNY/USDT/一种非稳定数字资产计价 E2E 通过；
- [ ] 商户理解 pricing amount 与 payment amount 的区别。

## 17. 仍需部署方确认的 P0 参数

架构已给安全默认值，实施开始前仍要把下列值固化到环境/ADR：

1. 生产域名、Cloudflare/证书方案；
2. 初始计价币种，以及每个 Rate Source 的独立经济所有者/`trust_domain`、
   Provider/Endpoint、Secret reference/rotation owner、poll/freshness/future
   skew/validity、故障阈值；每个 Pair 的绝对 min/max、最少独立来源数/偏差、
   markup、commit margin；
3. 至少两个不同运营 `trust_domain` 的 TRON Provider group（可含自建节点）、第三来源、API Key、QPS/配额；
4. 钱包数量、控制权验证/受控例外、blacklist check TTL、峰值 TPS、同 base 槽位和开放 Invoice 数；
5. 每 Store 使用 `SHARED_EXACT` 或 `EXCLUSIVE_ADDRESS`；
6. 尾数 step/range、Invoice TTL、late/reuse window；
7. Overpayment 默认 `MANUAL_ACCEPT` 还是显式 Store `AUTO_ACCEPT`；
8. KEK 保管方式、DEK 绝对 TTL、core/swap 策略及旧备份密钥保留；
9. PostgreSQL RPO/RTO、WAL/Standby、对象存储、Recovery Mode 审批和 creation receipt 是否启用；
10. Admin 访问方式（VPN/IP/Cloudflare Access）；
11. 运营主体司法辖区和数据/合规保留期限。

这些参数不会改变核心架构，但会改变容量、安全强度和上线验收值。
