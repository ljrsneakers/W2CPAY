# W2C Crypto Pay V1 架构设计基线

文档版本：`0.3.5`  
基线日期：`2026-07-31`  
范围：私有部署、多商户、多 Store、通用多货币计价、USDT-TRC20 非托管收款  
状态：A0 架构基线、A1 项目基础和主要 A2 租户安全边界已完成；A3 已接通
`POST /api/v1/payment-intents` 的多货币计价、可信报价候选、钱包/尾数分配、
两阶段幂等和首个 `PENDING` Invoice 创建切片。商户 HMAC/Nonce 同时保护认证
探针和创建路由，Worker 已运行 API Nonce 与过期未消费 Quote candidate 的有界
运行时证据维护，并通过数据库权威函数自动过期无资金证据的账单。v24 已增加受信任汇率 Provider/Endpoint/Pair Config、租约采集、
不可变 observation provenance 和独立最小权限数据库 principal；Go 侧已有
provider-neutral 的 Decimal、Source/Trust Domain、Endpoint failover、freshness、
evidence 和 duplicate/conflict primitives；`internal/rateproviders` 也已有
`COINBASE_EXCHANGE`、`KRAKEN_SPOT`、`MANUAL_FIXED` adapter 与离线测试。
`cmd/rate-ingestor` 已接通最小权限 DB repository、lease scheduler、adapter
runtime、入库/完成回报和健康 marker。当前只允许
`COINBASE_EXCHANGE`/`coinbase.com`、`KRAKEN_SPOT`/`kraken.com` 与
`MANUAL_FIXED`，且 `auth_scheme=NONE`；credential reference 与 SPKI pin
非空均 fail closed。当前没有真实生产网络联调、credential
resolver、生产 Source 注册/审批或预置行情来源。v25 又加入固定 TRON
Mainnet/官方 USDT 身份、安全 solidified RPC 原语，以及至少两个独立 provider
group 才能形成 `SATISFIED` decision 的 PostgreSQL finality 证据边界。
`internal/finalityattestor` 已有窄 PostgreSQL repository、严格 collector、
lease/concurrency runner library 和测试；`cmd/finality-attestor`、严格
config/process composition、readiness heartbeat 与 Docker binary 也已落地。
另有需操作员显式执行、且依赖既有独立 ACTIVE Provider Group 的 LOGIN 预配
SQL/shell/runbook。v26 已增加 owner-configured PostgreSQL cursor、版本/
generation-fenced window lease、严格完整区块/receipt/TRC20 验证、幂等链事实
持久化、不可变 discovery batch 与 finality probe 初始化；`internal/chainscanner`
和 `cmd/watcher` 已组成可运行 shadow discovery 进程。Watcher 只使用
PostgreSQL 与 egress，不依赖 Redis，不匹配 Invoice、不改支付状态、不产生
Webhook。v27 进一步固定两个 owner-reviewed Provider Group 的配对 cohort，
由同一受限 Watcher 对共同 solidified 前缀保存 A/B 追加式 block/event witness，
并产生 source-neutral union；相同 header 下的事件集合/计数差异成为
`DISPUTED`，header、parent 或不可变事件事实矛盾则不推进。这个层只提高遗漏和
伪造的可观测性。目标枚举绑定 exact lease；commit 用 cursor 的 last-committed
height/hash 复核重叠 block 或紧邻首块 parent 的历史连续性；正常 rewind
comparison 稳定 replay 不追加证据。这个层不是 finality quorum，也不证明两个
独立 collector 执行域。
当前已有默认关闭的 Compose Finality Attestor A/B 容器槽位、不同命名 DSN
Secret 和分开的 outward-facing bridge，但真实 Attestor 身份/DSN/宿主机出口
策略和 group-bound discovery collector 仍未完成。v28 已增加 DB-only
`cmd/matcher` 和 exact-only PostgreSQL 事务：只对已满足独立 finality、无后续
矛盾且能唯一命中当前 Invoice reservation 的单笔足额 Transfer 建立
`CONFIRMED` Allocation，并原子经过 `DETECTED→CONFIRMING→PAID`、History 与
Outbox。少付、多付、分次、迟付/取消后付款、reorg/额外付款 reconciliation 和
Webhook 投递仍不存在，因此仍不可用于真实收款或自动发货。
本文同时
包含后续阶段的强制目标，
不能把架构要求等同于当前已实现能力

## 1. 文档导航

| 文档 | 覆盖内容 |
|---|---|
| [01-requirements-and-decisions.md](01-requirements-and-decisions.md) | 完整需求分析、范围、系统不变量、技术选型和关键架构决策 |
| [02-system-and-flows.md](02-system-and-flows.md) | 系统架构图、模块边界、支付数据流、链监听流、安全边界 |
| [03-data-model.md](03-data-model.md) | ER 图、字段类型、索引、约束、事务和数据保留策略 |
| [04-api-and-state-machine.md](04-api-and-state-machine.md) | API 清单、认证签名、幂等、Webhook 契约、账单状态机 |
| [05-project-and-deployment.md](05-project-and-deployment.md) | 项目目录、进程边界、Docker/Nginx 网络、配置、备份和运维 |
| [06-phase-one-plan-and-risks.md](06-phase-one-plan-and-risks.md) | V1 任务分解、依赖、测试、上线门槛、风险与待确认项 |
| [07-security-review-closure.md](07-security-review-closure.md) | 审计 H/M/L 整改决策、数据库强制边界和生产放行证据 |
| [08-api-key-lifecycle.md](08-api-key-lifecycle.md) | API Key 创建一次显示、AEAD/KEK keyring、CAS 吊销与轮换边界 |
| [09-merchant-api-authentication.md](09-merchant-api-authentication.md) | 商户 API 五头签名、raw target、dummy HMAC、IP/Timestamp/permission、PostgreSQL 权威 Nonce 与 Worker 清理 |
| [过期运行时证据维护运行手册](../operations/api-nonce-purge.md) | API Nonce 与 Quote candidate 的组合清理、调度配置、锁、健康、退避、故障处置和回滚 |
| [未付款账单自动过期运行手册](../operations/invoice-expiry.md) | 数据库权威过期、Worker 最小权限、并发协调、健康、故障处置和验证 |
| [Rate Ingestor 受信任汇率运行契约](../operations/rate-ingestor.md) | 当前/规划能力、Source/Endpoint、租约、freshness、证据、Secret reference、故障和上线 Gate |
| [Finality Attestor 身份预配运行手册](../operations/finality-attestor-provisioning.md) | 独立 Provider Group 前置条件、purpose-specific LOGIN 显式预配/轮换、Secret 传递和失败关闭边界 |
| [Finality Attestor A/B Compose 运行说明](../operations/finality-attestor-compose.md) | 默认关闭 profile、独立 DSN Secret 槽位、A/B outward-facing bridge、宿主机出口门禁与启停 |
| [TRON Shadow Discovery Watcher 运行说明](../operations/tron-shadow-watcher.md) | v26 cursor 初始化、严格发现边界、readiness、Provider failover、告警、SQL027 与当前生产阻断项 |
| [TRON Dual-source Discovery 运行说明](../operations/tron-dual-source-discovery.md) | v27 固定 A/B cohort、配对 lease、共同 solidified 前缀、追加 witness、union/dispute、独立性审核及与 v25 finality 的隔离 |

## 2. 架构摘要

W2C Crypto Pay V1 采用“模块化单体 + 五类通用运行进程 + 按 Provider Group
隔离的 Finality Attestor 实例”的目标边界：

1. `api`：商户 API、Checkout API、管理 API、认证和查询；
2. `watcher`：当前只做 TRON shadow discovery：领取 PostgreSQL 权威的配对
   cursor window，分别验证固定 cohort 的 A/B 来源，在共同 solidified 前缀保存
   追加 witness 和 source-neutral union，初始化 finality probe、原子推进
   cursor；不做 Invoice 匹配、付款状态迁移或 Webhook。一个 Watcher 同时读取
   A/B，因此这个双来源层不是独立 collector quorum；
3. `worker`：当前组合清理过期 Merchant API Nonce 与未消费 Quote candidate、
   自动过期无资金证据的账单，并运行 Webhook 投递/验证与 fulfillment hold 调度；
   Telegram 仍是后续能力；
4. `rate-ingestor`：在独立网络与数据库权限边界中 claim 到期 Pair，调用经审核
   的行情 Endpoint，经数据库函数保存受信 observation 并报告 endpoint 健康。
   当前已有配置、Compose、数据库契约、三种 adapter、repository/scheduler 和
   可运行进程；生产注册/审批与真实网络联调仍未完成，不能据此宣称已上线真实
   市场行情。
5. `matcher`：使用专用 `w2cpay_matcher_login`，只连接 PostgreSQL，并只执行
   finality batch 与 finalized exact-match 两条受控函数；不读取 Redis、链
   Provider、JWT、KEK、API/Webhook Secret，也没有网络出口。当前只实现单笔
   足额、exact-only 的 V28 事务，不处理少付、多付、分次、reorg 或额外付款；
6. `finality-attestor`：每个独立 Provider Group 使用独立 `session_user`、进程、
   Secret 和受限出口采集 TRON finality evidence。当前已有可复用
   `internal/finalityattestor` library、数据库函数、显式身份预配工具，以及
   已测试的单进程 `cmd`/配置/heartbeat/Docker binary。Compose 的显式
   `finality-attestors` profile 已提供 A/B 两个容器槽位、不同命名 DSN Secret
   和分开的 outward-facing bridge，但默认关闭；Provider Group、LOGIN、DSN、
   宿主机目的地址 allowlist 与独立性证明仍须由操作员完成。

这些进程共享同一个 Go 代码库和 PostgreSQL 数据模型，但分别构建、部署和伸缩。
PostgreSQL 是账单、交易、汇率 observation、状态和任务事实的唯一权威来源；
Redis 只承担 Asynq 队列、限流、短期缓存、SSE 通知和加速型防重放。任何影响
资金判断的状态都不能只存在 Redis。

Pricing Currency Registry 的 `kind` 同时支持 `FIAT` 与 `CRYPTO`；它表达订单
计价单位，不等同于 settlement asset。链上实际收款资产由独立的
`chain.chain_assets`/`payment_method` 维度选择，V1 才限定为 USDT-TRC20。

### 2.1 当前 A1/A2/A3 与 A5 discovery/finality/matcher slice 落地快照

截至本基线日期，仓库已落地 `000001`–`000028` 迁移、9 个隔离的通用数据库
LOGIN principal（API、专用 Auth、bootstrap、Watcher、Worker、read-only、
backup、Rate Ingestor、Matcher）和 1 个由操作员创建 purpose-specific LOGIN
的 Finality Attestor capability、Go API/Worker、可运行的 TRON shadow Watcher、
Rate Ingestor 与 DB-only Matcher，以及
`internal/finalityattestor` repository/strict collector/runner library 和可构建
的 `finality-attestor` 单进程 binary，
以及 Nginx→API 专用
`api-proxy /29` 信任网络。API 进程使用独立的业务池与 Auth 池；staging/
production 强制两者连接同一 PostgreSQL 实例/数据库，并分别使用
`w2cpay_api_login` 与 `w2cpay_auth_login`。

`000007` 固化 bootstrap singleton；`000008`–`000010` 建立 Session、
refresh rotation/reuse compromise、credential version、TOTP challenge 和
replay fence；`000011` 进一步将认证窄函数移到无表 DML 的 Auth capability，
使用 hash-only 的 256-bit pre-auth/client-binding carrier，并由单一数据库
函数原子完成 timestep/challenge 消费和 Session 创建。`000012` 以 presented
token hash 为唯一旧 refresh 证据，由 PostgreSQL 在锁内解析 Session/Family
scope；USED、已 replacement 或 REVOKED carrier 会原子 compromise family。
数据库返回受 Session 绝对期限约束的实际 refresh expiry，pre-auth 与
refresh/Cookie expiry 都规范为 UTC 整秒。`000013` 再以 presented refresh
hash 作为唯一 logout carrier，由 PostgreSQL 按 Session→token 锁序解析 scope；
ACTIVE/USED/REVOKED/EXPIRED carrier 都只能撤销自己的 Session，重复 logout
幂等且不会升级为 refresh replay compromise 或重复写终态事件。
`000014` 再增加永久的初始管理员 MFA enrollment singleton，以及仅
bootstrap capability 可执行的离线 TOTP load/activate 窄函数；激活会递增
`credential_version`、使未完成登录失效并撤销旧 Session/token，永久 marker
写入后不能重开该路径，已使用的数据库也拒绝该迁移 down；`SQL012` 与 Go
migration 集成测试覆盖 ACL、一次性、并发和 down 的 fail-closed 行为。
`000015` 再把 Session 绑定到创建时的 `credential_version`，升级时撤销既有
活跃 Session，并只授予 API capability 窄
`validate_admin_access_session`；凭据版本变化会在下一次 access 校验或
refresh 时拒绝旧 Session，Auth capability 不获得该访问函数。`SQL013` 覆盖
列/trigger、精确 ACL、迁移重认证边界和实时凭据撤权。
`000016` 增加 hash-only 的管理员 Step-up challenge 与独立一次性 grant。
challenge/浏览器 binding/最终 proof 都使用独立 256-bit carrier；TOTP
timestep、challenge 完成和 grant 创建原子提交。grant 绑定 user、Session、
IP、action、内部 resource UUID 与最终请求摘要，runtime 不能直接读取 grant
表，也不能调用 owner-only 消费函数。`SQL014` 覆盖尝试耗尽、TOTP replay、
请求篡改、回滚、精确一次消费、凭据版本变化和旧人工复核入口撤权。
`000017` 再撤销 API 对 Tenant 表的直接 DML、API Key Secret 全表读取和直接
Audit INSERT，仅保留 allow-listed API Key metadata 列读取，并对 Secret
material、fingerprint、数组与 lifecycle 增加规范约束；其 down 也不会恢复宽
权限。`SQL015` 覆盖 relation/column ACL、真实 runtime denial、约束和未扩展的
Step-up registry。
`000018` 在不恢复这些直接权限的前提下，新增 `merchant.create` 和
`store.create` 的表驱动 Step-up action、哈希幂等 receipt，以及两个 owner-owned
create-only 函数。函数把 proof 消费、实时 Session/credential/RBAC 复核、
幂等 claim、固定 `DISABLED` 的资源创建和 Audit 放在一个事务；`SQL016` 覆盖
ACL、重放/冲突、并发唯一约束与竞争分支、撤权、FIAT/CRYPTO pricing 和继续
禁止直接 DML/Secret 读取。
`000019` 再增加 Merchant/Store bigint version、不可变管理员命令响应快照，
以及 `merchant.update_configuration`、`merchant.activate`、
`store.update_configuration`、`store.activate` 四个表驱动 Step-up action。
核心配置 PUT 只允许 `DISABLED` 行并使用 expected-version CAS；activate 只
允许 `DISABLED → ACTIVE`，其中 Merchant activate 仅限 Platform，Store
activate 还锁定并验证父 Merchant 已 `ACTIVE`。首次执行把 proof、实时 RBAC、
父子资源锁、版本变更、Audit、幂等回执和快照放在一个事务；重放重新验证实时
授权和原 consumed grant，再返回不可变快照。状态默认值改为 `DISABLED`，但
`ACTIVE` 仍不是支付就绪证明。
`000020` 增加两个 API Key 生命周期命令：create 以 Store UUID 绑定 Step-up，
只允许父 Merchant/Store 同时 `ACTIVE`；revoke 以 API Key UUID 绑定 Step-up，
不依赖父状态并执行 bigint version CAS。Go 在事务外生成 API Key UUIDv7、
issuance UUIDv7、20-byte Base32 key ID 和 32-byte Secret，使用独立外部 KEK
keyring 派生的 AES-256-GCM key 加密完整 carrier；数据库只接收/约束 v1
envelope 和公开 metadata。只有数据库返回本次精确 `CREATED` issuance 才允许
首次 `201` 披露 `api_secret`，幂等 replay 永远只返回原始 metadata 快照。
`000021` 在不恢复 API Secret 直接 `SELECT` 的前提下，新增 eligible-only
credential lookup、PostgreSQL 权威 Nonce consume 和 Worker 有界清理函数。
lookup 使用数据库时间和可信客户端 IP 复核 Merchant/Store/API Key 状态、
expiry 及 Store/API Key IP 规则交集；有效 HMAC 后再按
Merchant→Store→API Key `FOR SHARE` 锁序复核绑定并写唯一 Nonce。Redis 只缓存
PostgreSQL 已持久化的 replay 事实，不能替代数据库放行；`SQL019` 覆盖 ACL、
eligible/ineligible Secret 投影、时间/IP/version 竞态、fresh/replay/forbidden、
有界清理、runtime 直接访问拒绝和 v21→v20→v21 回环。
`000022` 增加 PaymentIntent 创建的数据库事实边界：Tx-A 在报价和 Checkout
token 生成前 claim Store-scoped idempotency receipt，Tx-B 通过
owner/generation fence 原子完成钱包行锁轮询、唯一金额尾数、Quote/PaymentIntent/
Invoice、reservation、状态历史、Outbox 和不可变 replay projection。调用方
不能直接写账单、历史、Outbox 或 reservation；`SQL020@v22` 覆盖 `FIAT`、
`CRYPTO` 和 identity 计价、并发唯一性、资格/容量/日限额、冲突/重放及回滚。
`000023` 增加 PostgreSQL 权威的 quote-candidate 边界：订单计价币种无论
`FIAT` 或 `CRYPTO` 都经过同一个 rate-pair 策略，按独立 source/trust domain
验证时效、绝对上下界、最大偏差、markup 与 Decimal 舍入；USDT→USDT 使用显式
identity quote。API 无原始 observation 表权限，Invoice 提交时仍必须验证并
消费数据库候选快照，不能直接传入自造 rate/source/amount；`SQL021@v23`
覆盖 ACL、多源聚合、配置/证据漂移、报价伪造和一次消费。窄
`pricing.lock_payment_intent_quote_dependencies_v1` 按确定顺序对 Pair、Chain
Asset、Currency 与 Observation 取得 `FOR SHARE`，使配置更新/撤销与候选消费
串行化。Tx-B 在依赖锁后、核心 mutation 前、核心函数返回后三次刷新
`clock_timestamp()` 并执行期限/commit-margin 栅栏；最后一关失败以 `40001`
回滚刚写入的 Quote/Invoice/Outbox。数据库还提供 Worker-only 的
`pricing.purge_expired_payment_intent_quote_candidates_v1(integer)`，以
`FOR UPDATE SKIP LOCKED` 有界删除过期且未消费的 `ACTIVE` candidate，保留
已消费 candidate 与 Quote provenance。
Worker 已实际接入两类过期运行时证据清理：每批使用同一个
transaction-scoped advisory lock，并在同一事务依次调用 API Nonce 与 Quote
candidate purge；两个数据库函数分别以 `FOR UPDATE SKIP LOCKED` 选取候选并
返回独立删除计数。任一类达到 batch size 都继续下一批；第二个函数失败或返回
越界计数时整个事务回滚。显式事务按 context deadline 设置本地
`statement_timeout`，取消时用独立 cleanup context rollback。未取得锁只记录
peer observation 并短抖动重试，不刷新成功时间。单轮批次数有上限，短暂错误
full-jitter 退避，SQLSTATE class `42`
（含 `42501`）及 schema/结果契约错误立即退出。Worker 在首次尝试完成后才启动
heartbeat，并仅在 PostgreSQL、Redis 与调度器 freshness 都健康时刷新 marker；
Redis 启动或运行故障不停止 PostgreSQL purge，恢复后 marker 自动转健康。
当前没有 `GET /health/worker` HTTP 路由。

`000024` 增加 `pricing.rate_providers`、`rate_provider_endpoints`、
`rate_provider_pair_configs` 与 `rate_provider_runtime_states`，并把
`exchange_rate_observations` 收敛为 REGISTERED_PROVIDER provenance。Rate
Ingestor principal 只能执行 claim、complete 与 ingest 三个窄函数；Provider、
Endpoint、Pair Config 的身份、`trust_domain`、租约 generation、freshness
边界和证据哈希由数据库派生或验证，运行时不能直接写表。Endpoint 中只保存
不透明 `credential_secret_ref`，不保存 Secret material。旧 LEGACY ACTIVE
observation 在升级时自动撤销，不能继续参与新报价。Coinbase Exchange、
Kraken Spot 与 Manual Fixed adapter 已有离线实现，并由 `cmd/rate-ingestor`
通过窄函数完成 claim、采集、ingest 和 complete。Provider event ID 与内容
fingerprint 分离：同事件同内容可重放、同事件异内容冲突、同 timestamp 的不同
trade ID 可并存，Kraken cursor 不作为 evidence；Secret reference resolver、
生产 Source 注册/审批和真实网络联调仍未实现。
`SQL022@v24` 已在 PostgreSQL 16 验证 ACL、租约/重放/冲突、撤证、角色图和
隔离 down/up；恢复/Promotion 另运行 `SQL023`，要求 Rate Ingestor capability
除当前库 CONNECT、`pricing` USAGE 和三函数 EXECUTE 外无任何应用 ACL、对象
ownership 或额外有效应用 routine EXECUTE。

`000025` 增加固定 TRON Mainnet checkpoint、官方 USDT-TRC20 身份、
provider-group-bound Attestation、至少两组一致 quorum Decision、不可变 evidence
和 transaction/allocation finality guard。`SQL024@v25` 验证其迁移与并发/防绕过
边界；当前 clean-v28 恢复/Promotion 运行只读 `SQL025` finality 审计和
`SQL032` Matcher capability 审计。`SQL032` 同时验证 exact clean-v28、
Matcher/Watcher 分权、V27 discovery 保留边界、V28 Allocation evidence 列、
READ COMMITTED/锁后重验和 exact-only 函数契约。历史 exact-v27 `SQL030`
只用于 V27 审计，不进入 V28 restore。Go
`internal/finalityattestor` 已通过窄函数 repository claim/ingest/complete，
使用严格安全 RPC collector 投影受限 evidence，并由 runner 执行 lease、
并发上限、失败分类、complete 和健康快照；它从不评估 quorum 或改变支付状态。
`cmd/finality-attestor` 已把这些能力与严格配置、最小 PostgreSQL pool、
readiness heartbeat、进程加固和有界退出组装，并由 Dockerfile 构建 binary；
staging/production 只接受 `w2cpay_finality_*_login`，且该进程没有 Redis 或
配置加密密钥依赖。Readiness 将 claim poll 与 Provider observation 分开：
启动/空 claim 不建立 Provider 健康，Provider failure 后的熔断空队列也不能
恢复绿色；只有后续无 Provider failure 且成功 `INGESTED/REPLAYED` 的真实
observation 才能恢复。没有 due probe 的新实例或长期空闲实例会保持/最终变为
not-ready，这是保守可用性限制，不能反向解释为 Provider 已健康。
专用 [`db/provision-finality-attestors.sql`](../../db/provision-finality-attestors.sql)
、[`deploy/postgres/provision-finality-attestors.sh`](../../deploy/postgres/provision-finality-attestors.sh)
和[运行手册](../operations/finality-attestor-provisioning.md)可在 clean-v25、
clean-v26、clean-v27 或 clean-v28
数据库已登记至少两个经审核的独立 ACTIVE Provider Group 后，由操作员显式
创建/轮换 group-bound LOGIN。迁移、通用 provision、restore/promotion 和
Compose 都不会自动执行该操作。Compose 只有默认关闭的 A/B 容器槽位、不同
命名 Secret 与分开的 outward-facing bridge，不生成身份/DSN，不强制目的地址
allowlist，也不证明 Provider 独立。预配 manifest 是完整权威 `ACTIVE` 集合；
遗漏身份终态 `REVOKED`，既有 `DISABLED/REVOKED` 不能静默恢复。接收 Secret 前
只验证 direct superuser 和 `max_prepared_transactions=0`，manifest/密码只进入
temporary non-WAL 表。Phase F 先提交所有 `datallowconn=true` 数据库上的
CONNECT/membership 与 capability runtime-function fence、遗漏身份 `REVOKED`，
再按更保守的规则终止 capability、managed identity 及其递归入向 membership
闭包中的会话，不论边上的 `INHERIT`/`SET ROLE` 选项；Phase Q
持 role-catalog 锁提交
`NOLOGIN`/无密码安全姿态。Phase A 才验证 exact capability、ownership、ACL 与
跨库隔离，并只恢复当前库 capability `CONNECT`；所有其他可连接数据库（包括
`template1`）仍必须拒绝，只有 `datallowconn=false` 豁免。普通 self-ALTER
由 F/Q 收敛且不单独阻止 A；unexpected capability ACL、managed-LOGIN object
ownership 与连接边界漂移只阻止重新激活。候选 membership/密码/LOGIN 也必须在
最终 verifier 成功后
才能随 Phase-A 事务持久化。pre-F trusted-control gate 从 capability/managed
identity 种子递归计算可通过实际 `INHERIT`/`SET ROLE` 入向到达它们的
session-authority 闭包，再检查该闭包向外可继承/SET 的角色；任一可达角色有高权
属性或为数据库 owner，或 capability 已有 object ownership，均属于
trusted-control-plane compromise。普通 proxy 只有 `LOGIN`/`CONNECT` 不会触发
该拒绝，但 Phase F 仍会终止其会话。工具不自动接管，须外部隔离并由第二
privileged admin 修复。预配不
依赖 advisory lock；部署必须外部串行化，同 manifest 并发轮换为
last-writer-wins。该 postmaster 参数还须
由部署配置和重启后监控持续硬钉；除 migration/provision 检查外，runtime 会在
每个 claim 前复核 2PC 设置、session/current user 一致性与 capability
membership，漂移时 fatal stop。
破坏性 `SQL026` 覆盖 Phase-F fence/self-alter containment、Phase-Q
capability/identity quiescence、`datallowconn=true`（含 `template1`）跨库边界、
旧 advisory key 不影响流程、capability/proxy-session、managed-LOGIN
ownership fail-closed/recovery、authoritative A/B→A/C，以及出向
B→NOLOGIN CREATEROLE、入向 NOLOGIN CREATEROLE→B 两条 graph-aware pre-F
拒绝路径；后两者保持 A/B ACTIVE/LOGIN/membership 未变，不代表 superuser、
database-owner 或 capability-object-owner 动态 fixture 覆盖。`2026-07-31`
fresh PostgreSQL 16.14 `_005` 的 SQL024→SQL025 pre→SQL026→SQL025 post 全序列
已逐项 PASS，测试容器/网络/匿名卷已清理。
clean-v27 专用库的完整 SQL026 也已 PASS；同库后置 SQL025/SQL030 均 PASS，
证明 Attestor A/B→A/C 轮换未扩大 v27 discovery ACL/函数/角色，测试容器已删除。
clean-v28 PostgreSQL 16 专用库的 SQL026 亦已 PASS；重新 provision Matcher 后
SQL025/SQL032 与全新独立集群 archive restore 均已通过。
`000026` 在上述 finality 边界前增加 shadow discovery ingestion：owner 配置
`chain_scan_cursors` 起始高度；Watcher 只能调用四条
`list/claim/commit/fail` 窄函数，不能直接读写 cursor、wallet、transaction、
probe 或 payment 表。claim 固定官方 TRON Mainnet USDT 资产，快照所有登记钱包
目标并选择版本绑定的 `DISCOVERY/BOTH` Endpoint；Go `internal/chainscanner`
使用 `internal/blockchain/tron` 的严格 head/block/receipt 读取，要求连续完整
窗口后才提交。commit 在一个事务重验租约、目标集合、Provider 配置、manifest、
事件顺序与唯一性，保存候选链事实和不可变 batch，为所有合格 Finality Group
初始化 probe，并推进 PostgreSQL 权威 cursor。相同 batch/evidence 可重放，
同一键冲突、配置/目标漂移或任一不完整区块都不写事实也不推进。Watcher
readiness 必须先有至少一次完整窗口提交；后续 caught-up head 只能续期既有健康，
不能建立初始绿色。Redis 不参与该进程。

`SQL027@v26` 是会持久化固定 fixture 的历史 destructive isolated-database 回归，
覆盖 ACL、fencing、atomicity、replay/conflict、目标集合竞态和 Endpoint
failover；它不进入 restore/promotion。历史 v26 Restore/Promotion 要求
clean-v26，复用只读 `SQL025` finality 审计并运行只读 `SQL028` discovery
审计。Finality
Attestor 身份预配及其 destructive SQL026 harness 支持 clean-v25/v26/v27/v28，但仍须
操作员显式执行并完成目标版本回归；不能用 SQL027 代替只读恢复审计。

这些能力仍不会自动形成两份独立链证据或匹配账单；单一 discovery Provider
还可能给出内部自洽但删减的视图，reorg reconciliation 也未完成。因此 v26
不能作为真实资金上线证据。

`000027` 将发现边界升级为 owner-reviewed 固定 A/B Provider Group cohort：
一次 PostgreSQL lease 同时绑定 cohort/review/config、两套
group/provider/endpoint identity 和一个钱包目标快照；同一个受限 Watcher
只扫描两端共同 solidified 前缀。数据库追加保存每来源 block/event witness，
同 header 下 transaction/event-set 完整性差异形成 source-neutral union 并记
`DISPUTED`；solidified header、不可变 event fact 或同 group 历史 witness
漂移形成冲突证据且不推进 cursor。target list 只能在 exact paired lease 内
枚举；last-committed height/hash 通过重叠 block hash 或紧邻首块 parent hash
强制 committed-history continuity（覆盖 `rewind=0`/V1 migration）；正常
comparison 使用稳定 replay identity 防止重复追加证据。`SQL029@v27` 是仅限
disposable 数据库的破坏性回归；历史 V27 restore/promotion 使用不写 fixture
的 `SQL030`，当前 V28 restore 已由 `SQL032` 取代。

该设计提升删除/伪造差异的可观测性，但 A/B 仍由同一个 Watcher
LOGIN/process/egress 读取，既不证明两个独立 collector 执行域，也不构成
finality quorum。任何付款终局仍只接受 v25 group-bound Finality Attestor
证据。V28 只把 `SHARED` discovery 当成额外的 fail-closed 前置条件，不给它
finality 票数；在 discovery 能降低/替代独立 finality，或被宣称为独立 collector
证据前，必须完成 group-bound collector/principal、出口隔离和故障注入回归。

`000028` 增加专用 `w2cpay_matcher` capability、V28 Allocation 证据列和两个
Matcher wrapper。Go `cmd/matcher` 每个周期先有界评估待处理 finality，再调用
finalized exact matcher；两个入口都强制 `READ COMMITTED`，业务选择、锁、锁后
证据复核和写入全部由 PostgreSQL 完成。匹配只使用 settlement 的官方
USDT-TRC20 资产、目标地址、链上原子金额、区块时间、当前 Invoice/reservation、
双独立来源 `SATISFIED` decision、V27 `SHARED` discovery 与新鲜 `CLEAR`
钱包合规证据；`FIAT/CRYPTO` pricing currency 和计价金额不参与匹配。成功事务
绑定 reservation、discovery batch、finality decision、compliance check、
`match_contract_version=1` 与 32-byte evidence hash，并写
`CONFIRMED` Allocation、连续状态历史和 Outbox。当前没有少付、多付、分次支付、
迟付/取消后付款、reorg 或已支付后额外付款 reconciliation，也没有 Webhook
delivery worker；这些缺口和真实 Attestor/collector 运行边界使 V28 仍不能生产。

纯 Go 短期 access token、随机 refresh carrier、Argon2id/TOTP/AEAD、组合
MFA/refresh POST+精确 Origin+双提交 CSRF validator、fail-closed
Platform/Merchant evaluator、实时 PostgreSQL grant resolver 与 Redis 原子
多维限流 primitive 已落地。八个管理员浏览器端点（CSRF、login、MFA verify、
hash-only refresh/logout、经过 access token、API-pool 实时 Session
校验和实时 RBAC/角色快照的 `GET /api/admin/v1/me`，以及 Step-up
challenge/verify）已接入 Gin/API runtime。基础认证与 `/me` 的完整真实
PostgreSQL/Redis HTTP E2E 已通过，Step-up 的数据库、服务和 HTTP 安全测试已
通过。普通 `/me` 不要求额外 permission；
受保护 middleware 也支持资源路由声明精确 Platform/Merchant permission，
撤销账号、Session、角色、binding 或 grant 在下一请求生效。Auth pool 仅用于
login/MFA/refresh/logout 和 Step-up credential 操作。CSRF bootstrap 当前只
支持 same-origin，因此 Admin
前端/API 必须同源。仅初始 Super Admin 的 bootstrap-only、本地交互式一次性
TOTP enrollment 已落地；Step-up challenge/verify 与一次性 grant 签发边界也
已落地。

A2 已接通六个 Merchant、Store 与 API Key metadata GET 路由，以及
`POST /api/admin/v1/merchants` 和
`POST /api/admin/v1/merchants/{merchant_no}/stores` 两个 create-only 路由、
两个 Merchant/Store 核心配置 PUT、两个显式 activate POST，以及 API Key
create-once/CAS revoke 两个 POST。
每个 GET 使用
Bearer access token、实时 Session/RBAC，并在同一资源 SQL 中应用服务端解析的
Platform/Merchant scope；越权和不存在统一隐藏为 `404`。列表以
`merchant_no`、`store_no` 或 `key_id` 作为公开游标，响应不返回数据库 UUID、
API Secret 密文、nonce、hash 或密钥版本；pricing currency metadata 同时支持
`FIAT` 与 `CRYPTO`。八个写端点还要求同源 CSRF、独立 Step-up proof/binding、
严格 raw-body 绑定和哈希 `Idempotency-Key`；Merchant/Store 初始状态只能是
`DISABLED`，配置 PUT 只能替换 `DISABLED` 核心字段，activate 只允许
`DISABLED → ACTIVE`。API Key create 额外要求父 Merchant/Store 均为
`ACTIVE`；revoke 在父对象停用时仍可执行。pricing currency 同样可为 `FIAT` 或 `CRYPTO`，并独立于
settlement network/asset。真实 PostgreSQL/Redis HTTP E2E 已验证两个 Merchant
的读隔离，以及两个独立登录和 Step-up 会话对相同 `expected_version` 的并发
CAS；Merchant/Store 四个版本化 mutation、API Key 首次 Secret 披露与
metadata-only 重放、CAS revoke、不可变重放、实时 RBAC 撤权和公开响应脱敏
均已通过。
常规/后续管理员 MFA enrollment、恢复码、离线重置、Merchant/Store 的
suspend/disable/resume、品牌/URL/Origin/IP/Webhook/settlement 配置，以及
API Key grace/version-table rotation 仍未实现。商户 HMAC/Nonce 已接通
`POST /api/v1/auth/probe` 与 `POST /api/v1/payment-intents`：支付接口要求五个
单值认证 Header、`Idempotency-Key` 和 `payment_intent.create` 权限，可创建
初始 `PENDING` Invoice，但不能表示付款成功。v21 轮换仍只能创建新行、切换
调用方后 CAS 吊销旧行；
不允许无审计地原地替换密文。

非 identity 汇率的 Secret resolver、生产 Source 注册/审批、真实网络联调与
生产持续摄取，Checkout 公共查询与状态页面、TRON 双独立来源 Attestor 的
真实 Provider Group/身份/DSN/宿主机出口规则、独立 discovery collector 执行域、
少付/多付/分次/迟付、Webhook Endpoint 管理 API、正式后台和收银台仍是后续阶段
任务。V28 已有经过严格证据重验的 exact-only 数据库 Matcher；V29 已有付款后
reorg/额外精确转账 Reconciler 与 fulfillment hold Outbox；V30 已实现持久化
Webhook Event/Delivery/Attempt、Worker HTTPS Dispatcher、HMAC、重试和 SSRF
安全边界；V34 已实现 `PAID` 后 Hold、Store HMAC ACK、拒绝/超时人工复核和持久
告警；V35–V36 已实现 Receiver 参考、WooCommerce 安全插件与隔离真实 HTTP E2E，
但尚未完成生产商户域名、外网 TLS、进程 kill/队列接管和不可逆业务故障演练。
现有同一 Watcher 内的双 Provider Group discovery、finality 协议/数据库边界、
采集 runtime、显式 Attestor 身份预配工具和默认关闭的 Compose A/B 槽位尚未形成
生产运行闭环，当前代码不得用于真实收款或自动发货。

## 3. 核心安全结论

- 收款资金直接进入商户提供的公开 TRON 地址；平台没有转账能力。
- `PAID` 必须由“官方 USDT 合约 + 正确收款地址 + 成功 Transfer + 精确原子金额 + 两个独立信任域的一致终局性证明”共同证明；任何单一 Provider 都不能独自放行。
- 汇率 `Source` 表示一个独立经济来源及其 `trust_domain`；同一 Source 下的多个
  Endpoint 只能做故障切换并且只计一次。Provider 响应、Merchant 输入和
  Endpoint metadata 都不能自行声明受信身份，也不能用同源镜像充当多来源仲裁。
- API Secret 和 Webhook Secret 不能只做密码式单向哈希：HMAC 需要服务端持有原密钥。数据库保存带版本的 AEAD 密文和指纹，主加密密钥通过 Docker Secret/KMS 注入且不进入数据库。
- V1 不缓存 API/Webhook/TOTP Secret 明文；未知 Key 使用进程内 dummy secret 完成 HMAC 路径且不访问 KMS。Quote 只在创建提交前失效，Invoice 创建后金额锁定。
- 全系统只使用 `invoice_version` 表示外部 Invoice Aggregate 版本，金额、Allocation、状态、review 和公开交易摘要变化都递增。
- Webhook URL 只能选择 Store 预注册并验证过的 HTTPS 端点；每次发送都重新解析 DNS、验证目标 IP，并将连接固定到已验证 IP，防止 DNS rebinding 和 SSRF。
- 运行时数据库角色没有直接修改 Invoice 受保护字段的权限；状态只能经受控数据库函数变更，并与历史、审计和 Outbox 原子提交。
- 同一地址同时承载多张账单时，少付或多付不一定能唯一证明属于哪张账单。系统
  绝不按“最接近金额”猜测；V28 只自动分配唯一的 finalized exact candidate，
  少付、多付和歧义交易保持未匹配。自动创建/推进人工复核案件仍是后续能力。

## 4. V1 默认决策

| 决策 | V1 基线 |
|---|---|
| 后端 | Go `1.26.x`、Gin、pgx、sqlc |
| 金额 | API 全部字符串；链上金额以原子单位整数为事实值；订单计价、报价与汇率使用高精度 Decimal；PostgreSQL `NUMERIC` |
| 数据库 | PostgreSQL 16，UTC `timestamptz` |
| 队列/缓存 | Redis 7 + Asynq；PostgreSQL Transactional Outbox 防止丢任务 |
| 前端 | Vue 3、TypeScript、Vite、Pinia、Vue Router、Element Plus、Axios、ECharts |
| 链确认 | TRON Mainnet；官方 USDT-TRC20；两个不同 `trust_domain` 对同一 solidified 交易达成一致才满足终局性 |
| 监听 | 5 秒基础周期、提供方故障切换、分页、超时、回退重扫、唯一索引去重 |
| 支付状态 | 状态机严格控制；链重组只允许系统执行受限回退 |
| Checkout | 256-bit 随机 token；数据库用 SHA-256 查找，并以 AEAD 密文支持授权幂等重取；短轮询为基线，可加 SSE |
| API | HMAC-SHA256、5 分钟时间窗、持久化 Nonce、强制 Idempotency-Key |
| Webhook | HMAC-SHA256、事务 Outbox、7 次计划发送、稳定 `delivery_id` 去重 |
| 部署 | Docker Compose + Nginx；公网只开放 22/80/443；数据库和 Redis 无宿主机端口映射 |

Go 官方当前稳定版本可从 [go.dev/VERSION](https://go.dev/VERSION?m=text) 核验；实现阶段只固定到当时仍受支持的最新补丁版本，不在架构文档中永久钉死补丁号。

## 5. V1 成功标准

- 同一 Store 的重复创建请求可证明地幂等；
- 并发创建不会产生相同的“地址 + 网络 + 资产 + 合约 + 精确金额”有效保留；
- 同一链上 Transfer 事件最多被有效分配一次；
- 服务重启、Redis 短暂故障、提供方分页重复或回退重扫均不会重复记账；
- 未最终确认、失败交易、错误合约、错误地址和无法唯一归属的转账均不能触发 `payment.paid`；
- Webhook 可验证、可审计、可重试，接收方可按稳定 `delivery_id` 去重；
- 关键支付模块自动化测试覆盖率不低于 80%，并通过并发、故障和 SSRF 测试；
- 生产环境完成备份恢复演练、密钥轮换演练和 watcher 断点恢复演练。

## 6. 进入相应实现/生产阶段前的 P0 决策

架构给出了安全默认值，但下列部署参数必须在相关功能实现或生产放行前确认并
写入配置基线；它们不阻止 A1 工程骨架和数据库安全基线继续开发：

1. 生产域名与证书管理方式；
2. 至少两个不同运营 `trust_domain` 的 TRON Provider group、可选第三来源及各自 API 配额；
3. 初始商户、Store、公开收款地址数量及预计峰值订单量；
4. Store 使用共享地址精确匹配，还是要求少付/多付自动归属的独占地址模式；
5. 初始启用的法币/数字资产计价币种、报价来源、加价规则和报价失效策略；
6. 主加密密钥保管方式（主机 Docker Secret、云 KMS 或 Vault）；
7. Finality observation 时效、quorum 健康宽限、检测延迟 SLO、备份 RPO/RTO；
8. 每个汇率 Pair 的绝对上下界、来源数、最大偏差和 quote commit margin；
9. 运营主体所在地对应的税务、制裁筛查、AML 和数据保留要求。
