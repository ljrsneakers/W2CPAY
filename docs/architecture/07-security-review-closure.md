# 安全审计整改与生产放行约束

本文是阶段一架构的强制增补。若其他文档与本文冲突，以本文及已同步修改后的对应章节为准。所有 H/M/L 项都必须在数据库迁移、OpenAPI、测试和运维 Runbook 中形成可验证证据，不能只靠代码约定。

实现状态提示：当前 A1 代码已落地 Invoice/认证数据库窄写边界和
`000012`/`000013` hash-only refresh/logout、Auth principal，以及 `000014`
初始管理员离线 TOTP 激活边界与 `000015` credential-version-bound Session/
API-only access validator。`000016` 又落地 hash-only 管理员 Step-up
challenge/grant 边界；八个管理员浏览器端点（CSRF、login、MFA verify、
refresh、logout、受保护 `/me` 和 Step-up challenge/verify）已接入 API runtime。
另有六个 Merchant/Store/API Key metadata GET 使用 Bearer、实时 Session/RBAC
和同语句 SQL scope；真实双 Merchant PostgreSQL/HTTP E2E 已验证不存在/越权
统一 `404`，响应排除内部 UUID 与 API Secret 材料。`000017` 同时撤销 API 对
Tenant 表的直接 DML、API Key Secret 全表读取和直接 Audit INSERT，只保留
allow-listed metadata SELECT。`000018` 新增 Merchant/Store create，
`000019` 再新增两个 `DISABLED`-only exact configuration PUT 和两个显式
activate；`000020` 又新增 API Key create-once/CAS revoke，使 A2 共有八个
受控写。它们组合 Step-up 消费、实时 RBAC、哈希幂等、版本 CAS、不可变响应
快照和 Audit。`000021` 已继续落地 Merchant HMAC/Nonce、PostgreSQL 权威防重放
及 Worker 有界过期证据清理；`000022`/`000023` 又接通 PaymentIntent 首个
`PENDING` Invoice 的多货币报价、钱包/尾数和两阶段幂等创建边界。
`000024` 已增加受信任 Rate Provider/Endpoint/Pair Config、租约 fencing、
REGISTERED_PROVIDER provenance 和专用 Rate Ingestor 数据库 principal；Go
侧已完成 provider-neutral Source/Backend Registry、同 Source failover、
Decimal/freshness/evidence/duplicate-conflict primitives，并实现/离线测试
Coinbase Exchange、Kraken Spot、Manual Fixed adapter。`cmd/rate-ingestor`、
DB repository/scheduler、adapter runtime、窄函数 ingest/complete、本地
health marker 与有界优雅退出已接通。Secret resolver、生产 Source seed/审批、
同源多 Endpoint composition 和真实网络联调仍未实现；现有可运行进程不是已
上线的市场行情能力。API Key grace rotation、人工复核、PaymentIntent
查询/取消/reissue，以及少付/多付/分次和付款后 reconciliation 仍未实现。
Worker 当前只删除已过期的 Nonce 与未消费 Quote candidate 协调证据，
不会改变账单或链上付款事实；账单创建也不等于链上付款确认。

`000025` 已把 H1 的第一层真实性边界落到 PostgreSQL：固定 TRON Mainnet
checkpoint/官方 USDT、独立 `session_user → provider_group`、不可变
Attestation/Decision evidence、至少两组一致 quorum、配置版本 fencing 和
deferred transaction/allocation guard；Go 侧已有对应 fingerprint、TRC20 log
解析、安全 solidified RPC 读取，以及 `internal/finalityattestor` 的窄
PostgreSQL repository、严格 collector 与 lease/concurrency runner library。
专用[身份预配工具与运行手册](../operations/finality-attestor-provisioning.md)
也已落地，但只会在操作员显式执行、且数据库已有至少两个经审核的独立 ACTIVE
Provider Group 时创建/轮换 group-bound LOGIN。单进程
`cmd/finality-attestor`、严格配置/进程组装、readiness heartbeat 和 Docker
binary 也已实现并测试；readiness 已区分数据库 claim poll 与真实 Provider
observation，启动/空 claim 不置绿，Provider failure 后的空队列也不能恢复，
必须由后续无失败且成功持久化的真实 observation 恢复。没有 due probe 的新/
长期空闲实例会保持或最终变为 not-ready，这是可用性限制而不是健康证明。
虽已提供默认关闭的 Compose A/B 容器槽位、不同命名 DSN Secret 与分开的
outward-facing bridge，但尚无真实 Provider Group/LOGIN/DSN/宿主机出口
allowlist，也没有 Webhook Delivery 与商户履约串联，
因此 H1 仍未达到生产 Exit Gate。

`000026` 已补上 H1 的 shadow discovery 前半段：owner-configured PostgreSQL
cursor、generation/Provider/Endpoint/目标集合 fencing、完整连续 block
manifest、严格 TRON receipt/USDT Transfer 验证、候选交易 exact
replay/conflict、不可变 discovery batch、finality probe 初始化与 cursor 原子
推进。`internal/chainscanner`/`cmd/watcher` 已接通该边界，Watcher 只使用
PostgreSQL+egress，不使用 Redis，且不能匹配/分配 Invoice、改变付款状态或写
Webhook。单窗口仍只租一个 discovery 来源，reorg reconciliation 尚未完成；
因此这一实现只允许 shadow 证据采集，不能关闭 H1。

`000027` 继续增加 discovery omission observability：owner 固定两个
Provider Group 和精确版本，附带独立性审核摘要/有效期；配对 lease 对共同
solidified 前缀保存 A/B 追加 block/event witness，并产生 source-neutral
union。相同 header 下 count/event-set 不同标记 `DISPUTED`，不会把只在一边看到
的付款静默丢弃；header/parent/immutable fact 或历史 source drift 则只追加冲突
并停止 cursor。Go `internal/chainscanner` 的 `DualRunner`、V2 PostgreSQL
repository 与 `cmd/watcher` 已接通配对 claim、两套 confirmed-state 高度绑定
扫描、共同前缀比较、提交/失败分类和 readiness；不同 solidified 高度只等待较慢
一侧，不把未到达高度伪造成“无交易”。但 A/B 仍由同一
Watcher/capability/process/egress 读取，不是独立 collector，也绝不能替代 v25
Finality Attestor quorum。因此这一实现仍只允许 shadow 证据采集，不能关闭 H1。

`000028` 已增加独立 `w2cpay_matcher` capability、DB-only Go 进程和 finalized
exact-only 自动认款事务。只有 committed V2 `SHARED`、当前有效的 v25
`SATISFIED` evidence、官方 USDT-TRC20、唯一 current Invoice/Reservation、
地址、完整原子金额、链上时间及最新 `CLEAR` 钱包合规全部成立时，数据库才会
建立不可变 Allocation，并把 `DETECTED → CONFIRMING → PAID` 的 History 与
Outbox 原子提交。任何另一笔已提交的同 tuple/window V2 `SHARED` 成功事实，
即使 finality 仍为 `PENDING`，也阻断自动认款。两个入口还拒绝非
`READ COMMITTED` 事务，防止等待锁后继续读取旧快照。

这关闭的是“提交时可见的 finalized exact fact”窄路径，不是完整 H1 Exit Gate。
付款提交后才发现的额外转账、后到相反证据或极端 canonicality 变化仍缺少持续
Reconciler；A/B discovery 也仍非两个独立 collector 执行域。

订单本身不是仅法币模型：PaymentIntent pricing currency 同时支持 `FIAT` 与
`CRYPTO`；本节固定的 USDT-TRC20 只描述 V1 settlement/finality 轨道。

本文的生产放行项并未全部完成。
尤其 H1 的运行时双独立 finality、group-bound discovery collector 隔离、真实
Provider/出口证明、付款后 reconciliation、Webhook 与自动发货闭环仍未实现；
下文相关内容是强制设计契约，不是当前可用收款能力。

## 1. 整改结论

| ID | 结论 | 生产放行条件 |
|---|---|---|
| H1 | `PAID` 使用两个独立信任域的终局性证据 | 两份一致 attestation；冲突或缺失时保持 `CONFIRMING/MANUAL_REVIEW` |
| H2 | 运行时角色不可直接改 Invoice 受保护字段 | 撤权 + 受控 `SECURITY DEFINER` 状态迁移函数 + 约束触发器测试 |
| H3 | 创建接口使用两阶段幂等 claim | lease、CAS 接管、崩溃恢复和完成响应重放测试通过 |
| H4 | 汇率及其他网络调用全部移出持锁事务 | quote 快照在事务前取得；提交时校验时效和最小余量 |
| H5 | Rate Source 身份、证据与采集进程不可由调用方伪造 | 平台注册 Source/Trust Domain；同源 Endpoint 只计一票；租约 fencing；服务端 provenance/hash；专用最小权限 Ingestor |
| M1 | Tether blacklist 与钱包控制权风险纳入钱包健康 | `CLEAR` 且未过期才能新分配；黑名单/未知 fail closed |
| M2 | Refresh reuse、TOTP 重放和 step-up 绑定闭环 | token family 撤销、TOTP time-step 唯一、专用限流 |
| M3 | 一个外部订单支持显式重新开票 | PaymentIntent 1:N Invoice Attempt；普通重复创建不隐式重开 |
| M4 | 明确 RPO 缺口与孤儿转账恢复 | PITR/恢复模式/全地址补扫/`ORPHANED_RECOVERY` 人工案件 |
| M5 | `MANUAL_REVIEW` 有“无有效付款”出口 | 复核后受控回到 `PENDING/EXPIRED/CANCELLED`，保留公共十状态 |
| M6 | V1 移除 sender 自动匹配 | sender 只作人工证据，不作自动归属条件 |
| M7 | 同 base amount 容量可计算、限流和告警 | bucket 容量、跨钱包分散、权威唯一约束和低基数指标 |
| L1–L6 | 认证时序、密钥内存、版本、重复头、报价边界统一 | 对应安全与契约测试全部通过 |

## 2. H1：双信任域链上终局性

### 2.1 信任模型

“两个 Endpoint”不等于两个独立来源。`chain_providers` 必须记录 `operator` 与 `trust_domain`；两份证明必须来自不同运营方或一方自建节点、另一方独立供应商，且不得共享同一个上游代理。两个 API Key、同一供应商的两个域名或同一后端集群只能算一个信任域。

发现阶段的候选交易（包括 A/B discovery union）不构成终局证明；生产环境所有
`PAID`（不按金额例外）必须满足 `finality_quorum = 2`。每个来源独立获取
solidified block header 与 transaction receipt，并对以下字段达成一致：

- network identity、txid、event_index；
- block number、block hash、block timestamp；
- 官方 token contract、Transfer topic、from/to、原子金额；
- 执行成功；
- 该来源的 solidified head 不低于交易区块。

第二来源不可用时保持 `CONFIRMING`；来源冲突时创建 `FINALITY_CONFLICT` 人工复核案件并发出最高级告警，禁止 `payment.paid`。系统不得把“暂时无法证明”解释成已支付。

### 2.2 证明表和 Guard

新增 `chain_finality_attestations`：

```text
id, blockchain_transaction_id, provider_id, trust_domain
network_identity, txid, event_index, block_number, block_hash, block_timestamp
execution_status, token_contract, from_address_canonical, to_address_canonical
amount_atomic, solidified_head_number, receipt_digest, observed_at, status
UNIQUE(blockchain_transaction_id, provider_id)
```

任一 `PAID` 受控状态函数必须从数据库读取至少两个不同 `trust_domain` 的有效、一致证明；任何调用方都不能通过参数声称“已确认”。健康页显示 discovery、finality quorum、trust-domain conflict 和 oldest waiting age。

### 2.3 当前实现与仍缺的运行证据

当前 `internal/chainscanner` 使用 v27 的配对 discovery 契约。PostgreSQL 选择
cursor window、固定 cohort 和 A/B 各自同 group Endpoint，并把 lease
generation、cohort/review、两套 Provider/Endpoint config version 与所有登记
钱包目标集合摘要固定到 claim，同时返回 last-committed height/hash baseline；
目标列表调用还必须携带 cursor/lease owner/generation 并重验未过期 lease 与
target snapshot。Go 侧分别对固定 Mainnet checkpoint、
latest/solidified head、block header、完整 transaction/receipt 集合、官方
USDT Transfer、地址、event index、区块时间与原子金额严格验证，并只比较两边
都已 solidified 的共同前缀。完整双 manifest、两套追加 witness、source-neutral
候选 Transaction、每个合格 Finality Group 的 probe、不可变 batch/decision 和
cursor 在一个数据库事务提交。任一不完整 block、目标/cohort/review/config
漂移、stale lease、header/immutable fact/historical source conflict 都不推进。
两源共同 solidified head 低于 last-committed baseline 时按历史回退失败，不
报 caught-up 或刷新 readiness。数据库 commit 还把该 height/hash 当作
committed-history continuity fence：范围覆盖 baseline 时复核同高度 block hash；
范围从下一高度开始时复核首块 parent hash，覆盖 `rewind=0` 与 V1→V2 且尚无
V2 observation 的迁移边界。默认 rewind 在链尖重现完全相同的正常 comparison
时，数据库以稳定 key 重验当前 fence 后释放 lease、返回 `REPLAYED`，不追加
证据。Watcher 没有相关表 DML，也不读取 Redis。

这能发现“一边内部自洽地遗漏、另一边仍看到付款”的情况，但不是独立执行域：
同一个 Watcher compromise 可以同时伪造两套输入，数据库中的不同 UUID、
`operator_key`、`trust_domain` 或 hostname 也不能证明 CNAME、后端、云账号或
实际控制人独立。生产必须持续保存独立性审核证据和遗漏告警；在 discovery
corroboration 能降低 finality 条件或直接驱动不可逆状态前，还要拆分
group-bound discovery LOGIN/collector/Secret/egress 并完成 compromise 演练。
v27 已保留历史 block/event-set drift witness，v28 也会在 exact payment 提交前
重验当前冲突与 finality 证据；但付款后的 Allocation reversal、Invoice 重算与
已 `PAID` canonicality/额外付款 incident 处置仍未闭环。

当前 `internal/finalityattestor` 提供可组装 library：repository 仅调用
v25 的 claim/ingest/complete 窄函数；strict collector 复核固定 Mainnet
checkpoint、官方合约、receipt/log/地址/原子金额与 bounded response digest；
runner 执行 lease fencing、并发上限、超时、失败分类、complete 和健康快照。
每个 runner 只代表一个数据库 `session_user`/Provider Group，不评估 quorum，
不调用 Watcher evaluate，也不改变 Transaction、Allocation 或 Invoice 状态。
`cmd/finality-attestor` 已把该 library 与严格配置、PostgreSQL pool、readiness
heartbeat、进程加固和有界退出组装为单个 binary；staging/production 强制
purpose-specific LOGIN，且没有 Redis/配置加密密钥依赖。
Runner 的健康快照分别记录 poll success、observation success 和 Provider
failure。空 claim 只刷新 poll health，不能建立或重置 Provider health；
Provider failure 后必须出现后续无失败的 `INGESTED/REPLAYED` observation 才能
恢复 readiness，避免 circuit-open 空队列伪造绿色。当前没有独立的 idle
HealthCheck；无 due probe 时不发 Provider 健康请求，所以新实例或 observation
过期后的空闲实例会保持 not-ready。

专用预配 SQL/shell 通过显式 manifest 为既有 ACTIVE Provider Group 创建或
轮换相互独立的 purpose-specific LOGIN；`SQL026` disposable-PG16 fixture
覆盖 2PC=0、`pg_shdepend` parameter ACL、按 `datallowconn` 判断的跨库
effective CONNECT、Phase-F fence/self-alter containment、Phase-Q
capability/identity quiescence、capability/proxy-session、
managed-LOGIN ownership fail-closed/recovery 和
authoritative A/B→A/C；另有出向 B→NOLOGIN CREATEROLE、入向
NOLOGIN CREATEROLE→B 两条 graph-aware pre-F 拒绝路径，均保持 A/B
ACTIVE/LOGIN/membership 未变，但不代表 superuser、database-owner 或
capability-object-owner 动态 fixture 覆盖。`2026-07-31` fresh PostgreSQL
16.14 `_005` 的 SQL024→SQL025 pre→SQL026→SQL025 post 已逐项 PASS，末态与
容器资源均已清理。Manifest 是权威 `ACTIVE` 全集；遗漏身份会终态
`REVOKED`，不能在后续 manifest 复活，既有 `DISABLED/REVOKED` 也不会被普通
预配静默激活。接收 Secret 前只验证 direct superuser 与
`max_prepared_transactions=0`，manifest/密码只进入 temporary、non-WAL 表。
Phase F 先提交所有 `datallowconn=true` 数据库的 CONNECT/membership 与
capability runtime-function fence、遗漏身份 `REVOKED`，再终止 capability、
managed LOGIN 及其递归入向 membership 闭包中的会话，不论边上的
`INHERIT`/`SET ROLE` 选项；Phase Q 持 role-catalog 锁提交
`NOLOGIN`/无密码姿态。之后 Phase A
才检查 exact capability、ownership/ACL 与跨库隔离并恢复当前 W2C 数据库唯一
capability CONNECT、精确 membership/密码/LOGIN；所有其他可连接数据库，包括
`template1`，都必须拒绝，只有 `datallowconn=false` 豁免。普通 self-ALTER 由
F/Q 自动收敛；unexpected capability ACL、managed-LOGIN object ownership 与
 连接边界漂移只阻止 A，不能阻止 F。F 若记录到既有连接漂移，本次 A 故意失败，
须审查已提交 fence 后重跑。pre-F trusted-control gate 从 capability/managed
identity 种子递归检查所有可通过实际 `INHERIT`/`SET ROLE` 入向到达种子的
session-authority，再检查该闭包向外可达角色；任一可达角色有高权属性或为
database owner，或 capability 已有 object ownership，均属于
trusted-control-plane compromise。普通 proxy 仅有 `LOGIN`/`CONNECT` 不会触发
该拒绝，但 Phase F 会终止其会话。工具不自动接管；必须先外部隔离/停 Attestor，
由第二 privileged admin 终止会话并修复 membership 路径、属性/ownership，再按
审计流程重跑。
该 postmaster 参数
必须由生产配置硬钉并在每次重启后监控；migration/provision 拒绝非零值，
runtime 也在每个 claim 前复核 2PC 设置、`session_user=current_user` 与
capability membership，漂移时 fatal stop。仓库 Compose 还通过 PostgreSQL
command-line `-c` 和 `SHOW=0` healthcheck 双重硬钉；外部/托管 PostgreSQL
必须提供等价配置与健康门禁。该入口与通用 runtime provision、
restore/promotion 和 Compose 启动链分离，也不依赖 PostgreSQL advisory lock；
生产编排必须外部串行化，同一 manifest 并发轮换密码为 last-writer-wins。
该入口不会创建 Provider Group、填充 Compose A/B
Secret、启动容器或安装宿主机出口规则。生产放行仍必须
证明两个实例具有独立 LOGIN/DSN、Secret、容器、出口和真实上游故障域，并完成
生产 Provider 注册、主网 contract/capacity 扫描演练、付款后 reconciliation
与 Webhook/商户履约演练。仅有 binary、LOGIN 或字符串不同的
`trust_domain` 都不能关闭 H1；当前代码也不证明 CNAME、operator、egress、
Secret 或 process/container 的真实独立性。

`SQL029@v27` 与 `SQL031@v28` 都是会持久化 fixture 的 destructive regression，
只能运行在明确的 disposable PostgreSQL 16 数据库，禁止挂载进 backup restore、
promotion 或生产启动。当前恢复要求 exact
`schema_migrations=28/dirty=false`，依次运行只读 `SQL025` 与 `SQL032`；
后者复核 Matcher capability/LOGIN、两条窄函数、无底表 DML、2PC/事务隔离、
V27 Watcher 隔离和持久化 V28 exact-payment 证据。Finality Attestor 身份预配与
destructive SQL026 harness 仍须操作员显式执行并完成目标版本回归，现已支持
clean-v25 至 clean-v28。仍不能删掉或放宽版本门禁，也不能用 SQL029/SQL031
冒充恢复验证。

## 3. H2：数据库不可绕过的状态迁移

### 3.1 权限边界

表由不可登录 owner 持有。`w2cpay_api`、`w2cpay_watcher`、`w2cpay_worker`、
`w2cpay_rate_ingestor` 撤销对下列列的直接 `UPDATE`：

```text
status, received_amount_atomic, confirmed_amount_atomic, funding_outcome,
invoice_version, detected_at, paid_at, expired_at, cancelled_at, review_required
```

运行时角色不得继承 owner、不得 `SET ROLE` 到 owner，也不得拥有表或迁移
schema。API 不能写链交易和 finality 证明；Watcher 不能改商户密钥；Worker
只拥有 Outbox、Delivery、过期所需的最小权限。当前真实
`w2cpay_worker_login` 对 `auth.api_nonces` 和
`pricing.payment_intent_quote_candidates` 都无直接表权限，只能执行两个精确
授权的有界清理函数。
`w2cpay_rate_ingestor_login` 对 Provider/Endpoint/Pair/runtime/observation
表同样没有直接 DML，只能执行 v24 的 claim、complete、ingest 三个窄函数。
`w2cpay_finality_attestor` capability 同样没有 finality 表直接 DML，只能执行
v25 的 claim、ingest、complete 窄函数；purpose-specific LOGIN 还必须由数据库
principal registry 绑定到唯一 Provider Group。通用 provision 不创建这些 LOGIN。
当前 Watcher 进程只调用 v27 的目标列表、配对窗口 claim/commit/fail 窄函数；
Watcher 对 cohort、cursor、双来源 batch/witness/decision、transaction、probe、
Allocation、Invoice 和 Outbox 均无直接 DML。commit 内部也被限定为 shadow
链事实、probe、append-only witness/decision、batch 和 cursor，不能产生
payment 状态。Finality Attestor capability 不能执行 discovery 函数，Watcher
capability 也不能执行 Attestor ingest/complete 函数。
`w2cpay_matcher_login` 只继承 `w2cpay_matcher`，且只有 `chain`/`payments`
schema `USAGE` 和两条 batch wrapper `EXECUTE`；它没有任何业务表 DML、Redis、
Provider、JWT、KEK 或 API Secret。Matcher 到 Watcher 的 membership 仅用于
旧 finality evaluator 的 `session_user` 身份断言，明确设置
`INHERIT FALSE, SET FALSE`，双方都不能直接执行该 evaluator。

### 3.2 唯一写入口

状态迁移只能调用固定签名、能力窄化的 `SECURITY DEFINER` 入口（如 `apply_confirmed_chain_payment`、`expire_invoice`、`cancel_unfunded_invoice`、`resolve_manual_review`），内部可共享不对 runtime 授权的核心函数。入口必须：

1. 固定安全 `search_path` 并 schema-qualified 引用对象；
2. `SELECT ... FOR UPDATE` 锁 Invoice；
3. 校验 `expected_invoice_version` 和允许边；
4. 从 Allocation、Transaction、Finality Attestation、钱包合规记录重新聚合 Guard；
5. 对 `PAID` 强制双信任域证明与最新合规检查；
6. 更新受保护列并递增 `invoice_version`；
7. 同事务写状态历史、Webhook Event、Outbox，人工动作再写 Audit；
8. 返回不可变转换结果。

v28 已按这套约束实现其中的 exact-only 入口
`payments.process_finalized_tron_exact_matches_v1(integer)`：调用方只能给
`1..100` 的 batch ceiling，不能提供 txid、Invoice、地址、金额、计价币种、
match method 或 finality 结论。少付、多付、分次、人工补单与退款入口仍是目标
契约，不能从 v28 exact-only 函数能力外推。

撤销 `PUBLIC EXECUTE`，只授予明确运行时角色。可增加 deferred constraint trigger，在提交时验证受保护列变化与同版本历史、必要 Outbox/证据同时存在。生产验收必须以每个运行时角色真实连接，证明直接 UPDATE、非法边和缺历史/Outbox 均失败。

参考 PostgreSQL 的[权限模型](https://www.postgresql.org/docs/16/ddl-priv.html)、[CREATE FUNCTION](https://www.postgresql.org/docs/16/sql-createfunction.html)与[CREATE TRIGGER](https://www.postgresql.org/docs/16/sql-createtrigger.html)。

## 4. H3/H4：两阶段幂等与短事务

创建请求采用以下确定流程：

```text
A1. 认证事务：HMAC/权限/version/status 校验并持久化消费 Nonce；提交后业务失败
   不回滚该 Nonce
A2. 事务外：Schema、规范化、业务静态校验、request_fingerprint
B. 短事务：INSERT IN_PROGRESS claim（owner + lease_generation + lease_until + attempt_count）后提交
C. 事务外：从 PostgreSQL 已保存的 ACTIVE、新鲜、独立 trust-domain
   observations 准备不可变 QuoteCandidate；不得调用外部 Provider 或持有
   钱包/账单行锁
D. 核心短事务：重新锁 claim 并校验 owner/generation/lease
   → 校验 quote 在 commit_margin 后仍有效
   → 锁 wallet/bucket/counter
   → 再次复核 credential/Tenant version/status
   → 写 PaymentIntent/Invoice/Reservation/History/payment.created Outbox
   → claim 标记 COMPLETED 并保存响应
E. 提交后返回；崩溃后的重试从 COMPLETED 重放相同响应
```

既有 claim 的语义：

- 同 fingerprint + `COMPLETED`：返回原状态和同一 Checkout；
- 不同 fingerprint：`409 IDEMPOTENCY_CONFLICT`；
- lease 有效：`409 REQUEST_IN_PROGRESS` + `Retry-After: 1`；
- lease 过期：新 owner 通过 CAS 接管并递增 generation；旧 owner 的 heartbeat/complete 因 fencing 条件不匹配而失败；
- 汇率证据不足/过期/冲突或容量临时失败：标为 `RETRYABLE` 或释放 claim，
  不能写 `COMPLETED`；
- 业务 4xx 在 claim 前返回；5xx 不永久占用 key。

数据库事务内禁止 HTTP、DNS、RPC、TRON、Telegram、Webhook 或 Rate Provider
调用。外部 Rate Provider I/O 只允许在独立 Rate Ingestor 预先完成；API
request path 不直接调用 Provider。RateQuote 创建后不可变；`expires_at` 只
限制“能否用于创建 Invoice”，Invoice 成功提交后金额锁定到 Invoice 到期，
不能因 quote 到期重算。重新开票必须取得新 quote。核心事务设置
`lock_timeout`、`statement_timeout` 和 quote 最小提交余量。

### 4.1 H5：受信任 Rate Source 与证据边界

Rate trust model 与 Chain finality trust model 概念相似但完全独立：它们使用
不同 registry、证据、健康状态和 quorum，任何一边的独立来源数都不能替代另一
边。一个 Rate `Source` 代表一个独立经济来源和平台注册的 `trust_domain`；
同 Source 的多个 URL、API key、mirror 或 Backend 只能故障切换并且只算一票。
Provider response、Merchant request 和 Endpoint metadata 都不能声明或覆盖
Source/Trust Domain。

`000024` 把传输和受信身份分开。Rate Ingestor 先以
`claim_due_rate_provider_pairs_v1` 取得 `lease_owner + generation + config
versions`；ingest/complete 必须带回精确 fence。数据库派生 Source/Trust
Domain/kind，按数据库时间验证 future skew、age、validity 和 quote margin，
规范化 evidence。Coinbase/Kraken 的 Provider trade ID（Manual 为 config
version + collector timestamp）先与 Pair Scope key/config、Pair 和 Source
绑定成 v2 event key；rate、观察/有效时间与 evidence 进入独立 content
fingerprint，Kraken cursor 不入 evidence。数据库保存 event-key/fingerprint
摘要。只有 ACTIVE evidence 的 exact replay 返回 `REPLAYED`；已撤销行返回
`INELIGIBLE`，不能复活；同事件不同内容为 `CONFLICT`，而同 timestamp 的不同
event ID 可并存。Provider、Endpoint 或 Pair Config 修改
必须 `config_version + 1`；Rate Pair 的 status/version/安全字段变化也会原子
清租约、标记 `STALE_CONFIG` 并撤销旧 ACTIVE observation；circuit open 也撤证。

Endpoint 只保存 opaque `credential_secret_ref`，不保存可用于认证的 material。
Secret resolver 必须在专用进程 composition boundary 解析到短生命周期 bytes；
引用与 material 都不能进入 evidence/log。`w2cpay_readonly` 看不到 ref、
fingerprint、raw evidence 或 hash。当前 runtime 仅接受
`COINBASE_EXCHANGE`（`coinbase.com`）、`KRAKEN_SPOT`（`kraken.com`）和
`MANUAL_FIXED`，且只允许 `auth_scheme=NONE` 与空 Secret reference；其他配置
fail closed。TLS SPKI pin 字段目前仅为 schema 预留，runtime 尚未执行 pin
校验，V1 非空 pin 必须 fail closed。具体 resolver、认证型 Provider、同源
ordered Endpoint 映射、真实网络联调和生产注册仍是明确 Gate。

## 5. M1/M2：钱包合规与管理员认证

### 5.1 钱包

Wallet 增加 `ownership_status`、`compliance_status`、`compliance_checked_at`、`compliance_valid_until`、`quarantined_at/reason`。合规状态为 `CLEAR/BLACKLISTED/UNKNOWN`；只有未过期 `CLEAR` 才可新分配。通过官方合约只读调用或可信 TRON 节点查询 Tether blacklist，不抓取浏览器 HTML；来源不一致、超时或过期均视为 `UNKNOWN` 并停止新分配。确认黑名单后隔离钱包，开放账单转人工复核；既有 `PAID` 不改写历史支付事实，只创建资金可用性 incident。

钱包控制权采用域隔离、一次性签名 challenge。无法签名的交易所/托管地址只能通过 MFA、双人审批和理由登记为 `EXEMPTED`；页面必须提示平台无法证明其控制权。该检查不代替制裁/AML 义务。TRONSCAN 的稳定币黑名单 API 文档可作为事件模型参考：[Blacklist](https://docs.tronscan.org/en/api/deep-analysis/blacklist)。

### 5.2 会话和 MFA

Refresh token 使用随机不透明值并仅存 hash；每次使用都轮换。`auth_refresh_tokens` 记录 family、parent、replacement 和状态；任何 USED、已 replacement 或 REVOKED token 再出现时，原子撤销整个 active family、标记 session compromised、审计并要求重新登录。该行为符合 OAuth 安全最佳实践中的 refresh token rotation/reuse detection：[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html)。

当前已由 `000008`–`000016` 和 `SQL006`–`SQL014` 落地数据库窄写边界、
原子 rotation/reuse compromise/revoke、credential version、LOGIN TOTP
challenge、replay fence，以及独立 256-bit pre-auth/client-binding carrier
的 hash-only 存储。`w2cpay_auth_login` 通过独立 Auth DSN 只能执行精确认证
函数白名单，无任何认证表 DML；通用 API principal 无权完成管理员认证。
`000012` 的 refresh 入口只接受 presented/new token hash 等最小证据，由
PostgreSQL 在锁内解析 Session/Family scope；调用方不能声明 scope。函数返回
受 Session 绝对期限约束的实际 refresh expiry，pre-auth 与 refresh/Cookie
expiry 都规范为 UTC 整秒。迁移 up/down 均使未完成登录和活跃 Session/token
失效。
`000013` 使 logout 同样只接受 presented refresh hash，由 PostgreSQL 在锁内
解析所属 Session，重复终态调用不会升级为 compromise 或放大事件。
`000014` 只允许 bootstrap capability 加载不可变的初始管理员目标并离线激活
一个已验证的 TOTP；永久 singleton 关闭重开路径，激活递增 credential version
并撤销旧 Session/token。`SQL012` 验证其 ACL、一次性、失效和并发边界；marker
非空时 down fail closed。
`000015` 将 Session 绑定到数据库写入的创建时 credential version，凭据变化后
access/refresh 都拒绝旧 Session；迁移时既有活跃 Session 强制失效。只有 API
capability 能调用窄 `validate_admin_access_session`，Auth capability 仍只拥有
login/MFA/refresh/logout 所需函数。API 对 Session、refresh hash 和认证安全
事件表的整表及列级读取均被撤销，Session 版本快照也由 UPDATE trigger 保持
不可变。`SQL013` 验证列/trigger、直接读取拒绝、精确 ACL、实时失效与旧凭据
refresh 拒绝。

`000016` 的 Step-up challenge 最长 5 分钟、最多 5 次验证码尝试，验证成功后
签发最长 2 分钟的一次性 grant。challenge、browser binding 和 proof 的明文不
持久化，只保存 SHA-256 摘要；上下文绑定 user、Session、客户端 IP、action、
服务端解析出的资源内部 UUID 与未来业务请求 body hash。TOTP timestep 消费、
challenge 消费和 grant 创建在同一数据库事务原子完成。运行时不能直接执行
`consume_admin_step_up_grant`；该 owner-only primitive 只允许受控业务
`SECURITY DEFINER` 写函数在同一写事务内组合调用。`000018` 的两个 create
函数是首批 consumer，`000019` 将相同边界扩展到六个 Tenant 受控写，
`000020` 再扩展到 API Key create/revoke。
`SQL014` 验证精确 ACL、
期限、尝试耗尽、重放、上下文错配、事务回滚和严格一次性消费。迁移还撤销
API 对旧 `payments.resolve_manual_review_no_valid_payment` 的 `EXECUTE`，
因为旧入口只检查已消费 challenge、会形成可复用授权。

`000017` 关闭早期通用 runtime grant 留下的 Tenant 绕行路径：relation 与 column
两层都撤销 API 对 Merchant/Store/Origin/IP Rule/API Key 的直接写、API Key
Secret material SELECT 和直接 Audit INSERT，只授当前 reader 所需 metadata
列。迁移先预检既有 API Key，再约束 nonce/hash 精确长度与非零、规范 fingerprint、
一维无 NULL 数组和 lifecycle 一致性；异常旧数据使整个迁移失败。down 仅回退
约束兼容性，不恢复危险权限。`SQL015` 以 catalog ACL、`SET ROLE w2cpay_api`
实际拒绝和约束负测形成证据，并确认 Step-up action registry 未被提前扩展。

`000018` 随后用表驱动 registry 仅新增 `merchant.create` 与 `store.create`，
并只向 API 授予两个 owner-owned create-only 函数的执行权。Step-up proof、
browser binding、raw body 与 `Idempotency-Key` 均先散列，原文不进入 receipt、
Audit 或响应。函数在同一事务消费完全绑定的 grant，锁定并复核当前
Session/credential 与 `merchant.write`/`store.write`，claim
scope/route/key 哈希 receipt，创建固定为 `DISABLED` 的 Merchant/Store 并写
Audit。相同 fingerprint 重放同一公开结果，不同 fingerprint 冲突；enabled
pricing currency 可为 `FIAT` 或 `CRYPTO`，且不决定 settlement network/asset。
`SQL016` 覆盖 ACL、撤权、幂等唯一约束与竞争分支、重放/冲突、Audit，并确认
`000017` 直接 DML/API Key Secret denial 仍成立。

`000019` 新增四个表驱动 action：Merchant/Store exact configuration PUT 只能
在资源为 `DISABLED` 时执行；Merchant/Store activate 只能执行
`DISABLED`→`ACTIVE`。四个 mutation 都要求 `expected_version` CAS、原因、
严格 Step-up/resource/body 绑定、实时 RBAC、完整 old/new Audit 和不可变响应
快照。Merchant activate 为 Platform-only；Store activate 按父 Merchant→Store→
pricing currency 顺序锁定，并要求父 Merchant 已 `ACTIVE`。这里的 `ACTIVE`
只是管理生命周期，支付准入仍须独立复核 API credential、rate、wallet assignment
和 live wallet eligibility。`SQL017` 覆盖精确 ACL/catalog、重放时实时 RBAC
撤权、幂等冲突、版本/状态/配置失败回滚、快照不可变、降级时 grant/challenge
终止，以及正式支持的 v19→v18→v19。真实 PostgreSQL/Redis HTTP E2E 已使用
两个独立登录和 Step-up 会话完成相同 `expected_version` 的双连接竞争，严格
得到一个成功和一个 `VERSION_CONFLICT`；四个 mutation、旧 create/update
不可变重放、实时 RBAC 撤权和公开响应 UUID 脱敏均已验证。

`000020` 只开放管理端 API Key create-once 和 CAS revoke。Secret 由 CSPRNG
生成，以独立外部 KEK keyring 的 active version 派生 AES-256-GCM key 加密，
且只有数据库精确返回当前 non-replay issuance 才显示一次；普通幂等重放永不
解密或返回明文。revoke 不依赖父 Tenant 状态，以免停用阻塞事故处置。未知 Key
dummy HMAC、正常 Key 解密验签和 PostgreSQL 权威 Nonce 已由 `000021` 形成
闭环；grace version table 仍须后续实现。在任何阶段恢复 API Key 直接
INSERT/Secret SELECT 都是安全回归。当前过期运行时证据调度在同一事务依次执行
Nonce 与 Quote candidate 两个 purge，使用 transaction-scoped advisory lock、
两个函数内的 `FOR UPDATE SKIP LOCKED`、独立计数、批次/轮次上限和 full-jitter
退避；任一类满批继续，第二类失败或计数越界整批回滚。显式事务按 deadline
设置 `statement_timeout`，取消时独立 rollback。peer observation 不更新成功
时间；class `42`（含 `42501`）等契约错误以安全分类字段记录并 fail fast。
Redis 故障不停止 PostgreSQL purge，但停止整体 heartbeat marker 刷新。

HTTP 签发流程先执行 Redis user/Session/IP/global fail-closed preflight，再
查询资源；Invoice 查询本身带当前 Platform/Merchant permission 范围，合法格式
下的“不存在”与“存在但无权”统一拒绝，避免账单存在性探测和无限流数据库查询。

Go 层实现 access/refresh、Argon2id、MFA Secret AEAD、Cookie/Origin/CSRF、
组合 MFA/refresh POST+精确 Origin+双提交 CSRF validator、实时 PostgreSQL
RBAC grant resolver 和 account/IP/global 限流，并把密码、Redis、AEAD 和
TOTP 运算留在事务外；最后一个数据库函数原子完成 user lock、timestep/
challenge 消费和 Session 创建。真实 Auth LOGIN 的并发集成测试证明同一
pre-auth carrier 只能创建一个 Session，Session 创建冲突不会消耗 carrier
或 timestep。API runtime 已接通 `GET /api/admin/v1/auth/csrf` 及 login、
MFA verify、hash-only refresh/logout 四个 POST handler、经过严格 Bearer、
API-pool 实时 Session 校验和实时 RBAC/角色快照的
`GET /api/admin/v1/me`，以及
`POST /api/admin/v1/auth/step-up-challenges` 和
`POST /api/admin/v1/auth/step-up-challenges/verify`。challenge token 放在
verify JSON body 中，不能放入 URL；proof 只在成功响应 body 返回一次，另以
`Secure; HttpOnly; SameSite=Strict` 的 `__Host-` Cookie 绑定浏览器。普通
`/me` 不要求额外 permission；受保护 middleware
支持精确 Platform/Merchant permission，账号、Session、角色、binding、
Merchant 状态或 grant 撤销在下一请求生效。Auth pool 不参与 access/RBAC
查询。RBAC 的权限目录、角色和 grant 聚合都在 SQL 侧按应用上限加一截断，
Go 对溢出结果 fail closed，避免先在 PostgreSQL 无界生成 JSON。完整真实
PostgreSQL/Redis HTTP E2E 已通过。六个额外的 Tenant metadata GET 分别要求
`merchant.read`、`store.read` 或 `api_key.read`，并把 Platform/Merchant scope
应用于资源选择 SQL；scope 不从 path 之外的 query/header/body 接受。它们只
返回公开编号和 allow-listed metadata，不返回 API Key Secret 材料，也不在
强类型字段 allow-list 定义前返回任意 `checkout_settings` JSON。双 Merchant
测试覆盖相同 Store 公共编号下的 IDOR 隔离和 `404` conceal。

M2 仍未整体关闭：当前 enrollment 仅限初始 Super Admin 的 bootstrap-only
本地交互式一次性操作；常规/后续管理员 MFA enrollment、恢复码和离线重置
尚未完成。Step-up challenge/verify 已能签发严格绑定的一次性 grant；Merchant/
Store/API Key metadata read 与 Merchant/Store/API Key 八个受控写已实现。Tenant create 固定
产生 `DISABLED` 资源，configuration PUT 只能修改 `DISABLED` 资源，activate
只是受控管理状态转换；API Key create-once/revoke 使用独立 envelope/issuance
边界。Merchant HMAC/Nonce 和过期证据调度已实现，并已保护
`POST /api/v1/payment-intents`。Nonce 在认证事务先持久化消费，随后 Tx-A/Tx-B
分别重验 API Key/Merchant/Store version/status；业务失败不回滚 Nonce，认证后
撤销竞态由数据库重检闭合。API Key grace rotation、callback/origin/IP/
branding/security configuration、suspend/delete，以及 Invoice 状态、Wallet
管理等高风险业务写入仍未实现。CSRF
bootstrap 当前只接受 `Sec-Fetch-Site: same-origin`，状态修改请求还要求精确
Origin 和双提交 CSRF；credentialed 跨域 CORS 与 CSP/CORS 浏览器测试未完成，
因此 Admin 前端和 API 只能同源部署。当前 runtime 也只加载
`W2CPAY_MFA_SECRET_KEY_VERSION=1`；配置/API runtime 对任何其他版本 fail fast。
旧/新版本并存读取、受控重加密和退役尚未实现。Access TTL 最多 15 分钟，
Session TTL 最多 31 天；全部 MFA 操作默认使用 10 秒 deadline。
v25 已实现 TRON 双来源 finality 的协议/数据库证据边界，Go 单进程采集 runtime、
显式 LOGIN 预配工具和默认关闭的 Compose A/B 容器槽位也已落地；但真实 Provider
Group/LOGIN/DSN/宿主机出口规则仍未落地。v27 已实现受限 Watcher 的双 upstream
shadow 交易扫描，v28 已实现 finalized exact-only Matcher/Allocation/Invoice
事务；但生产 Provider 注册、主网 contract/capacity 演练、付款后
reconciliation、少付/多付/分次和 Webhook Delivery 仍未实现。在恢复、其余高风险业务 Step-up
原子消费、写资源授权和浏览器安全测试形成证据前，不得把这些
基础认证、Tenant metadata read/controlled-write、`/me` 或 Step-up 签发路由作为
生产后台或支付网关放行依据。

登录与 Step-up 的 TOTP 验证成功时均写入
`mfa_used_timesteps(user_id, time_step)` 唯一行；同一实际时间步只能成功一次。
除 `000018`–`000020` 已实现的八个 Tenant/API Key 受控写外，未来每个高风险写函数仍须在
自身事务中消费与 user、Session、IP、action、资源内部 UUID 和 request-body
hash 完全一致的 grant；仅调用 challenge/verify
端点不能授权业务变更。该函数还必须在同一事务复核当前 Merchant-scope
permission，不能把 challenge 创建时的 RBAC 快照当作最长两分钟内持续有效的
授权事实。
管理员认证限流存储不可用时 fail closed。

## 6. M3–M7：业务连续性和匹配边界

### 6.1 显式重新开票

PaymentIntent 从 V1 起就是 `1:N` Invoice Attempt。`UNIQUE(store_id, external_order_id)` 永久保留，普通创建不会因旧 Invoice 过期而隐式生成新账单。`POST /api/v1/payment-intents/{payment_id}/reissue` 使用新的 Idempotency-Key，仅在当前 attempt 为 `EXPIRED/CANCELLED`、零有效 Allocation、无未解决 Review、Watcher 追平且不在恢复模式时创建下一 attempt。

新 attempt 使用新 `invoice_no`、Checkout Token、Quote、地址/尾数，可保留同一 `payment_id/order_id`。旧 Reservation 继续隔离到 `reuse_after`。旧 attempt 迟付时，旧与当前 attempt 均进入 `MANUAL_REVIEW`，不得自动选择一笔并发出 `paid`。

### 6.2 RPO 缺口

备份 manifest 保存数据库 LSN/时间、schema/app 版本和 chain cursor。恢复后系统先进入 `RECOVERY_MODE`，暂停新建、重开、Webhook 投递和人工补单；从恢复时间对应区块、恢复 cursor-reorg depth、最早未终态账单起始区块三者的最早位置，对全部已知活跃及隔离钱包幂等补扫。

当前恢复脚本在验证前把 archive、manifest、签名、passphrase 和签名公钥复制到
私有只读快照；校验和实际 restore 只使用这份快照，拒绝 symlink/非普通文件，
关闭验证后源路径被替换的 verify/use TOCTOU。该输入完整性加固不替代下面的
RPO 缺口对账。

能匹配的交易重建事实；无法匹配的 RPO 缺口转账进入 `ORPHANED_RECOVERY`，只能人工调查。商户 SDK 应持久化创建响应中的 `payment_id/invoice_no/address/amount/attempt_no`，可选保存网关签名 creation receipt；这些只作为恢复证据，永远不能直接使 Invoice 进入 `PAID`。完成对账报告并人工批准后才退出恢复模式。

恢复目标在 `pg_restore` 前撤销 PUBLIC/所有显式非超级用户 CONNECT 并终止
会话。撤权后必须枚举每个非 superuser role 的有效 CONNECT；继承 membership
和 database owner 隐式权限都在检查范围内，任何残留路径 fail closed。强制
验证过程中只临时开放精确 capability CONNECT，并要求有效 CONNECT 图双向
精确等于 9 个 capability + 9 个 matching LOGIN；多余或缺失角色均失败。
无论目标是 primary 还是 non-primary，即使验证成功，`restore.sh` 最后也重新
隔离，不允许“恢复成功”隐式等价于“可以接流量”。

只有完成 RPO-gap 对账和人工审批后，操作员才能同时声明
`W2CPAY_PROMOTE_CONFIRM=PROMOTE:<database>` 与
`W2CPAY_RPO_RECONCILED=RPO_GAP_RECONCILED`，再执行显式 promotion。
Promotion 从已知隔离状态开始，临时 provision 后重跑完整 restore verification；
失败、信号或中断必须由 guard 重新隔离并终止会话，成功才保留精确 capability
CONNECT，且有效集合仍必须恰好是上述 16 个角色。该 RPO 环境变量只是人工
断言，不是链上补扫证据。Promotion 不自动启动 API、Worker、Watcher、Rate
Ingestor，也不
自动切换流量。

### 6.3 Manual Review 出口

保留原需求的十个公共状态，不增加 `CLOSED`。当复核证明没有有效付款、无 active Allocation、Watcher 已越过安全窗口且无待处理链查询时：

- 尚未到期且原业务仍有效：`MANUAL_REVIEW → PENDING`；
- 已到期：`MANUAL_REVIEW → EXPIRED`；
- 仅当案件由合法取消后异常证据触发且取消仍有效：`MANUAL_REVIEW → CANCELLED`。

必须填写 `review_resolution_code/reason`、step-up、版本和完整审计；任何后来出现的新链证据再进入 `MANUAL_REVIEW`，不能直接 `PAID`。

当前旧 `payments.resolve_manual_review_no_valid_payment` 已被 `000016` 撤销
API `EXECUTE`，且尚无在同一事务消费 Step-up grant 的人工复核或支付状态变更
入口；因此上述出口是必须完成的安全契约，不是现阶段可调用能力。

### 6.4 V1 自动匹配

V1 自动匹配只允许：

1. 地址 + 官方合约 + 时间窗 + expected 原子金额的唯一精确匹配；
2. 地址在窗口内只有一张可归属账单时的 `EXCLUSIVE` 匹配。

`from_address`/sender 只显示为人工复核上下文，不属于自动 Guard；交易所热钱包、代理支付和同一 sender 多订单都不会提高自动匹配置信度。`SENDER_BOUND` 不进入 V1 enum、索引或状态机。

### 6.5 尾数容量

Reservation 保存 `base_amount_atomic`、`suffix_config_version` 和 bucket。容量公式：

```text
N = floor((suffix_max_atomic - suffix_min_atomic) / suffix_step_atomic) + 1
```

默认四位尾数 `0.0001–0.0099` 对单钱包、同 base、重叠窗口只有 99 个槽位，必须如实显示容量。调度先按同 base bucket 利用率跨钱包分散，再按总 pending、last assigned、priority 排序；Store/base 设置软硬上限和速率限制，数据库 reservation 唯一约束仍是最终事实。

Prometheus 不把 base amount、Store、Invoice 作为高基数 label；只上报 aggregate conflict/exhaustion/probe histogram 和每钱包最大 bucket utilization。具体 base 占用通过后台 Top-N 查询展示。修改尾数配置必须创建新版本，历史账单金额不变。

## 7. L1–L6 协议加固

1. **未知 Key 时序**：未知/禁用 `key_id` 使用进程启动时 CSPRNG 生成的、
   与真实 Secret carrier 同长度的 dummy secret 执行同算法 HMAC，不能调用
   解密器/KMS；统一 `401`。DB/KEK/KMS 系统故障为 503。
2. **Secret 内存**：默认只缓存密文和 metadata；每次请求解密到短生命周期
   buffer，使用后尽力清零。API、Worker、Watcher 在配置加载前设置并验证
   `RLIMIT_CORE=0`、`PR_SET_DUMPABLE=0`，Compose 也固定 core 0/0；失败即退出。
   若性能测试证明必要，明文缓存只能通过 feature flag、短 TTL、容量上限和
   轮换失效启用。
3. **版本字段**：全系统只使用 `invoice_version`；请求使用 `expected_invoice_version`，Webhook 同名，不再维护第二套状态版本字段。
4. **重复头/走私**：`X-API-Key`、`X-Timestamp`、`X-Nonce`、`X-Signature`、`Idempotency-Key` 任一重复、折叠或含非法空白立即拒绝；Nginx 与应用限制 Content-Length/Transfer-Encoding、Host、request target 和 hop-by-hop header 的歧义。
5. **绝对汇率边界**：`pricing.exchange_rate_pairs` 对每个
   pricing/payment pair 保存绝对 min/max、最大来源偏差、最小独立
   trust-domain 数、最大 observation/quote 年龄和 commit margin；超界、
   过期、来源不足或同源重复一律 fail closed。
6. **Quote 语义**：Invoice 提交前 quote 必须仍有效且覆盖 commit margin；提交后 quote 到期仅供审计，支付金额锁定至 Invoice 到期；reissue 取得新 quote。

## 8. 强制验收证据

- 两个独立信任域对同一链上事实达成一致且满足既定 finality 策略后才可
  `PAID`；任一缺失、过期或冲突都不能 `PAID`。
- Shadow Watcher 只有在完整连续窗口、稳定 header、精确 transaction/receipt
  集合、官方合约/topic、目标地址和原子金额全部通过后，才能原子写候选链事实/
  probe/batch/cursor；任一 stale/config/target drift/conflict 均不得部分提交。
- 以 Watcher 真实 LOGIN 直接读写 cursor/wallet 或 DML transaction/probe/
  Invoice/Allocation/Outbox 均失败；Redis 清空不影响 cursor 或 Watcher
  readiness。
- 双来源 omission/source-only/hard-conflict、事件消失/reorg、collector
  compromise、付款后 reconciliation 与真实 v28 restore/promotion 演练证据尚未
  全部关闭，完成前禁止真实收款放行；SQL032 只是只读 Matcher/付款事实边界审计，
  不替代完整灾备与链上对账演练。
- 以 API/Watcher/Worker 数据库角色直接更新受保护列均失败。
- 幂等流程在 claim 后、quote 后、核心 commit 后逐点 kill，恢复结果唯一。
- 延迟/超时 Rate Provider 只影响独立 Ingestor；API 不直接连接 Provider，
  且不持有 wallet/bucket 行锁。
- 同一 Rate Source 的多个 Backend 无论成功几次只贡献一票；不同
  `trust_domain` 才满足多来源策略，MARKET 与 MANUAL_FIXED 不混算。
- Rate lease 被接管或配置版本变化后，旧 owner 的 ingest/complete 失败；旧
  ACTIVE evidence 已撤销，`REPLAYED/INELIGIBLE/CONFLICT` 行为确定。
- Rate Secret reference/material 不进入 read-only projection、evidence 或
  日志；resolver 故障 fail closed。
- Blacklist unknown/expired/conflict 禁止新分配；已 paid 历史不被改写。
- Refresh reuse 撤销整个 family；同一 TOTP time step 串行和并发重放均失败。
- 并发 reissue 最多产生一个 attempt；旧 attempt 迟付不会自动履约。
- 恢复旧快照后 RPO 缺口交易进入 orphan review，不按金额猜单。
- primary/non-primary restore 成功后所有非 superuser 的有效 CONNECT 均为空，
  包含继承/owner 绕过负测；promotion 任一点失败都重新隔离，成功图恰好为
  9 个 capability + 9 个 matching LOGIN，且不自动启动应用进程。
- `MANUAL_REVIEW` 无付款案件可以受控结束；任何绕过审计/step-up 的调用失败。
- 同一 sender 的两个订单不会因 sender 自动错配。
- 同 base 压测达到软/硬限制时行为确定，且所有 expected amount 唯一。
- 重复认证头、未知 key、极端/过期 quote 和版本乱序均有负向测试。
