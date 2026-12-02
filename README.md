# W2C Crypto Pay

W2C Crypto Pay 是一套面向多个独立站、可私有部署、非托管的虚拟币收款网关。

当前代码已完成 **A1 项目基础阶段**和主要 **A2 Merchant/Store/API Key**
安全边界，进入 **A3 多货币报价、钱包与 Invoice**，并完成 **A5 TRON
Watcher** 的非生产 shadow discovery 兼容切片：

> **V39 production-discovery gate：当前仍不能放行生产链上收款。** V38 已提供
> 分离的 Discovery Collector A/B 与不持有 Provider Secret、不能访问公网的
> Aggregator；每个 Collector 由独立 `session_user`、DSN、Slot、Provider Group
> 绑定，只能提交自己的不可变 observation。该 profile 必须显式开启，默认部署不
> 启动生产 discovery，`W2CPAY_DISCOVERY_PRODUCTION_GATE` 默认保持 `BLOCKED`。
> V39 新增无 Provider Secret、无公网出口的数据库专用 Promoter，但它只把状态为
> `COMMITTED` 的一致 aggregation 投影到 `blockchain_transactions` 并初始化
> finality probe；它不建立 finality quorum、不运行 Matcher，也不直接修改 Invoice、
> Allocation 或付款状态。任何 promotion 冲突会持久化为 `BLOCKED` 并停止后续晋升；
> 当前尚无受审计的恢复流程。因此禁止把 V39 描述为已恢复生产付款确认或自动履约。
架构基线、Go 多进程骨架、PostgreSQL 安全迁移、认证安全 primitives、Redis、
Docker Compose、Nginx、初始化管理员及其离线 TOTP 激活边界、八个管理员认证/
当前用户/Step-up 端点、六个受实时 Session/RBAC 保护的 Merchant、Store、
API Key metadata 只读端点，以及两个 Tenant create-only、两个完整配置替换、
两个显式 activate、API Key create-once 和 CAS revoke 的 Step-up 保护端点已经
落地。管理员认证和租户只读访问的真实
PostgreSQL/Redis HTTP E2E 已通过，Step-up 的数据库、服务与 HTTP 安全测试已
通过。v21 接通商户 API HMAC/IP/Timestamp/permission/Nonce 安全边界；v22/v23
进一步接通 `POST /api/v1/payment-intents`：同一接口接受 `FIAT` 或 `CRYPTO`
计价币种，经可信多源报价、地址轮询、唯一金额尾数、两阶段幂等 fencing 和
PostgreSQL 原子事务创建 USDT-TRC20 Invoice，并签发可幂等恢复的加密 Checkout
  token。Worker 现已运行有界的过期运行时证据维护，同时清理 API Nonce 与未消费
  Quote candidate。

v24 已把汇率采集从 API 请求路径中进一步隔离。当前仓库已具备
provider-neutral 的 `internal/rates` Decimal、来源注册、同来源 backend
优先级故障切换 primitive、熔断/健康、新鲜度校验、规范证据与 observation
duplicate/conflict primitives；当前进程每次 claim 仍只装配 Pair Config 选定的
单一 Endpoint。独立 `cmd/rate-ingestor` 已接通最小权限
PostgreSQL repository、generation-fenced lease scheduler、受控采集、证据入库/
完成回报、组合健康检查与有界优雅退出，且不依赖 Redis。`internal/rateproviders`
已实现并测试严格限定官方
host/path 的 `COINBASE_EXCHANGE`（`trust_domain=coinbase.com`）、
`KRAKEN_SPOT`（`trust_domain=kraken.com`）和不发 HTTP 的
`MANUAL_FIXED` adapter。当前仍未提供生产 Provider/Endpoint/Pair Config seed，
也未完成真实外部网络联调、生产来源审批/运营流程或 credential Secret resolver；
因此仓库中的可运行进程不能被解释为已上线的自动市场行情服务。

v25 已加入 TRON Mainnet/官方 USDT-TRC20 的协议原语、安全 RPC 读取和数据库
finality 证据边界。每个 Transfer event 的 fingerprint 固定绑定 checkpoint、
txid、event index、区块、合约、地址和原子金额；数据库只接受由不同
`session_user` 绑定的 provider group 写入证明，并要求至少两个独立 group
一致后才能产生 `SATISFIED` decision。相同 endpoint host、Secret reference
或 credential fingerprint 不能配置成两票，单来源、过期、冲突、错误合约、
失败 receipt 或错误 Mainnet checkpoint 都不能成为 `CONFIRMED` 资金事实。
Go 侧 `internal/finalityattestor` 已提供窄 PostgreSQL repository、严格 TRON
collector 和带 lease/concurrency/失败分类/健康快照的 runner library，并有单元、
安全边界与 PostgreSQL contract 测试；一个 runner 只代表一个
`session_user`/provider group，不评估 quorum，也不改变交易或账单状态。仓库还
把数据库 claim poll 健康与 Provider observation 健康分开：启动后的空 claim
只能证明调度/数据库可达，不能建立 readiness；Provider 失败后即使熔断导致后续
空队列也保持不健康，必须由后续无 Provider 失败且成功
`INGESTED/REPLAYED` 的真实 observation 恢复。因此新部署或长期没有 due probe
的空闲实例会保持/最终变为 not-ready；这是保守可用性限制，不是 Provider 健康
证明。仓库还
提供独立的 Finality Attestor 身份预配 SQL、shell wrapper 和
[运行手册](docs/operations/finality-attestor-provisioning.md)，但这些工具只在
操作员显式执行且数据库中已经存在至少两个经审核的独立 ACTIVE Provider Group
时创建/轮换 LOGIN，不会被通用 provision、restore、update 或 Compose 自动调用。
预配 manifest 是期望保持 `ACTIVE` 的完整权威集合：遗漏身份会被终态
`REVOKED`，后续 manifest 不能复活；既有 `DISABLED/REVOKED` 也不会被静默
重新启用。接收 Secret 前只允许 direct superuser 且要求
`max_prepared_transactions=0`；manifest/密码只经 COPY 进入 temporary、non-WAL
表，不进入应用表。Phase F 先提交全 cluster 的 CONNECT/membership 与 capability
runtime-function fence、遗漏身份 `REVOKED`，再按更保守的规则终止 capability、
managed identity 及其递归入向 membership 闭包中的旧会话，不论边上的
`INHERIT`/`SET ROLE` 选项；
Phase Q 持 role-catalog 锁把 capability 及全部 managed LOGIN 收敛为
`NOLOGIN`/无密码并再次提交。完整 capability/ownership/ACL/跨库验证只在 F/Q
安全收敛后由 Phase A 运行。普通 self-ALTER 会被 F/Q 自动收敛且本身不阻止 A；
unexpected capability ACL、managed-LOGIN object ownership 与连接边界漂移只
阻止重新激活，不能阻止紧急撤权。F fence 暂时覆盖所有
`datallowconn=true` 数据库；A 最终
只恢复当前 W2C 数据库的 capability `CONNECT`，所有其他可连接数据库（包括
`template1`）仍必须拒绝，只有 `datallowconn=false` 豁免。若 F 记录到原有
连接边界漂移，本次 A 会故意失败；操作员审查已提交的 fence 后才能重跑。
候选 LOGIN/密码与精确 membership 必须在同一 Phase-A 事务内通过最终 verifier
才能持久化。pre-F trusted-control gate 从 capability/managed identity 种子递归
检查所有可通过实际 `INHERIT`/`SET ROLE` 入向到达种子的 session-authority，再从
该闭包向外检查其可继承或 `SET ROLE` 到的角色；任一可达角色有高权属性或为数据库
owner，或 capability 已成为对象 owner，均在持久变更/激活前拒绝且不自动接管。
仅有普通 `LOGIN`/`CONNECT` 的 proxy 不因此被拒，但会被 Phase F 纳入会话终止
闭包。trusted-control-plane compromise 必须先外部隔离并由第二 privileged admin
修复。该流程
不依赖可由 `PUBLIC`
调用的 advisory lock；生产必须在编排层串行执行预配，同一 manifest 的并发密码
轮换为 last-writer-wins。Migration/provision 会拒绝非零 2PC 设置，
Attestor runtime 也在每个 claim poll 前只读复核
`max_prepared_transactions=0`、`session_user=current_user` 和 capability
membership；漂移触发 fatal contract stop。生产仍须在配置和重启后监控中持续
硬钉该 postmaster 参数。仓库 Compose 已用 PostgreSQL command-line `-c` 覆盖
和 `SHOW=0` healthcheck 双重门禁；外部/托管 PostgreSQL 必须提供等价控制。

v26 完成了 **TRON shadow discovery** 纵向切片。`cmd/watcher` 已从 heartbeat
骨架接通 `internal/chainscanner`：由 PostgreSQL 领取 generation-fenced、
Provider/Endpoint/目标地址版本绑定的连续区块窗口，经安全 TRON RPC 对区块头、
交易集合、receipt 集合、官方 USDT `Transfer`、地址和原子金额进行严格验证，
再用一个数据库事务幂等保存 `blockchain_transactions`、不可变 discovery batch、
初始化每个合格独立 Provider Group 的 finality probe 并推进权威 cursor。任一
区块/窗口不完整、目标集合漂移、租约/配置过期或既有事件证据冲突都不推进
cursor。Watcher 只依赖 PostgreSQL 与受限 egress，不使用 Redis，也不能分配
Invoice、改变付款状态或产生 Webhook。运维边界见
[TRON Shadow Discovery Watcher](docs/operations/tron-shadow-watcher.md)。

v27 在这个 shadow 边界上增加 **双来源遗漏可观测性**：数据库 owner 为每个
官方链资产固定两个经审核的 Provider Group、精确配置版本和独立性审核摘要；
同一个受限 Watcher 在一份配对 lease 内向 A/B 分别读取共同 solidified 前缀，
追加保存两套区块/事件 witness，再以 source-neutral union 生成候选链事实。
相同 header 但事件集合或完整集合计数不同会保留为 `DISPUTED`，而不是把遗漏的
事件静默丢弃；solidified header、parent 或不可变事件事实矛盾则只追加冲突证据，
不推进 cursor。数据库 commit 还以 cursor 最后提交的 height/hash 复核重叠
baseline block hash，或紧邻窗口首块 parent hash，确保 `rewind=0` 和 V1→V2
迁移也不能绕过 committed-history continuity。原始 JSON digest 只作 provenance，
语义相同但字节不同不构成分歧。运维和独立性审核边界见
[TRON Dual-source Discovery](docs/operations/tron-dual-source-discovery.md)。

v27 本身仍不是 chain-finality quorum：A/B discovery 兼容实现由同一个 Watcher
执行，`SHARED`、`SOURCE_A_ONLY`、`SOURCE_B_ONLY` 只表示发现分类。任何付款最终
结果仍必须由 v25 中不同 group-bound LOGIN/进程运行的 Finality Attestor 形成
独立 `SATISFIED` decision；discovery 来源数和 finality 票数禁止相加。V37 已在
production 禁用该 Watcher，因此这些能力当前不能构成生产收款路径。

v38 新增独立单源 discovery 执行边界。`discovery-collector-a/b` 使用同一只处理
单 Provider Group 的二进制，但分别加载独立 DSN/LOGIN、Slot 和出口网络；数据库
根据 `session_user` 返回唯一 Group/Endpoint，并拒绝跨 Slot、过期配置版本和 stale
lease 写入。Collector 提交的 canonical manifest/event 排除 Provider 特有响应
摘要，Aggregator 不读取 Endpoint、Provider credential 或公网，只比较数据库中
两份不可变 observation 并保留一致/冲突决定。V40 runtime 还支持固定 Header 的
file-only API Key；credential Ref/fingerprint 必须与数据库 Claim 和签名验收材料
一致，明文 Key 不得进入环境、镜像或日志。Compose 中不同容器、bridge、Secret 名称只是可审计的逻辑隔离，不能
证明两个上游在运营方、云账户、ASN、节点实现或控制平面上真实独立，生产启用前仍
需外部证据和双人审批。运维边界见
[Independent TRON Discovery](docs/operations/tron-independent-discovery.md)。

v39 新增数据库专用 `discovery-promoter`。Promoter 只领取 V38 Aggregator 已经
持久化为 `COMMITTED` 的 aggregation，重新验证官方 USDT-TRC20 合约、完整连续
区块、跨窗口 parent hash、当前钱包目标快照、Provider Manifest 与不可变事件，
然后幂等投影到 `blockchain_transactions` 并初始化独立 finality probe。Promoter
没有 Provider credential 或公网出口，也没有修改 Invoice、Allocation、Webhook
或付款状态的权限。写入交易账本只是待确认链上事实：仍须由独立 Finality Attestor
形成 quorum，再由 Matcher 才可能推进付款状态。

确定性证据冲突会原子回滚部分写入并把 promotion 持久化为 `BLOCKED`；同一链资产
后续窗口随即停链，Promoter readiness 保持失败。V52 提供受审计的离线恢复命令，
但它不能直接清除 `BLOCKED`：必须重新采集 BLOCKED 之后的双 Provider 证据，并依次
经过 Requester、Security、Operations、Executor 四个隔离职责。因此生产 discovery profile
和 `W2CPAY_DISCOVERY_PRODUCTION_GATE` 继续默认关闭/`BLOCKED`。完整边界见
[TRON Discovery Safe Promotion](docs/operations/tron-discovery-promotion.md)。

v40 为独立 Collector 增加固定 `TRON-PRO-API-KEY` Header 的 file-only Provider
认证，并增加离线的 BLOCKED Recovery 请求/审批数据库边界。A/B Key 使用不同宿主机
私有文件 bind、Ref 和 fingerprint；Aggregator/Promoter 不持有这些 Key。Recovery
V52 已替换早期双角色设计：恢复要求四个独立身份，旧 promotion 永久 `ABANDONED`，
只有 fresh replay 可保持 `COMMITTED` 并重新走 Promoter/Finality。恢复命令不会修改
付款或履约状态，production gate 继续默认 `BLOCKED`。详见
[Discovery Provider Auth 与 BLOCKED Recovery](docs/operations/discovery-provider-auth-and-recovery.md)。

v41 增加短期双签名的真实双 Provider 上线验收包：A/B DNS/IP、ASN、egress、云控制面、
运营主体和后端实现证据声明，与 Manifest、Provider Key fingerprint 和数据库 ACTIVE
激活快照绑定到同一 Acceptance Report。受控 launcher 只有在完整性、时效、碰撞和
两名不同审核人的 detached signature 全部通过后才向子进程开放 gate。该检查只能验证
证据包的一致性，不能自行证明法律主体或底层节点真实独立；production gate 仍默认
`BLOCKED`。详见 [Production 双 Provider 上线验收](docs/operations/production-provider-acceptance.md)。

v43 增加 Production Activation 生命周期与紧急撤销边界。专用 Verifier 周期返回
`ACTIVE/EXPIRING/EXPIRED/REVOKED/INVALIDATED`；到期前 24 小时只告警，终态只停止
Collector A/B、Aggregator 和 Promoter，不停止 API 或 Payment/Webhook Worker。专用
Revoker 必须独立于申请人和两类审批人。systemd/cron 仅提供未启用示例，详见
[Production Activation 生命周期](docs/operations/production-activation-lifecycle.md)。

v28 新增独立、仅连接 PostgreSQL 的 Matcher，并只打通一条保守自动认款路径：
官方 USDT-TRC20、已提交 V2 `SHARED`、当前有效的独立 finality quorum、唯一
current Invoice、未释放精确 Reservation、完整原子金额、链上时间窗口和新鲜
`CLEAR` 钱包合规证据必须同时成立。数据库在一个事务中建立不可变 Allocation，
依次提交 `DETECTED → CONFIRMING → PAID`，并为每个版本同时写 History 与 Outbox。
少付、多付、分次、歧义、过期后付款、取消或已 reissue 的旧 attempt 均不猜单。
订单计价仍可为 `FIAT` 或 `CRYPTO`；Matcher 只消费 Invoice 已锁定的链上结算事实。

v29 新增独立、仅连接 PostgreSQL 的 Payment Reconciler：按冻结 generation
高水位周期重扫 V28 已支付事实，只有迟到 finality 矛盾、精确绑定结算交易的
canonical conflict witness，或归属窗口内另一笔 committed V2 `SHARED` 精确转账
才能追加 Finding 并升级为 `MANUAL_REVIEW`。区块范围只作 GiST 搜索预过滤，不能
单独推翻付款。原 `payment.paid` Outbox 会按实际投递状态冻结或置为不可复活的
`DEAD`，同时向数据库 Outbox 追加带 `fulfillment_hold_required=true` 的人工复核
事件；V30 Worker 会在已配置有效 Endpoint 时执行持久化安全投递。详见
[Payment Reconciler](docs/operations/payment-reconciler.md)。

这仍不是完整付款产品。汇率生产注册/管理与真实采集、公开 Checkout 状态页、
真实独立 Provider/Collector/Attestor 执行域、Webhook Endpoint 管理 API、
Telegram、正式后台复核与商户发货 hold/ack 闭环仍需后续实现。Compose 已提供默认关闭的显式
`finality-attestors` profile：A/B 是两个容器、挂载不同命名 DSN Secret，并分别
使用 `finality-egress-a/b` outward-facing bridge；它们仍共享内部 database
network，bridge 本身不强制目的域名/IP，也不证明经济或运营独立。现有能力尚未
组成付款闭环，在独立性审核、宿主机出口策略和主网演练完成前不能用于真实收款或
自动发货。

## 关键业务边界

- PaymentIntent 不是“仅法币订单”：订单计价使用独立的 Pricing Currency
  Registry，`pricing.currencies.kind` 同时支持 `FIAT` 与 `CRYPTO`。
- Pricing currency 与 settlement asset（链上实际收款资产）是两个独立维度；
  V1 settlement/payment 轨道固定为 TRON 上的 USDT-TRC20。
- 一个受信任汇率 `Source` 表示一个独立经济来源和 `trust_domain`；同一 Source
  下的多个 endpoint/backend 只用于故障切换，永远不能重复计入多来源 quorum。
  来源身份来自受控注册配置，不接受 Provider 响应或 Merchant 请求自报。
  当前 Pair Config/composition 只选择一个 Endpoint；同源有序 Endpoint 自动
  切换仍是规划能力，不能通过复制 Provider 行模拟。
- 当前 Rate Ingestor 只接受上述三种 provider code、`auth_scheme=NONE`、空
  credential Secret reference/fingerprint。TLS SPKI pin 仅为 schema 预留，当前
  runtime 尚未执行 pin 校验；V1 列值必须为 `NULL`，非 `NULL` 配置 fail closed。
- 平台只保存公开收款地址，不保存助记词、私钥、钱包密码或交易所凭据。
- `PaymentIntent` 数据模型预留多个 `Invoice` attempt；显式 reissue 仍是后续能力，
  当前公开路由只创建首个 `PENDING` attempt。
- 生产 `PAID` 最终态必须由两个独立链上数据提供方交叉确认；v25 已把该要求落实为
  数据库不可绕过的 Attestation/Decision guard，Go 侧也已有采集 library；
  v27 的双来源 discovery union 只提高遗漏/伪造可观测性，不能替代两个独立
  Attestor；V38 已拆出 group-bound Collector A/B 和 secretless Aggregator，但
  当前结果只进入 staging decision，尚未接入权威交易表、finality 和付款匹配。

## 已实现

- Go 1.26.5，`api`、`worker`、`watcher`、`rate-ingestor`、
  `finality-attestor`、`migrate`、`w2cpayctl` 七个入口；
- 严格配置校验、`*_FILE` Secret、JSON 日志脱敏、HTTP 超时与优雅退出；
- PostgreSQL 16、Redis 7、依赖健康检查和 Worker/Watcher/Rate Ingestor
  heartbeat；Worker
  只有在首次维护尝试完成且 PostgreSQL、Redis、过期运行时证据维护调度器同时
  健康时才刷新本地 marker；Rate Ingestor 在首次成功 scheduler cycle 后，且
  PostgreSQL 与 scheduler freshness 健康时刷新独立 marker；Watcher 不依赖
  Redis，首次完整窗口原子提交前不置绿，之后只有 PostgreSQL、扫描 freshness、
  cursor lag 和最近运行结果都满足门槛时刷新 marker；
- 多货币、Merchant/Store/API Key、钱包、PaymentIntent/Invoice、幂等 fencing、Outbox、审计等基础表；
- Invoice 受保护列撤权、合法状态边触发器、延迟一致性触发器与窄 `SECURITY DEFINER` 函数；
- `000001`–`000028` 二十八组安全迁移：角色、核心 schema、Invoice 状态保护、
  runtime 最小授权、RBAC seed、专用 bootstrap capability、永久初始化哨兵和
  认证会话/管理员登录/MFA pre-auth/hash-only refresh/logout，以及初始管理员
  TOTP 离线激活窄函数；
- 9 个相互隔离的通用 LOGIN principal：API、专用 Auth、一次性管理员 bootstrap、
  Worker、Watcher、Rate Ingestor、Matcher、只读运维和备份；API 进程使用彼此隔离的业务 DSN 与 Auth
  DSN，bootstrap 账号连接上限为 1；
- CLI 专用数据库 principal 经一次性窄函数初始化 Super Admin，并原子写入
  Platform RBAC 绑定与无密码审计记录；
- `000007` 使 bootstrap singleton 不依赖用户行；当前 runtime provision 会把
  owner/capability 与 9 个通用 LOGIN 的属性、membership 和直接 ACL 收敛到
  9 条精确 LOGIN→capability 映射，并保留唯一不可继承、不可 `SET ROLE` 的
  Matcher→Watcher 身份桥；
- `000008` 撤销 API 对认证会话表的直接写权限，只开放创建会话、轮换 refresh
  token 和撤销会话三个窄函数；refresh token 重放会原子标记 session
  `COMPROMISED`、撤销该 family 并写安全事件；
- `000009` 增加管理员凭据查询、锁定记账和 `credential_version` 防旧密码
  阶段继续；`000010` 增加 TOTP challenge、一次性 timestep、MFA Secret
  AEAD 约束及 challenge-bound Session wrapper，并撤销 API 对旧独立
  `create_auth_session`/`record_admin_login_success` 的执行权；
- `000011` 将管理员认证函数从通用 API principal 移至专用 Auth capability，
  使用两个独立 256-bit carrier：pre-auth token 只通过响应返回，client
  binding 只进入 `Secure; HttpOnly; SameSite=Strict` 的 `__Host-` Cookie；
  数据库只保存二者 SHA-256 摘要，并由单个窄函数原子完成 TOTP timestep
  消费、challenge 消费和 Session 创建；
- `000012` 移除 runtime 可执行的 caller-scoped refresh 原语；Auth 调用方只提交
  presented/new token hash 等最小证据，PostgreSQL 在锁内解析 Session/Family
  scope，并对 USED、已 replacement 或 REVOKED carrier 原子 compromise 整个
  family。数据库返回受 Session 绝对期限约束的实际 refresh expiry，MFA
  pre-auth 和 refresh/Cookie expiry 均规范为 UTC 整秒；该迁移 up/down 都会
  使未完成管理员登录和活跃 Session/token 失效；
- `000013` 移除 Auth 对 caller-scoped logout 原语的执行权；调用方只提交
  presented refresh hash、IP 和 user-agent 摘要，PostgreSQL 按 Session→token
  锁序解析 scope。ACTIVE/USED/REVOKED/EXPIRED carrier 均只能撤销其所属
  Session，重复 logout 幂等且不会把 Session 升级为 `COMPROMISED` 或放大事件；
  该迁移 up/down 同样使未完成管理员登录和活跃 Session/token 失效；
- `000014` 增加永久的初始管理员 MFA enrollment singleton，以及只授予
  bootstrap capability 的 load/activate 窄函数；激活 TOTP 会递增
  `credential_version`、使该用户未完成的登录失效并撤销旧 Session/token。
  singleton 一旦写入就不能重开；已使用该边界的数据库会拒绝 `000014` down；
- `000015` 将每个管理员 Session 绑定到创建时的 `credential_version`，迁移时
  撤销既有活跃 Session，并只向 API capability 授予窄
  `validate_admin_access_session`；密码或 MFA 凭据版本变化会使后续 access
  校验和 refresh 发行立即失败。Session 上的版本快照不可更新；API 也不能
  直接读取 Session、refresh hash 或安全事件表，Auth capability 不获得该
  访问校验函数；
- `000016` 增加管理员 Step-up challenge 与独立的一次性 grant：challenge
  最长 5 分钟、最多 5 次 TOTP 尝试，grant 最长 2 分钟；二者都绑定当前
  user、Session、浏览器 Cookie、来源 IP、action、内部 resource UUID 和最终
  请求摘要，数据库只保存 carrier 的 SHA-256。TOTP timestep 消费、challenge
  完成和 grant 创建在一个事务中提交；grant 只能由 owner-owned 窄函数消费，
  API/Auth runtime 不能直接读取表或调用消费函数。旧的人工复核结案函数已从
  API capability 撤权，防止复用历史 `CONSUMED` challenge；未来业务函数还
  必须在消费时同事务复核当前 Merchant-scope permission，不能只信 challenge
  创建时的 RBAC 快照；
- `000017` 撤销 API 对 Merchant/Store/Origin/IP Rule/API Key 的直接
  INSERT/UPDATE/DELETE、API Key 全表 Secret 读取和直接 Audit INSERT；仅保留
  当前 Tenant reader 所需的 API Key metadata 列 SELECT，并收紧 nonce/hash/
  fingerprint/数组/生命周期约束。down 迁移也不会恢复这些宽权限；
- `000018` 新增 Admin Merchant/Store create-only 窄函数和哈希幂等 receipt。
  首次执行会在同一 PostgreSQL 事务消费与 action/resource/raw-body 完整绑定的
  Step-up grant、复核当前 Session/凭据和实时 `merchant.write`/`store.write`
  权限、创建固定为 `DISABLED` 的资源并写 Audit；相同 scope、路由、幂等键和
  请求摘要只重放同一公开结果，不同摘要返回冲突。API 仍无 Tenant/Audit 直接
  DML，也无 API Key Secret 读取权；
- `000019` 为 Merchant/Store 增加 bigint `version`、不可变命令响应快照和四个
  受控配置/激活函数。完整配置替换只允许目标处于 `DISABLED`，激活只允许
  `DISABLED → ACTIVE`；Merchant 激活仅限 Platform，Store 激活还要求父
  Merchant 已 `ACTIVE`。每次首次执行把 Step-up 消费、实时 RBAC、版本 CAS、
  资源锁、Audit、幂等回执和公开响应快照原子提交；重放返回原始快照而非当前
  可变行。pricing currency 继续同时支持 `FIAT`/`CRYPTO`，且不接受 network、
  asset、Webhook、API Key、URL/Origin/IP 等越界字段。Tenant `ACTIVE` 只是
  行政状态，不是 PaymentIntent 的支付就绪证明；
- `000020` 增加 API Key create-once/CAS revoke 数据库边界：Go 生成 UUIDv7、
  公开 key ID 和 256-bit Secret，以独立外部 KEK keyring 派生的
  AES-256-GCM key 加密完整 Secret carrier；数据库只接收 71-byte v1 envelope、
  hash/fingerprint 和规范 metadata。首次 `201` 才显示 `api_secret`，精确幂等
  replay 返回 `200` metadata-only，任何超时、不确定提交或 issuance 不一致都
  fail closed。吊销不依赖父 Tenant 的 ACTIVE 状态，并以 `expected_version`
   CAS、Step-up、实时 RBAC、Audit 和不可变响应快照原子完成；
- `000021` 增加商户 API HMAC credential lookup 与 PostgreSQL 权威 Nonce
  consume 边界。API runtime 仍不能直接读取 API Secret 或直接 DML
  `auth.api_nonces`；只有状态、expiry、Store/API Key IP 规则交集和数据库时间窗
  都合格的 Key 才返回受绑定的 Secret envelope。有效 HMAC 随后按
  Merchant→Store→API Key 锁序复核版本与资格，并以
  `(api_key_id, nonce_hash)` 唯一约束持久化防重放事实；Redis 只镜像已由
  PostgreSQL 证明的 replay 结果，miss、故障或重启都不能替代数据库放行；
- `000022` 增加 PaymentIntent/Invoice 创建边界：Tx-A 在任何 Quote candidate 准备或 token
  生成前执行 Store-scoped idempotency claim，Tx-B 以 owner/generation fence
  原子完成 quote、钱包和尾数 reservation、Invoice、状态历史、Outbox 与不可变
  replay projection。钱包通过行锁轮询并同时执行 eligibility、容量、金额和
  Merchant business-date 日限额检查；相同地址/网络/资产/合约/精确有效金额由
  数据库唯一约束兜底；
- `000023` 增加币种类型无关的可信报价候选边界。`FIAT` 与 `CRYPTO` 使用同一
  rate-pair、来源信任域、时效、绝对上下界、最大偏差、markup 和 Decimal
  舍入路径；USDT→USDT 走显式 identity quote。API runtime 无权直接读取或写入
  原始报价证据，最终 Invoice 创建仍在 PostgreSQL 内验证报价候选，防止调用方
  伪造 rate/source/amount。窄 dependency-lock helper 按确定顺序对 Pair、
  Chain Asset、Currency 与 Observation 取得 `FOR SHARE`，使配置更新/撤销与
  候选消费串行化；Tx-B 在依赖锁后、进入核心 mutation 前和核心函数返回后三次
  刷新 `clock_timestamp()` 执行期限/commit-margin 栅栏，最后一关过期以
  `40001` 回滚整笔 Quote/Invoice/Outbox 创建。数据库另提供 Worker-only、
  `FOR UPDATE SKIP LOCKED` 有界清理函数，只删除过期且未消费的 `ACTIVE`
  candidate，已消费 candidate 与 Quote provenance 保留；
- `000024` 增加受信任汇率摄取的数据库边界：平台登记 Provider/Trust Domain、
  Endpoint 和 Pair Config，独立 `w2cpay_rate_ingestor_login` 只能执行
  generation-fenced claim、complete、ingest 三个窄函数，不能直接写表。数据库
  从注册配置派生 Source 身份，校验 observation freshness/validity/evidence，
  应用将 Pair Scope key/version、Pair、Source 与 Provider `ExternalEventID`
  绑定为 v2 observation key，数据库保存其摘要；rate、`observed_at`、
  `valid_until` 和 evidence 属于内容 fingerprint。ACTIVE exact replay 返回
  `REPLAYED`，已撤销 evidence 的 exact replay 返回 `INELIGIBLE`，同事件身份
  不同内容返回 `CONFLICT`；同一时间戳的不同 Provider event ID 可各自入库。
  Provider/Endpoint/Pair Config 及 Rate Pair 安全配置
  变化会清 lease、将 runtime 标为 `STALE_CONFIG` 并撤销旧
  ACTIVE evidence，旧 LEGACY ACTIVE observation 在升级时 fail closed 撤销。
  Endpoint 只保存 opaque `credential_secret_ref`，不保存 Secret material；
- `000025` 增加 TRON finality 数据库真实性边界：固定 Mainnet checkpoint 和
  Tether 官方 USDT 合约，使用与 Go 相同的字节级 event fingerprint；每个独立
  provider group 由专用数据库 `session_user` 绑定，claim/ingest/complete 与
  Watcher evaluate 权限相互隔离。证明、decision evidence 追加不可变，
  `SATISFIED`/`CONFIRMED` 由 deferred guard 在提交时重算至少两组新鲜一致证据，
  并复核 provider/group/endpoint 状态和配置版本。迁移对旧 Watcher 写入和
  downgrade 都先持排写锁并在发现无证明资金事实或持久化 v25 数据时拒绝继续；
  `internal/finalityattestor` 已实现窄函数 repository、严格 collector 和
  runner library；`cmd/finality-attestor`、严格 config/process composition、
  readiness heartbeat 与 Docker binary 也已接通。专用预配工具能在已有独立
  ACTIVE Provider Group 的前提下显式创建/轮换 group-bound LOGIN。当前已有
  默认关闭的 Compose A/B 容器槽位、不同命名 DSN Secret 和分开的 outward-facing
  bridge，但真实身份/DSN/宿主机出口策略与付款匹配运行链路仍不存在；
- `000026` 增加 TRON shadow discovery 数据库边界：owner 配置的权威 cursor、
  generation-fenced window lease、目标地址集合快照、Provider/Endpoint 版本
  fencing、连续完整 block manifest、不可变 discovery batch、Transfer event
  exact replay/conflict，以及链事实与 finality probe 初始化、cursor 推进的原子
  提交。Watcher 无 cursor/wallet/transaction 表直接 DML，只能调用
  `list/claim/commit/fail` 四条窄函数。`internal/chainscanner` 与
  `cmd/watcher` 已接通严格逐块发现、受控并发、Endpoint failover、PostgreSQL
  权威健康与有界退出；该进程不匹配 Invoice、不改状态、不写 Outbox/Webhook，
  Redis 也不参与 cursor 或 readiness；
- `000027` 增加固定 A/B discovery cohort、配对 lease、两套追加式
  block/event witness、source-neutral union/decision、同 header 下 omission
  `DISPUTED` 和 hard-conflict/historical-drift 非推进证据；当前 A/B 仍由一个
  Watcher 执行，不能替代 v25 group-bound Finality Attestor quorum；
- `000028` 增加独立 `w2cpay_matcher` capability 与 DB-only Matcher 进程。只有
  committed V2 `SHARED`、当前有效的 v25 `SATISFIED` evidence、唯一 current
  Invoice/Reservation、官方 USDT-TRC20 精确原子金额、有效链上时间及最新
  `CLEAR` 钱包合规同时成立时，才可原子建立 Allocation 并写入
  `DETECTED/CONFIRMING/PAID` History + Outbox；Pricing Currency 不参与匹配；
- `internal/rates` 已提供不依赖具体供应商的采集安全 primitives：严格 Decimal
  与固定方向、Source/Trust Domain/Pair Scope 注册、同 Source backend
  优先级 failover、超时与熔断、最多每独立 Source 一份 observation、MARKET 与
  MANUAL_FIXED 禁止混算、行情 observed/valid 时效校验、最大 16 KiB 规范 JSON
  evidence 及哈希、v2 事件键 duplicate 与冲突重放区分；
- `internal/rateproviders` 已实现 `COINBASE_EXCHANGE`、`KRAKEN_SPOT`、
  `MANUAL_FIXED` adapter：外部两个 adapter 固定官方 host/path、拒绝跳转/
  代理/非公地址、限制响应体、拒绝重复 JSON key/尾随内容，只接受 string
  Decimal，并生成稳定、无 Secret 的 provider-specific evidence；支持
  DIRECT/INVERSE 的 HALF_EVEN。Coinbase 与 Kraken 都以 provider trade ID
  作为 `ExternalEventID`；Kraken 使用官方 `Trades` 的最后一笔成交，以
  trade price/timestamp 构造 `observed_at` 与稳定 evidence，响应 cursor 仅做
  结构校验、不进入 evidence。Manual Fixed 使用 Pair Scope config version 与
  collector timestamp 组成事件 ID。`cmd/rate-ingestor` 已通过窄数据库函数完成 claim、采集、ingest、
  complete 和健康标记；adapter 仍只有离线/受控测试，没有真实生产网络联调；
- Worker 已接入过期运行时证据调度：每批显式事务先按 context deadline 设置
  本地 `statement_timeout`，再尝试非阻塞 PostgreSQL transaction advisory
  lock；取得后在同一事务依次调用 `auth.purge_expired_api_nonces` 与
  `pricing.purge_expired_payment_intent_quote_candidates_v1`。两类函数都使用
  `FOR UPDATE SKIP LOCKED` 有界删除并分别记录计数，任一类达到 batch size 都会
  继续下一批；第二类失败或返回越界计数时整批回滚。单轮批次数有上限，短暂故障
  使用 full-jitter 指数退避，`42501`/SQLSTATE class `42` 等 schema/权限契约错误
  fail fast。
  取消路径用独立 cleanup context rollback；只观察到 peer 持锁不会刷新 purge
  成功时间。
  Redis 启动或运行故障不停止 PostgreSQL 清理，但会停止整体 heartbeat marker
  刷新，恢复后自动转健康；真实 `w2cpay_worker_login` 对 Nonce 与 Quote
  candidate 两张证据表都无直接权限；
- 纯 Go 短期 access token、随机 refresh token carrier、fail-closed
  Platform/Merchant RBAC evaluator、实时 PostgreSQL grant resolver、Argon2id
  密码阶段、TOTP/MFA challenge、Cookie/Origin/CSRF primitives、组合
  MFA/refresh state-change validator 和 Redis 原子多维滑动窗口限流器；密码、
  Redis 限流、AEAD 和 TOTP 运算均在数据库事务外执行，最终认证提交由一个
  PostgreSQL 窄函数原子完成；
- 管理员浏览器访问已在 API 进程接通八个精确端点：
  `GET /api/admin/v1/auth/csrf`、`POST /api/admin/v1/auth/login`、
  `POST /api/admin/v1/auth/mfa/verify`、
  `POST /api/admin/v1/auth/refresh` 和
  `POST /api/admin/v1/auth/logout`，以及经过 Bearer access token、实时 Session
  和实时 RBAC/角色快照校验的 `GET /api/admin/v1/me`，以及同样经过该
  middleware 的 `POST /api/admin/v1/auth/step-up-challenges` 和
  `POST /api/admin/v1/auth/step-up-challenges/verify`；refresh/logout 只把
  carrier 摘要传入 hash-only 数据库边界。受保护访问通过业务 API pool 调用
  窄 `validate_admin_access_session` 并读取当前 RBAC，Auth pool 仅用于
  login/MFA/refresh/logout 和 Step-up credential 操作。普通 `/me` 不要求
  额外 permission；其他受保护路由
  可声明精确 Platform/Merchant permission，撤销账号、Session、角色或 grant
  会在下一请求生效；RBAC 聚合在 PostgreSQL 侧按上限加一截断并由 Go
  fail closed 检测溢出。真实 PostgreSQL/Redis 的完整 HTTP E2E 已通过；
  常规/后续管理员 MFA enrollment、恢复码和离线重置仍未完成。Step-up
  challenge/verify 与一次性 grant 签发边界已完成；当前下述 Merchant/Store
  create、核心配置替换、activate 及 API Key create/revoke 路由会在真实业务
  事务中消费 grant，Invoice 等其他高风险写入尚未接入；
- A2 已接通六个只读和八个受控写 Admin API：
  `POST /api/admin/v1/merchants`、
  `GET /api/admin/v1/merchants`、
  `GET /api/admin/v1/merchants/{merchant_no}`、
  `PUT /api/admin/v1/merchants/{merchant_no}`、
  `POST /api/admin/v1/merchants/{merchant_no}/actions/activate`、
  `POST /api/admin/v1/merchants/{merchant_no}/stores`、
  `GET /api/admin/v1/merchants/{merchant_no}/stores`、
  `GET /api/admin/v1/merchants/{merchant_no}/stores/{store_no}`、
  `PUT /api/admin/v1/merchants/{merchant_no}/stores/{store_no}`、
  `POST /api/admin/v1/merchants/{merchant_no}/stores/{store_no}/actions/activate`、
  `POST /api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys`、
  `GET /api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys` 和
  `GET /api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}`，
  以及
  `POST /api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}/actions/revoke`。
  每个查询在 SQL 内使用服务端实时授权快照预限定 Platform/Merchant scope，
  越权与不存在统一返回 `404`，列表使用公开编号游标；响应不包含数据库 UUID、
  API Secret 密文、nonce、hash 或密钥版本。计价币种同时返回 `FIAT`/`CRYPTO`
  类型，且不与 V1 的 USDT-TRC20 settlement network/asset 混为一体。八个写
  端点都要求严格同源浏览器 CSRF、一次性 Step-up proof/binding 和
  `Idempotency-Key`；create 只能产生初始 `DISABLED` 资源，PUT 只能完整替换
  `DISABLED` 核心配置，activate 只能执行受控 `DISABLED → ACTIVE`。API Key
  create 要求父 Merchant/Store 均为 `ACTIVE`；首次响应之外不再披露 Secret，
  revoke 即使父 Tenant 已停用仍可执行。通用 PATCH、suspend/disable/resume、
  品牌/Origin/IP、Webhook 和 settlement 配置仍未开放。商户 HMAC 已保护
  `POST /api/v1/auth/probe` 和 `POST /api/v1/payment-intents`；后者要求
  `payment_intent.create`，创建的只是初始 `PENDING` Invoice，绝不表示付款
  成功。
  v21 凭据轮换仍采用“创建新行、切换调用方、CAS 吊销旧行”，尚无同一行 grace
  version table。正式 Admin
  Web 也尚未接入，不能视为完整后台；
- 非 root、只读文件系统、最小 capability 的 Compose 服务；API、Worker、
  Watcher 在读取 Secret 前 fail closed 设置 `RLIMIT_CORE=0` 和
  `PR_SET_DUMPABLE=0`，Compose 同时固定 core soft/hard 为 0；
- Nginx TLS、限流、安全响应头，仅对外发布 80/443；
- 加密备份、恢复前检查、受控恢复、更新和应用镜像回滚脚本；恢复检查与实际
  restore 共用同一个私有只读输入快照，避免验证后替换源文件的 verify/use
  TOCTOU；恢复前收敛集群角色并隔离目标数据库连接，成功或失败都保持隔离，
  只能经独立的 guarded promotion 显式开放；更新脚本在认证边界迁移前停止
  API，并将 API/Auth 数据库 LOGIN 置为 `NOLOGIN` 后终止旧 backend，避免旧
  认证事务越过会话失效快照提交。

## 本地启动

前提：Docker Engine、Docker Compose、GNU Make、Bash 和 OpenSSL。

```bash
cp .env.example .env
make secrets
make dev-cert
make up
```

仓库已提交 `go.sum`；Docker 构建会按锁定的模块版本和校验和下载依赖。只有在明确升级依赖时才应重新执行 `go mod tidy`，并审查 `go.mod` 与 `go.sum` 的变化。

默认仅绑定本机：

- `http://127.0.0.1`：跳转到 HTTPS；
- `https://127.0.0.1/checkout/`：收银台部署占位页；
- `https://127.0.0.1/admin/`：后台部署占位页；
- `https://127.0.0.1/health/ready`：API 依赖就绪状态。

初始化管理员并在受信任的本地交互终端激活其 TOTP：

```bash
make admin ARGS='--username admin --email admin@example.com'
make enroll-admin-totp
```

管理员密码从 `deploy/secrets/admin_password` 读取，不通过命令行传递。
初始化使用专用 `w2cpay_bootstrap_login`，与 API 数据库账号隔离；成功后即使
停用或删除初始管理员，也永久拒绝第二次 bootstrap。
`make enroll-admin-totp` 只接受 stdin/stdout/stderr 都连接到 TTY 的交互运行；
它在本机生成并显示二维码和手工密钥，不调用第三方二维码服务。操作员需输入
`ENROLL` 确认，并在总计 5 分钟内最多尝试 5 次当前六位验证码。激活成功会
递增初始管理员的 `credential_version`，使其未完成登录失效并撤销旧
Session/token。不要在 CI、管道、录屏或会话日志中运行；二维码和手工密钥都是
Secret。

管理员浏览器认证运行参数由 API 进程独占读取：
`W2CPAY_ADMIN_ALLOWED_ORIGINS` 只能包含逗号分隔的精确 HTTPS Origin，
禁止通配符、userinfo、path、query 和 fragment；production/staging 必须显式
配置。Access TTL 默认 10 分钟且最多 15 分钟，Refresh 与 Session TTL 默认均
为 24 小时，Session TTL 最多 31 天，且 Refresh 不得超过 Session 的绝对期限。
全部 MFA 操作默认使用 10 秒 deadline。JWT issuer/audience 是代码固定的
`w2cpay-admin` / `w2cpay-internal-api`，不能通过环境变量改写。
认证限流使用独立的 32-byte `auth_rate_limit_key`，不得复用 JWT 或 MFA
加密密钥。已有部署升级前需重新执行 `make secrets`（不会覆盖已有 Secret）或
由 Secret Manager 配置 `W2CPAY_AUTH_RATE_LIMIT_KEY_FILE`。
API Key envelope 使用另一个独立的 32-byte、多版本外部 KEK keyring：
`W2CPAY_API_KEY_KEK_KEYRING_FILE` 只接受
`<positive-version>=<64-lowercase-hex>` 文件，禁止把材料直接放进环境变量。
`W2CPAY_API_KEY_KEK_ACTIVE_VERSION` 选择新 envelope 的版本；API 启动时会通过
窄数据库函数检查所有已保存 envelope 的历史版本是否齐全，缺少任一版本即拒绝
启动。新增 active version 后应先部署完整 keyring，再切换 active；数据库仍引用
旧版本前不得删除历史 KEK。
`W2CPAY_MFA_SECRET_KEY_VERSION` 当前唯一支持的值是 `1`；配置为其他版本时
配置加载与 API runtime 都会 fail fast、拒绝启动。多版本并存读取和受控重加密
轮换尚未实现。

当前 CSRF bootstrap 只接受浏览器的 `Sec-Fetch-Site: same-origin` 边界，状态
修改请求还必须通过精确 Origin 和双提交 CSRF 校验；尚未实现跨域 credentialed
CORS。因此管理员前端和上述 Admin API 必须部署在同一个 HTTPS Origin，例如
同一主机下的 `/admin/` 与 `/api/admin/v1/`。仅把另一个前端 Origin 加入
`W2CPAY_ADMIN_ALLOWED_ORIGINS`，不会使跨域浏览器流程可用。

该命令只完成首个管理员的一次性 TOTP enrollment 边界。目前没有恢复码或离线
重置流程；丢失 Authenticator 不能依赖本项目自行恢复。八个认证/当前用户/
Step-up 端点、六个 Merchant/Store/API Key metadata GET、六个 Merchant/Store
受控写和两个 API Key 生命周期 POST 已接通；认证、`/me`、租户只读访问和
八个受控写端点的真实 HTTP E2E 已通过，Step-up 已通过数据库、服务和 HTTP
安全测试。八个受控写端点的 grant 同事务消费、实时权限复核、幂等、
版本 CAS、不可变重放与 Audit 边界由 `000018`–`000020` 及
`SQL016`–`SQL018` 覆盖。配置替换只允许 `DISABLED`，activate 只允许受控
`DISABLED → ACTIVE`，且 `ACTIVE` 仅表示管理启用，不表示具备支付凭据、汇率、
钱包、网络或风控就绪条件。实时 Session/RBAC 撤权已进入访问 middleware，
但常规 enrollment、API Key grace rotation、其余业务写接口和完整租户生命周期
仍未完成。商户 API HMAC/Nonce 已接入
`POST /api/v1/payment-intents`，创建路径包含通用 `FIAT`/`CRYPTO` 计价、可信
报价候选、钱包轮询、金额尾数、加密 Checkout token、Tx-A/Tx-B 幂等 fencing
和原子账单/历史/Outbox。Credential Secret resolver、生产 Source 注册与运营
管理、真实外部 Provider 联调、Checkout 公共查询/状态页面、
TRON Finality Attestor 的真实 Provider Group/LOGIN/DSN/宿主机出口限制、
discovery 的主网 contract/capacity 演练、Webhook Endpoint 管理/真实接收端演练和
发货闭环仍未实现。V30 网络 Dispatcher 已实现，但不等于商户履约已安全接通。
v27 的受限 Watcher 只生成 source-neutral 候选与 finality probe；
v28 的 DB-only Matcher 只消费同时满足全部终局性和唯一精确匹配条件的事实；
v29 的 DB-only Reconciler 已持续检查迟到矛盾、精确 canonical conflict 和额外
精确转账；V30 Worker 只消费其 Outbox，不替代人工处置。默认关闭的
Compose profile 只提供
A/B 容器槽位、不同命名 Secret 和分开的 outward-facing bridge，不自动启动，
也不证明两个上游或故障域独立，不能据此部署生产收款。

## 验证

```bash
make validate
```

数据库测试需要 PostgreSQL 16，并按 [数据库说明](db/README.md) 执行迁移、
runtime principal provision 及 smoke/negative 测试。`SQL015`–`SQL018` 不是
最新库上的连续套件，必须分别在 v17、v18、v19、v20 schema 门禁执行；
`SQL019@v21`、`SQL020@v22`、`SQL021@v23`、`SQL022@v24` 与
`SQL024@v25` 分别验证商户认证、PaymentIntent 创建、权威报价、受信 Provider
摄取和 TRON finality 数据库边界。`SQL027@v26` 历史验证 shadow discovery 的
窄函数 ACL、租约/配置 fencing、目标集合竞态、完整窗口原子提交、事件
replay/conflict、Provider failover 和 finality probe 初始化；它会持久化固定
fixture，只能通过 `make test-tron-shadow-discovery` 在显式 disposable PostgreSQL
16 clean-v26 数据库运行。v27 destructive `SQL029` 专门覆盖固定 cohort、A/B
omission/conflict、stable no-evidence replay、exact-lease target list、
last-committed history continuity（含 `rewind=0`/无 V2 witness 的 V1 migration）、
cursor 与证据边界，只能通过
`make test-tron-dual-source-discovery` 在显式 disposable clean-v27 数据库运行。
只读 `SQL030@v27` 曾用于历史 v27 restore/promotion capability/evidence 审计，不写
fixture。

v28 Restore/Promotion 要求 exact clean-v28，并运行 `SQL023`、`SQL025` 与
只读 `SQL032`：`SQL023` 全量验证 Rate Ingestor capability 只有
当前库 `CONNECT`、`pricing` `USAGE` 和三条窄函数 `EXECUTE`，没有应用表/列/
序列/type/large-object/default ACL、对象 ownership 或额外有效应用 routine
`EXECUTE`；`SQL025` 在 v25–v28 上只读复核 finality schema/ownership、固定
Mainnet checkpoint、两组 quorum、Attestor capability 与 Watcher/Attestor
函数分权；`SQL032` 复核 Matcher 的专用身份、无底表 DML、两条窄函数、
READ COMMITTED/2PC 边界、VOLATILE 冲突复核、不可变 Allocation 证据、deferred
guards、保留的 Watcher 隔离和持久化付款事实一致性。会写 fixture 的
`SQL029`/`SQL031` 明确不挂载、不进入 restore。
`internal/finalityattestor` 的测试覆盖 repository 函数契约、严格 evidence
投影、lease/fencing、并发 runner、config/process composition、readiness/
shutdown 与失败路径，包括空 claim 不建立 readiness、Provider failure 后空
队列不恢复和真实 observation 恢复。破坏性 `SQL026` shell fixture 覆盖
2PC=0、`pg_shdepend` parameter ACL、按 `datallowconn` 判定的跨库 effective
CONNECT、Phase-F fence/self-alter containment、Phase-Q capability/identity
quiescence、代理 `SET ROLE` 长会话、managed-LOGIN ownership
fail-closed/recovery、authoritative A/B→A/C，以及两条精确 graph-aware
`CREATEROLE` 门禁：出向 B→NOLOGIN CREATEROLE 与入向 NOLOGIN CREATEROLE→B；
两者都在 pre-F 拒绝并保持 A/B 的 ACTIVE/LOGIN/membership 未变。它不会启动
Attestor，生产库不得执行。

当前验证状态：

- Compose 配置解析通过；
- 所有 Shell 脚本语法检查通过；
- PostgreSQL 16 空库 `000001`→`000028` 已通过；`2026-07-31` 的 clean-v27
  隔离库中只读 `SQL025` 与 `SQL030` 均 PASS；从该 clean baseline 克隆出的
  disposable 数据库运行 destructive `SQL029` 后，`SQL030` 再次 PASS，克隆
  随后删除。历史 clean-v26 的 `SQL028` 空库/完整 `SQL027` fixture 验证也已
  通过；`SQL027`/`SQL029` 都只能用于 disposable 数据库，不能进入 restore
  candidate、promotion 或生产库；
- PostgreSQL 16 全新集群 `000001`→`000028`、通用 runtime provision、
  `SQL025`/只读 `SQL032`、自定义格式备份到另一全新集群的恢复与精确 CONNECT
  图均已 PASS；部署测试 `001/002/003/006`、旧镜像缺少 `/app/matcher` 的
  预停止回滚拒绝和非 root Matcher 镜像检查也已通过。破坏性 `SQL031` 只允许
  disposable clean-v28 数据库，不能进入 restore；确定性的双 PostgreSQL
  会话并发门禁 `tests/sql/033_finalized_payment_matcher_concurrency.sh`
  结果为 `A=0:0:0`、`B=3:3:0`，总计恰好三笔，
  随后 SQL032 仍通过；证据态 `migrate down 1` 会在 dirty marker 前被
  runner 拒绝并保持 `28:clean`；
  `SQL001`–`SQL014` 与
  版本绑定测试按
  `SQL015@v17`、`SQL016@v18`、`SQL017@v19`、`SQL018@v20`、`SQL019@v21`
  、`SQL020@v22`、`SQL021@v23`、`SQL022@v24`、`SQL024@v25` 的隔离迁移矩阵执行；其中会故意破坏角色图的
  `SQL005` 使用独立数据库单独
  验证，未与其他套件共用状态；RBAC 双连接测试同时证明授权事务持有
  Session/User/Binding/Role/RolePermission/Permission 行锁时，并发撤权必须
  等待该事务结束；
- `2026-07-31` fresh `_005` disposable `postgres:16.14-alpine3.23` 环境使用
  SCRAM、`max_prepared_transactions=0` 与 schema `25/dirty=false` 完成
  `bash -n`、TRON finality `SQL024`、provision 前 `SQL025`、`SQL026`、provision
  后 `SQL025` 全序列，逐项 exit 0/PASS；末态无 finality 测试会话和临时
  CREATEROLE control role，容器、网络与匿名卷均已清理。破坏性 `SQL026` 只允许
  在 disposable PostgreSQL 16 clean-v25、clean-v26、clean-v27 或 clean-v28 环境运行，并验证
  Phase-F committed connection/membership fence、self-alter lock containment、
  Phase-Q `NOLOGIN/PASSWORD NULL`、terminal `REVOKED`、可连接 `template1`
  不得豁免、旧 advisory key 不影响流程、capability/proxy `SET ROLE` 旧会话
  终止、managed-LOGIN ownership 漂移的 fail-closed/recovery，以及上述两条
  CREATEROLE graph path；这不代表已有 superuser、database-owner 或
  capability-object-owner 动态 fixture 覆盖；
- 本轮加入跨 Phase 的 schema-version fence 后，又分别在独立 clean-v25、
  clean-v26、clean-v27 与 clean-v28 PostgreSQL 16 临时库执行完整 `SQL026`，均
  PASS；v26 库上的 `SQL025`/`SQL028` 以及 v27 库上的后置
  `SQL025`/`SQL030` 复核也均 PASS；
- 真实 `w2cpay_auth_login` Go→PostgreSQL→AEAD→TOTP→Session 集成测试通过；
  两个请求并发竞争同一 pre-auth carrier 连续 10 轮均恰好创建一个 Session；
- hash-only refresh scope 解析/并发重放、hash-only logout 幂等撤销与事件
  基数、实际 UTC 整秒 expiry、实时数据库
  RBAC resolver 和组合 MFA/refresh Origin+CSRF primitives 的数据库或 Go
  测试通过；八个认证/当前用户/Step-up 端点、实时 Session/RBAC/角色快照与
  撤权的 Gin/真实 PostgreSQL/Redis HTTP E2E 通过；
- 六个 Merchant/Store/API Key metadata GET 端点通过真实
  `w2cpay_api_login`、`w2cpay_auth_login`、PostgreSQL 16 和 Redis 的 HTTP
  E2E；两个 Merchant 使用相同 Store 公共编号的 fixture 验证 SQL 内租户隔离、
  越权/不存在统一 `404`、公开游标、多货币 `FIAT`/`CRYPTO` metadata 以及响应
  不泄漏 UUID 或 API Secret 材料；
- 八个 Merchant/Store/API Key 受控写端点的 Go transport/service/repository 测试覆盖
  严格 JSON、重复 header/cookie、CSRF/Step-up、原文 carrier 隔离、
  FIAT/CRYPTO pricing、幂等重放/冲突、初始 `DISABLED`、完整配置替换、版本
  CAS、受控激活、create-once Secret/replay redaction 与吊销；`SQL016`–`SQL018`
  以真实角色验证 grant 原子消费、实时
  RBAC、幂等唯一约束、不可变响应快照、状态/版本冲突、Audit 及直接
  DML/Secret 读取继续被拒绝；八个写端点的真实 PostgreSQL/Redis HTTP E2E
  已通过。Merchant/Store 路径还以两个独立
  登录和 Step-up 会话并发提交相同 Merchant `expected_version`，验证严格只有
  一个 `200` 和一个 `409 VERSION_CONFLICT`，并覆盖四个 mutation、旧 create/
  update 响应不可变重放、实时 RBAC 撤权及公开响应不泄漏内部 UUID；API Key
  路径覆盖首次 `201` 一次性 Secret、精确重放不再披露、数据库 envelope 反解
  一致、父 Merchant/Store 停用后仍可吊销、错误版本冲突、吊销重放，以及
  Audit/响应快照不含 Secret 材料；
- 商户认证测试覆盖五个单值 Header、raw request target/raw body 签名、
  unknown/ineligible dummy HMAC、数据库时间窗、Store/API Key IP 交集、权限、
  错误签名不消费 Nonce、有效签名 replay、Redis miss/故障回落 PostgreSQL，
  以及 API/Worker 对 `auth.api_nonces` 直接访问继续被拒绝。受保护的探针只
  返回认证事实；PaymentIntent 路由另以同一强制认证边界创建账单；
- PaymentIntent 测试覆盖严格 JSON、金额字符串、`FIAT`/`CRYPTO` 同路径、
  Tx-A/Tx-B fencing、幂等重放/冲突、并发地址/尾数唯一性、钱包资格/容量/日限额、
  报价来源信任域/偏差/时效、伪造报价拒绝、Checkout token tenant-bound
  AEAD 与 PostgreSQL runtime 直接表访问拒绝；
- 过期运行时证据维护测试覆盖 API Nonce 与未消费 Quote candidate 的同事务清理、
  独立计数、第二类失败时整体回滚、立即首次尝试、批次/轮次上限、任一类满批时
  饱和让出、短暂故障恢复、timeout/cancel + 独立 rollback、fatal 契约退出、
  peer observation 不冒充成功、takeover 和 freshness；PostgreSQL 集成使用真实
  Worker LOGIN 验证 advisory-lock 竞争/接管、两张表的直接访问拒绝和精确函数授权；
- 恢复输入替换、symlink/非普通文件、篡改密文、快照清理身份保护、恶意角色
  membership/LOGIN 属性和目标库连接隔离负测通过；custom-format 备份的
  隔离恢复、provision、真实 LOGIN 与 MFA 集成复演通过；
- Go 模块校验、全量 `gofmt`、`go test -count=1 ./...`、`go vet ./...` 和七个 Go 二进制构建通过；

## 恢复库显式放行

`make restore` 对 primary 与 non-primary 目标使用相同的 fail-closed 语义：
即使 restore 和强制安全验证全部成功，目标库仍会重新撤销 runtime
`CONNECT` 并终止现有会话。隔离操作在撤销显式 ACL 后枚举全部非 superuser
角色的有效 `CONNECT`；继承链或 database owner 绕过仍存在时直接失败关闭。
完成 migration compatibility、全地址链补扫、RPO-gap reconciliation、
孤儿转账处理和人工审批后，才可显式放行：

```bash
export W2CPAY_PROMOTE_CONFIRM=PROMOTE:w2cpay_restore_20260728
export W2CPAY_RPO_RECONCILED=RPO_GAP_RECONCILED
make promote-restore TARGET=w2cpay_restore_20260728
unset W2CPAY_PROMOTE_CONFIRM W2CPAY_RPO_RECONCILED
```

Promotion 会从隔离状态开始，临时 provision runtime LOGIN、重新执行完整
`restore-verify`，其中要求 clean-v28、`SQL023` Rate Ingestor capability 全量
ACL/ownership/effective-routine 审计、可复用的只读 `SQL025` TRON finality
审计和只读 `SQL032` Matcher/持久化付款证据审计；任何失败、中断或信号都会再次
隔离目标库。只有验证成功才保留
精确有效 `CONNECT` 图：9 个 capability 加 9 个 matching LOGIN，不能有其他
非 superuser role。Finality Attestor capability 在该图中没有 `CONNECT`，
也没有由 restore/promotion 创建的 LOGIN。该命令不会启动 API、Worker、
Watcher、Rate Ingestor 或 Finality Attestor，服务启动仍是独立的人工切流步骤。
`W2CPAY_RPO_RECONCILED` 是高风险人工声明，不代替实际链上补扫和对账证据。
SQL029/SQL031 因持久化固定 fixture 被明确排除，绝不能用它们替代 SQL032。

## 生产注意事项

- 将 `W2CPAY_ENVIRONMENT` 设为 `production` 或 `staging` 时，缺少真实 TLS 证书会直接拒绝启动；
- 不要公开 PostgreSQL、Redis、API 内部端口、Worker 或 Watcher；
- Secret 文件与数据库备份必须分离保管；备份加密口令不进入数据库备份；
- 回滚脚本只回滚应用镜像，不自动逆向数据库迁移；
- Nginx→API 使用独立内部 `/29` 网络，API 只信任该 CIDR 的转发头；
- production/staging 必须将 `W2CPAY_ADMIN_ALLOWED_ORIGINS` 设置为实际后台
  HTTPS Origin；开发环境未配置时仅默认 `https://127.0.0.1`；
- 当前 Admin 浏览器流程只支持同源 `/admin/` + `/api/admin/v1/`；跨域 CORS
  与 CSP 浏览器测试尚未完成；
- 生产启用非 identity 计价币种前，必须完成已评审 Provider 的真实网络联调、
  受控 Source/Endpoint/Pair Config 注册与持续采集；如果 Provider 需要认证，
  还必须先实现并评审 Secret reference resolver。必须确认 PostgreSQL 中存在仍
  在有效期内的证据。仓库当前不伪造、
  内置或自动 seed 市场价格；同一供应商的多个 endpoint 不能满足多来源要求；
- v25 已建立 TRON 双来源 finality 的协议/数据库证据边界，并已有默认关闭的
  Compose A/B profile、两个独立容器槽位、不同命名 DSN Secret 与分开的
  outward-facing bridge。专用工具可在已有独立 Provider Group 后显式预配 LOGIN，
  readiness 也不会把启动成功或空 claim 冒充为 Provider 健康；但仓库没有自动
  创建 Provider Group/LOGIN/DSN 或宿主机目的地址 allowlist，两个实例仍共享
  database bridge，这些编排不证明 CNAME/operator/cloud account/egress 的真实
  独立性；v27 已把双 upstream 读取、共同 solidified 前缀、两套追加 witness、
  source-neutral union/`DISPUTED` 和 conflict-stop cursor 接入同一个 restricted
  Watcher，能够观察部分遗漏差异，但仍不证明两个独立 collector 执行域或真实
  Provider 独立性。Finality Attestor A/B 的 manifest、独立 LOGIN/DSN、数据库
  `session_user` 身份绑定和 Compose 隔离门禁已经实现，但这只完成 finality
  evidence 边界，不能替代交易发现。V37 已在 production 无条件禁止 legacy
  combined Watcher，默认 Compose 也不包含它；V38 已实现分离的 Discovery
  Collector A/B、独立 DSN/LOGIN/egress 与无 Provider Secret 的 Aggregator，
  V39 又增加数据库专用 Promoter，将 `COMMITTED` aggregation 投影为待 finality
  的权威交易事实。V40 Collector 已支持 file-only `API_KEY_HEADER`，V52 也提供四职责
  隔离的受审计 BLOCKED 恢复流程；但编排和恢复流程都不能自行证明真实外部独立性，所以 production gate
  继续默认 `BLOCKED`，不能据此宣称完成链上收款。v28 已接通 finalized
  exact-only Matcher/Invoice 状态事务，
  v29 已接通付款后 reorg/额外精确转账的持续对账与 fulfillment hold；但
  少付/多付/分次仍未接入这条自动认款路径；商户履约 Hold/ACK 边界已在 v34 实现，
  但不能绕过 finality、Matcher 或 `BLOCKED` 停链门禁。
  v30 已接通 PostgreSQL Outbox→不可变 Event/Delivery/Attempt→Worker 安全 HTTPS
  投递：使用稳定 `delivery_id`、raw-byte HMAC、AEAD Secret、fenced lease、固定重试
  和 SSRF-safe DNS/IP pin；v31–v33 已接通 Webhook Endpoint 创建、验证、激活、
  Secret 轮换和禁用 API，验证 Challenge 使用独立 AEAD，验证 Worker 使用
  DNS/IP pin 与 owner/generation lease fence，所有管理写入均受 step-up、租户 RBAC、
  幂等回执、CAS 和审计约束；v34 已实现 `PAID` 后的履约 Hold、商户 HMAC
  `POST /api/v1/fulfillment-acks`、ACK 幂等绑定、拒绝/超时转人工复核与 Worker
  持久告警。该协议只证明商户接收端接受了通知，不证明商品已经发出；真实商户
  v35 已增加 PHP Receiver SDK、PostgreSQL Receiver 参考状态机和 WooCommerce
  最小安全插件：raw-body 验签、Delivery/Event 去重、Invoice Version 防乱序、
  Paid once-only 命令、风险事件阻断及持久 ACK Outbox 均已覆盖。它们已通过本地
  PHP/SQL 契约测试；v36 又在隔离的 WordPress 6.8.2、WooCommerce 10.0.4、
  MariaDB 11.4.5 上完成真实 HTTP 路由、去重、乱序、风险阻断和 ACK lease/backoff
  E2E，并以 migration 35 固化 `payment.paid` 的 `funding_outcome=EXACT` 线协议事实。
  尚未完成真实商户域名、外网网关、PHP-FPM kill、队列接管和不可逆业务系统演练；
- 当前代码不是完整支付产品，不能用于真实收款或发货。

## 架构文档

- [架构设计总览](docs/architecture/README.md)
- [需求分析与架构决策](docs/architecture/01-requirements-and-decisions.md)
- [系统架构、支付数据流与安全边界](docs/architecture/02-system-and-flows.md)
- [数据库 ER 图与核心数据表](docs/architecture/03-data-model.md)
- [API 清单与账单状态机](docs/architecture/04-api-and-state-machine.md)
- [项目目录与 Docker 部署架构](docs/architecture/05-project-and-deployment.md)
- [V1 开发任务、验收门槛与风险清单](docs/architecture/06-phase-one-plan-and-risks.md)
- [安全审计整改与生产放行约束](docs/architecture/07-security-review-closure.md)
- [API Key 生命周期与一次性 Secret 边界](docs/architecture/08-api-key-lifecycle.md)
- [PHP Receiver SDK](sdk/php/README.md)
- [Node.js / TypeScript SDK](sdk/node/README.md)
- [WooCommerce 插件](integrations/woocommerce/w2c-crypto-pay/README.md)
- [商户 PostgreSQL Receiver 参考](docs/examples/webhook-receiver/postgres/README.md)
- [商户 API HMAC、Nonce 与清理边界](docs/architecture/09-merchant-api-authentication.md)
- [Payment Intents OpenAPI 3.1](docs/openapi/payment-intents-v1.yaml)
- [过期运行时证据维护运行手册](docs/operations/api-nonce-purge.md)
- [Rate Ingestor 受信任汇率运行契约](docs/operations/rate-ingestor.md)
- [Finality Attestor 独立身份预配运行手册](docs/operations/finality-attestor-provisioning.md)
- [Finality Attestor A/B Compose 运行说明](docs/operations/finality-attestor-compose.md)
- [Payment Reconciler 持续对账运行契约](docs/operations/payment-reconciler.md)
- [Webhook Dispatcher 运行与安全边界](docs/operations/webhook-dispatcher.md)
- [Finalized Payment Matcher 运行手册](docs/operations/finalized-payment-matcher.md)
- [TRON Shadow Discovery Watcher 运行说明](docs/operations/tron-shadow-watcher.md)
- [Independent TRON Discovery 运行边界](docs/operations/tron-independent-discovery.md)
- [TRON Discovery Safe Promotion 运行边界](docs/operations/tron-discovery-promotion.md)
- [Discovery Provider Auth 与 BLOCKED Recovery](docs/operations/discovery-provider-auth-and-recovery.md)
- [Production 双 Provider 上线验收](docs/operations/production-provider-acceptance.md)
- [Production Activation 生命周期](docs/operations/production-activation-lifecycle.md)
- [Activation 撤销后的支付与履约影响处置](docs/operations/activation-revocation-payment-impact.md)
