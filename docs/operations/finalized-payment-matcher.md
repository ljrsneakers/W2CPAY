# Finalized Payment Matcher 运行手册

## 1. 版本范围

V28 的 Matcher 是一个独立、无外网依赖的数据库调度进程。它只实现第一条
保守的自动认款路径：

- TRON Mainnet；
- 官方 USDT-TRC20 合约；
- V27 双源 discovery 已提交且事件结论为 `SHARED`；
- V25 finality decision 为数据库评估的 `SATISFIED`；
- 地址、Chain Asset、官方合约、链上时间和完整原子金额同时匹配；
- 只有一张当前 Invoice 满足全部条件；
- Invoice 的精确金额 Reservation 仍有效且未释放；
- 收款钱包归属已验证或已审批豁免，并且 Tether blacklist 合规证据仍为
  `CLEAR` 且未过期。

Matcher 不实现少付、多付、分次支付、独占地址启发式、sender 绑定、人工
补单、退款或 reorg 后的自动冲正。这些情况不得按“最接近金额”猜单，也不得
通过浏览器提交的 txid 或返回跳转改变付款状态。

`PaymentIntent` 的计价币种与链上结算事实严格分离。计价币种可以是
`FIAT` 或 `CRYPTO`，例如 USD、BTC 或 USDT；Matcher 只读取创建 Invoice 时
已经锁定的 USDT-TRC20 Chain Asset、地址与原子整数金额，不读取计价币种来
决定归属。

## 2. 信任与权限边界

Matcher 使用独立 PostgreSQL LOGIN，并且只继承 `w2cpay_matcher` NOLOGIN
capability。该进程：

- 不持有 Redis 凭据；
- 不持有 TRON Provider、Finality Attestor 或 discovery collector 凭据；
- 不持有 JWT、API Key KEK、配置加密密钥或 Webhook Secret；
- 不接收 txid、Invoice ID、地址、金额、匹配方法或 finality 结论作为运行参数；
- 只可调用数据库暴露的有界 batch 函数。

Watcher 不能继承 Matcher capability，也不能执行付款分配函数。API、Worker、
Finality Attestor 和普通只读角色同样不能执行这些函数。Matcher 对底层
Invoice、Allocation、Transaction、History 和 Outbox 表没有任意 DML 权限。

## 3. 每轮处理

每轮由两个数据库事务组成：

1. 有界评估尚未完成的 finality probe。候选 Transaction 由数据库选择，
   调用方只能提供 batch 上限；
2. 有界处理已经终局化的唯一精确匹配。数据库重新推导 Transaction、
   Invoice、Reservation、钱包合规和全部证据关系。

第二步不是对第一步结果的盲目信任。提交 `PAID` 前，数据库会在同一事务内
重新验证：

- Transaction 仍是成功的官方 USDT Transfer；
- V27 committed `SHARED` 事件与 Transaction 的不可变字段一致；
- 没有影响该 discovery 世代的 `RECORDED_CONFLICT`；
- V25 finality decision 和独立 evidence rows 仍满足策略；
- 没有后到的相反 finality 证据；
- Invoice 是 PaymentIntent 的 current attempt；
- 匹配候选唯一，地址、Chain Asset、合约、时间和完整原子金额相同；
- 同一地址、Chain Asset、金额和 Invoice 时间窗内不存在另一笔已提交的 V2
  `SHARED` 成功链事实；竞争事实即使 finality 仍为 `PENDING` 也会阻断自动认款；
- Reservation、钱包归属及最新合规证据仍满足要求；
- Transaction 和 Invoice 均没有冲突的有效 Allocation。

Go 进程不能缩短或跳过这些条件。

两个批处理入口只允许 PostgreSQL `READ COMMITTED`。`REPEATABLE READ` 或
`SERIALIZABLE` 会在入口处 fail closed，因为 Matcher 必须在等待 advisory/row
lock 后取得新的 statement snapshot，才能看见刚刚提交的冲突或竞争证据。

## 4. 原子提交

成功匹配在一个 PostgreSQL 事务内完成：

1. 按固定顺序锁定 Transaction、Finality、Invoice 和相关 Reservation/钱包
   事实；
2. 创建绑定完整链事件和 finality decision 的 `CONFIRMED`
   `EXACT_AMOUNT` Allocation；
3. 将 Transaction 标记为 `ALLOCATED`；
4. 从有效起始状态依次推进 `DETECTED`、`CONFIRMING`、`PAID`；
5. 每个状态版本写入精确对应的 `invoice_status_history` 和 Outbox event；
6. 从有效 Allocation 聚合重新计算 received/confirmed 原子金额与显示金额；
7. 最终 deferred constraints 再验证 Allocation、finality、钱包合规、聚合、
   History 和 Outbox 的一致性。

任一步失败都回滚整个事务。不存在对 `invoices.status` 的通用
`UPDATE ... SET status = 'PAID'` 入口。

如果链上 `block_timestamp` 在账单过期时刻之前，但扫描或 finality 稍后才
完成，数据库可把仍为 current attempt 的 `EXPIRED` Invoice 作为“迟到扫描”
继续走上述严格路径。链上时间在 `expires_at` 之后、已经 reissue 的旧 attempt、
取消账单或其他隔离窗口事实都不进入 V28 自动认款路径。

V28 成功认款后保留金额 Reservation，不立即释放尾数；这是为了避免在尚未完成
链上 reconciliation 时过早复用相同地址和金额。V28 会按当前开放 Invoice
重算钱包 `current_pending_count`，但 Reservation 的 `reuse_after` 释放、
wallet daily counter 从 reserved 到 confirmed 的对账，以及历史 EXPIRED
账单造成的容量回收仍属于后续 Worker/Reconciler。运维人员不得通过直接删
Reservation 或手工改计数来“腾容量”。

## 5. 运行配置

Matcher 只接受进程级上限：

- `W2CPAY_MATCHER_POLL_INTERVAL`
- `W2CPAY_MATCHER_RUN_TIMEOUT`
- `W2CPAY_MATCHER_BATCH_SIZE`
- `W2CPAY_MATCHER_INITIAL_BACKOFF`
- 通用 shutdown、dependency timeout、heartbeat 和日志配置
- Matcher 专用 PostgreSQL DSN Secret

这些配置不能选择网络、资产、合约、钱包、Invoice 或付款金额。生产环境不得
把 Matcher DSN 复用于 Watcher、API、Worker 或运维工具。

## 6. 健康与告警

readiness 只有在 PostgreSQL 可用且 Matcher 至少完成一轮受限处理后才成功。
至少监控：

- 每轮 finality evaluated/satisfied/pending/conflict 数；
- 每轮 exact scanned/matched/skipped 数；
- Transaction `UNMATCHED` 与 finality `PENDING/CONFLICT` 积压；
- Matcher 循环错误、退避时间和最后成功时间；
- 钱包 compliance 过期、`UNKNOWN` 或 `BLACKLISTED` 数；
- discovery `RECORDED_CONFLICT`、finality 相反证据和共享事件缺失；
- Invoice/Allocation/Outbox deferred constraint 失败。

如果出现 evidence conflict、数据库约束失败或重复重启：

1. 停止 Matcher；
2. 保留 discovery、finality、Transaction、Allocation 与审计证据；
3. 不要直接修改 Invoice 或删除冲突 witness；
4. 核对 Provider Group、独立基础设施和链上 canonical evidence；
5. 通过受控人工复核或后续 reconciliation 流程处置；
6. 在修复根因并完成验证后再恢复 Matcher。

数据库契约/约束、权限或返回结构错误会使 Matcher 直接停止；只有明确的连接、
超时、资源和数据库重启类错误才自动退避重试。不得把持续的 contract failure
当成普通数据库抖动并无限重启。

## 7. 验证门禁

只能在明确的 disposable PostgreSQL 16 clean-v28 数据库运行：

- `make test-finalized-payment-matcher`：完整负向矩阵、三种计价币和正向 exact
  结算；
- `make test-finalized-payment-matcher-concurrency`：两个独立数据库会话同时争抢
  三个 Invoice，要求总计只成功三笔、Allocation/History/Outbox 无重复且重放为
  零；
- `make test-matcher-deployment`：专用角色、Compose、恢复和旧镜像回滚门禁；
- `tests/sql/032_matcher_capability_boundary.sql`：可用于 exact clean-v28 restore
  candidate 的只读权限与持久化证据审计。

SQL031 和并发测试都会写入固定 fixture，禁止在生产库、备份恢复候选库或后续仍
要使用的数据库运行。Restore 只运行 SQL023、SQL025 和 SQL032。

## 8. 生产放行限制

V28 只打通 finalized exact-match 数据库闭环，不代表完整支付产品已经完成。
Webhook Delivery、Telegram、后台复核、少付/多付/分次处理、reorg 付款恢复和
商户发货闭环仍是后续阶段。

V28 只能阻断提交时已经可见的竞争链事实。付款提交之后才被 discovery 发现的
额外转账、后到相反 finality 证据或极端 canonicality 变化，仍需要独立的持续
Reconciler 将账单/事件升级为人工复核并通知商户；当前版本尚未实现该闭环。
因此即使 exact-only Matcher 测试通过，也不能据此开启真实自动发货。

一旦存在 V28 Allocation、`ALLOCATED` Transaction 或对应 History/Outbox，
Go migration runner 会在 `golang-migrate` 写入 dirty marker 之前先拒绝
证据态 down，保持 `28:clean`；down SQL 内仍保留同一证据检查，以关闭并发插入
和绕过标准 runner 的路径。任何 schema down 前仍必须停止 Matcher。应用回滚也会在停止当前服务前
探测目标镜像是否包含 `/app/matcher`；缺少该 binary 的旧镜像不能承载 clean-v28
运行图。不得通过删除证据或绕过回滚门禁强行降级。

V27 的 A/B discovery 当前仍由同一个 Watcher 进程读取。即使数据库要求
`SHARED`，这也不能单独证明两个 collector 执行域真实独立。生产放行前仍必须
验证不同 Provider Group、账号、基础设施、DNS/运营方和出口隔离，并确保
finality 的独立 Attestor 也实际使用不同的受审信任域。Discovery 来源与
Finality Attestor 票数永远不能合并计算。
