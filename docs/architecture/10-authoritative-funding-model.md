# ADR-010：Invoice 单一权威资金模型（V56）

状态：Accepted for implementation design；本 ADR 不创建 Migration 51，也不宣称功能已上线。

> Schema56 implementation note (2026-08-03): ADR-011 supersedes this
> document's provisional-Allocation semantics for the automatic funding
> writer. Schema56 is confirmed-only: observed/pending finality remains chain
> evidence and does not change Invoice money. The paid-fact, single-truth,
> overpayment and containment rules below remain applicable.

## 决策

资金事实只能由现有四类持久对象组成：`payments.invoices` 是聚合快照，
`payments.payment_allocations` 是链事件到 Invoice 的唯一归属，
`payments.invoice_status_history` 是不可变状态/version 证据，`infra.outbox_events`
是在同一数据库事务中产生的外部事件。禁止新增 matcher balance、funding ledger、
checkout balance 或 webhook balance 等旁路真相。

链事件身份固定为 `(network, txid, event_index)`；一个事件最多有一个 Allocation，
一笔 Allocation 必须分配完整 `amount_atomic`，V56 不拆分一笔转账到多个 Invoice。
For the Schema56 automatic writer, only `CONFIRMED` Allocation rows enter both
received and confirmed totals; `PROVISIONAL` is not a money fact. Amounts remain
arbitrary-precision atomic integers.

## 可执行归约

在锁定 Invoice 后按以下优先级从 Allocation 重新聚合，不增量加减缓存金额：

1. 若历史从未进入 `PAID`：冲突、歧义、迟付先进入 `MANUAL_REVIEW`；零资金按时钟为
   `PENDING/EXPIRED`；不足额为 `PARTIAL`（到期不足为 review）；超额为 `OVERPAID`；
   精确但 finality 未足为 `CONFIRMING`；精确 confirmed 才为 `PAID`。
2. `OVERPAID` 永不直接代表履约。Schema56 自动 writer 不接受超付，也不把首笔超付
   改为 `PAID`；后续人工处置需要独立 RBAC、step-up、原因和履约决策合同。
3. `block_timestamp > expires_at` 是真正迟付，必须 review；Watcher 到达时间不参与判断。
4. 历史一旦出现 `to_status=PAID`，`paid_fact` 永久为真。它从 History 推导，不另建字段
   或旁表。之后 reorg/finality conflict、confirmed 跌破 expected、或出现 PAID 时未包含的
   新 Allocation，只能显示 `MANUAL_REVIEW` 并发 fulfillment hold；不得删除 PAID 历史、
   不得再次发 `payment.paid`，也不得声称外部履约已被撤销。
5. `REFUNDED` 是另一个经链验证的处置事实，不改变曾经 PAID；退款设计不在本 ADR 实现。

`DETECTED` 仅可作为同一事务内的内部观察步骤，不应为它单独提交可见版本；稳定状态直接
归约为 PARTIAL、CONFIRMING、OVERPAID 或 MANUAL_REVIEW，避免虚假事件排序。

## 版本与事件顺序

`invoice_version` 是 Invoice Aggregate 的唯一单调序列。Allocation 集合/状态、金额、
funding outcome、公开交易摘要、review/hold、状态或公开时间任一变化，恰好增加一次；
无变化的重放不得增加。状态不变的金额变化允许 History version 出现间隔，但同一事务必须
写对应 Outbox。状态变化必须以相同 version 写一条唯一 History 和 Outbox。

Outbox 唯一键为 `(aggregate_type, aggregate_id, aggregate_version, event_type)`；接收方按
`invoice_version` 处理乱序和跳号，按 `delivery_id` 去重。只有首次锁存 paid_fact 的版本可
产生一次 `payment.paid`。任何更高版本的 unsafe 事件会创建/维持 hold，不能复活或重发
先前 paid outbox。数据库提交顺序才是外部事件顺序，区块高度只用于证据排序。

## 事务规范

实现事务必须：在 `SERIALIZABLE` 中锁 Invoice；不分页读取并锁定该 Invoice 的完整候选
Transaction/Allocation 闭集；校验官方合约、地址、窗口、双独立来源 finality 和全局事件
唯一性；写入缺失的 immutable confirmed Allocation；从完整闭集重算；比较
`expected_invoice_version`；更新 Invoice；写 History（若状态变化）与 Outbox；最后提交。
任一步失败必须整体回滚。Checkout、Webhook 和 Fulfillment 只能读取该聚合投影。

## Reference oracle

`internal/paymentmodel` 提供无数据库、无时钟、无副作用的纯函数 oracle 及 property tests。
资金只能经 `ApplyCompleteSet` 的完整闭集进入，单条 Allocation `Apply` 被拒绝；覆盖
split/partial、first overpaid、late payment、post-paid extra、paid-generation keyset 和
reorg。数据库实现必须以 Golden trace 对照它；`CompleteSetProof` 只是 adapter 的声明，
oracle 本身既不取得数据库锁，也不授予运行时 capability。
