# ADR-010：多笔付款 Webhook 与履约合同

状态：M51 实施前强制合同；不改变现有数据库事实。

## 决策

Invoice、Allocation、状态历史和不可变 Outbox 是唯一资金事实链。M51 不得创建第二套
“累计余额/已支付”旁表。Checkout、Webhook Materializer、Receiver 只能投影同一
`invoice_version`。所有公开金额仍为 decimal 字符串。

三个布尔量含义严格分离：

- `payment_success`：当前 Aggregate 为 `PAID` 且 `funding_outcome=EXACT`；只是已满足
  双 Provider finality 的链上付款事实。
- `fulfillment_ready`：仅 `payment.paid` 的不可变快照可为 true，表示 Receiver 可以
  原子创建一次性 `READY` 命令；不表示通知已投递、已 ACK、已领取或已发货。
- `fulfillment_hold_required`：迟付、reorg、post-paid 额外付款、`OVERPAID`、
  `MANUAL_REVIEW`、`REFUNDED` 等风险要求阻断尚未领取的命令。Checkout 永远只返回
  `fulfillment_confirmed=false`，不展示 `fulfillment_ready`。

`OVERPAID` 绝不自动履约。管理员“接受超付”也不得把旧 Paid Event 当新授权；必须经
权威状态机产生更高 `invoice_version` 的 `PAID + EXACT` 决策，或保持人工处理。

## 状态与事件矩阵

| 当前状态 | 事件 | payment_success | fulfillment_ready | hold |
|---|---|---:|---:|---:|
| PENDING | payment.created | false | false | false |
| DETECTED | payment.detected | false | false | false |
| PARTIAL | payment.partial | false | false | false |
| CONFIRMING | payment.confirming | false | false | false |
| PAID + EXACT | payment.paid | true | true | false |
| OVERPAID | payment.overpaid | false | false | true |
| EXPIRED | payment.expired | false | false | false |
| CANCELLED | payment.cancelled | false | false | false |
| MANUAL_REVIEW | payment.manual_review | false | false | true |
| REFUNDED | payment.refunded | false | false | true |

迟付不是 `payment.paid`：`EXPIRED/CANCELLED → MANUAL_REVIEW`。已 Paid 后超付或 reorg
同样产生更高版本 `payment.manual_review`，并追加交易/Allocation 证据，不能覆写旧事件。

## Paid 投递后的异常

必须复用 V29/V45 containment：

| 旧 Paid Outbox/Delivery | 动作 | 不确定性 |
|---|---|---|
| NONE/PENDING，未尝试 | 原子转 DEAD，禁止物化/复活 | false |
| FAILED/PROCESSING，可能已被远端接收 | 转 DEAD，保留 attempt/fence | true |
| PUBLISHED/DELIVERED | 绝不撤回或改写；发送更高版本 hold 事件 | true |
| 已 ACK/外部已领取 | 保留 ACK，升级人工外部行动风险 | true |

因此“已送达 Paid 不可撤销”不等于继续允许履约；Receiver 必须接受更高版本风险事件，
并在 claim 时对 Invoice projection、Paid event_id 和 version 做 CAS。已领取/已发货只能
告警并人工处置，系统不得伪称已撤回。

## Outbox、Delivery、ACK 顺序

同一数据库事务：资金分配 → Invoice/version/history → 不可变 Event Outbox → PAID Hold。
随后：Materializer 幂等创建 Event/Delivery → Dispatcher 至少一次发送 → Receiver 先写
Inbox/Event ledger 和最新 Projection，再创建或阻断 once-only command，同时写 ACK
Outbox → Receiver 异步提交 Store HMAC ACK → 平台原子记录 ACK 并解除正常 PAID Hold。

HTTP 2xx 只证明 Delivery；ACK 只证明商户已幂等处理通知；两者都不证明发货。平台不得
在 ACK 前删除 Hold，也不得因 ACK 超时自动成功。`REJECTED`/超时进入 MANUAL_REVIEW。

## M51 最小数据库变更

1. 扩展现有 allocation/aggregate 函数，按地址、合约、时间窗和多笔 confirmed 金额累计；
   不新增资金事实表。
2. 每次 Allocation/confirmed-total/funding_outcome 改变均递增同一 invoice_version，原子
   写 history/outbox；复用 V28 双来源 finality，绝不降为单 Provider。
3. Materializer 的 canonical payload 增加合同版本及上述三个布尔字段；`payment.paid`
   必须固定 `funding_outcome=EXACT`。旧 V1/V2 payload 不得绕过不可变触发器。
4. post-paid extra/reorg 调用现有 Reconciler、paid-outbox supersede 和 fulfillment hold，
   不新建另一套 hold/outbox。
5. Restore Manifest 增量无需新域（若不新增表）；若新增不可变事件字段，升级 schema/hash
   契约并补历史版本兼容测试。
6. Checkout 继续从 Invoice/Allocation 投影：只 PAID+EXACT 成功，OVERPAID/REVIEW 显示
   review；不读取 Delivery/ACK 来宣称履约。

可执行语义固件位于
`internal/paymentcontract/testdata/webhook_fulfillment_contract.json`，Go 合同测试用于约束
M51 materializer/checkout/receiver 适配。M51 上线前还必须补 PostgreSQL 原子性、并发、
乱序 Delivery、ACK race、post-paid overpayment 与 reorg 的集成测试。
