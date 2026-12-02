# Payment Reconciler 持续对账运行契约

## 1. 目标和边界

Payment Reconciler 负责在 V28 exact-only Matcher 已经提交付款以后，持续检查是否
出现会推翻“可以自动履约”结论的新证据。它不重新执行金额匹配，不查询外部
Provider，也不接受商户、管理员或环境变量提供的交易、账单、地址、金额或状态
参数。

第一版只处理已经由 V28 建立单笔、全额、`CONFIRMED` Allocation 的 Invoice。
订单计价币可以是任意已启用的 `FIAT` 或 `CRYPTO` Pricing Currency；持续对账只
检查 Invoice 已锁定的 TRON USDT-TRC20 结算事实，因此计价币种不参与异常判定。

Reconciler 明确不执行：

- 自动退款、链上转账或私钥操作；
- 自动撤销不可变 Allocation 或删除原始 `payment.paid` 证据；
- 根据新的多数票把人工复核账单自动恢复为 `PAID`；
- 少付、多付、分次支付或 sender-bound 猜单；
- Webhook 网络投递、Telegram 通知或商户自动发货。

## 2. 可触发人工复核的证据

只有数据库内已经提交且不可变的链上证据可以触发自动升级：

1. **迟到的 Finality 矛盾**
   - 在原 `SATISFIED` decision 之后，独立 Attestor 报告相同交易不存在，且其
     solidified head 已超过 not-found 安全余量；
   - 或 Attestor 报告的事件 fingerprint 与原 decision 不一致。
2. **Discovery canonicality 冲突**
   - V27 `RECORDED_CONFLICT` batch 的资产和区块范围只用于缩小搜索范围，不能
     单独作为推翻付款的证据；
   - `EVENT_FACT_MISMATCH` / `TX_FACT_MISMATCH` witness 必须精确绑定已付款交易的
     `txid + event_index`；
   - block 类 witness 还必须在同一 batch 内存在结算高度的完整 block observation，
     且其 block hash 与已付款交易保存的 block hash 不同。
3. **付款后发现竞争转账**
   - 另一笔官方 USDT-TRC20 `SUCCESS` 交易具有相同 chain asset、收款地址、
     原子金额，且区块时间位于 Invoice 的
     `[created_at, matching_until]` 归属窗口；
   - 该交易已经由 V27 双来源 discovery 形成 committed V2 `SHARED` fact；
   - 不要求竞争交易先达到 `SATISFIED`，避免在第二笔 finality 尚未完成时继续
     把账单当成可自动履约。

Provider、Endpoint、Policy 或凭据在付款后的正常禁用、轮换和配置版本变化，
不能单独触发历史 Invoice 人工复核。配置新鲜度是“付款提交前是否允许自动结算”
的门禁，不是推翻已提交历史证据的 canonicality 证明。

## 3. 状态和账本不变量

当任一可信异常首次命中时，数据库必须在一个事务内：

1. 以 `FOR UPDATE SKIP LOCKED` 锁定候选 Invoice；
2. 在持有 Invoice 行锁后重新读取 Allocation、Transaction 和异常 witness；
3. 追加不可变 Reconciliation Finding；
4. 创建或复用该 Invoice 唯一的开放 Manual Review Case；
5. 执行 `PAID -> MANUAL_REVIEW`；
6. 保持原 `paid_at`、已确认金额、Allocation 和 Transaction 事实不变；
7. 将 `review_required` 设为 `true`，并将 `invoice_version` 精确增加一；
8. 写入同版本、精确绑定 Finding 的 Invoice Status History；
9. 写入同版本 `payment.manual_review` Outbox，明确
   `fulfillment_hold_required=true` 和 `delivery_uncertainty`。

原 `payment.paid` Outbox 必须同时进入不可复活的安全状态：

- 从未尝试投递的 pristine `PENDING`（attempt 0、无锁、无错误）改为 `DEAD`，并
  记录 `may_have_escaped=false`；
- `FAILED`、`PROCESSING` 或原本已经 `DEAD` 的记录统一重新绑定为 `DEAD`，保留
  attempt count、清除租约并标记远端投递不能排除；
- 已经 `PUBLISHED` 的记录保持原样，因为历史远端投递事实不能撤销，Finding 必须
  记录 `may_have_escaped=true`；
- 所有后续 Finding 复用首条 Finding 冻结的原 Outbox 快照，不能按当前账单版本
  重算历史 payload。

History、Outbox、Manual Review Case 或 Finding 任一缺失时，事务必须整体失败。
重复扫描不得重复增加 Invoice 版本，不得创建重复开放 Case，也不得产生重复
Outbox。

如果 Invoice 已经处于 `MANUAL_REVIEW`，后续不同异常只能追加新的不可变
Finding；不得自动改变人工复核结论。人工恢复或处置必须通过后续受控管理流程，
要求 step-up、权限、原因、链上验证和完整审计。

## 4. 并发和故障语义

- 数据库入口只接受有上限的 batch size，不接受任何资金决策输入。
- 入口只允许精确的 `w2cpay_reconciler_login`，其唯一直接 membership 必须是
  `w2cpay_reconciler`（`INHERIT=true`、`SET=false`、无 admin option）；登录角色、
  capability flags、角色图和 `search_path` 任一漂移都必须停止进程，并要求
  `max_prepared_transactions=0`。
- 事务隔离级别必须为 `READ COMMITTED`；其他隔离级别 fail closed。
- 扫描状态为每一代冻结 `(scan_through_paid_at, scan_through_invoice_id)` 高水位，
  并用持久化 keyset cursor 分批前进。代内新增的更晚 `PAID` 记录不能延长当前代；
  到达冻结高水位或耗尽前缀后必须清空 cursor、高水位并增加 generation。
- 已经处于 `MANUAL_REVIEW` 的账单仍需周期性重扫，以发现不同的新证据；查询只
  排除已经记录的同一 trigger/fingerprint，不能把整个 Invoice 永久排除。
- Finality/Discovery 证据是追加且不可变的。若证据在本轮候选快照之后才提交，
  本轮不得猜测或使用未提交数据；下一轮必须重新发现并处理。Invoice 行锁负责
  防止多个 Reconciler 重复升级同一版本，周期性重扫负责提交顺序上的最终收敛。
- 数据库不可用、超时、连接断开可以退避重试；未知 SQLSTATE、结果列漂移、
  Scan/type 错误和权限漂移必须停止进程，不能无限重试掩盖账本契约损坏。

进程只连接 PostgreSQL，不需要 Redis、Provider、API、JWT、Webhook Secret、
钱包 Secret 或公网出口。

最坏发现延迟约为 `ceil(当前代候选数 / batch_size) * poll_interval`，再加一轮
数据库/锁重试时间。监控至少应告警：generation 长时间不增长、cursor 长时间不
前进、单代持续时间超限、每批 scanned=limit 且积压增长、数据库错误连续发生。

## 5. 运维处置

出现 `payment.manual_review` 后：

1. 立即冻结该 Invoice 的自动履约；如果下游已经发货，升级为资金安全事件；
2. 核对 Finding 类型、原 Allocation、原 Finality Decision、V27 discovery
   batch 和所有迟到 witness；
3. 在不同基础设施、账号、运营方和出口的 Provider Group 上复核 canonical
   block、receipt 与 TRC20 Transfer；
4. 核对商户地址归属、Tether blacklist 状态和是否存在客户重复付款；
5. 记录管理员、原因、外部工单和处置证据；
6. 通过受控人工流程决定保持付款、标记退款或其他业务处置。

不得删除 Finding、Allocation、History、Outbox 或 Finality/Discovery witness
来“解除”告警，也不得直接更新 `invoices.status`。

## 6. 生产限制

持续对账只能缩短异常暴露时间，不能把同一 Watcher 内的 A/B 请求变成真正独立
Collector，也不能证明 Provider Group、云账号、DNS、运营方和宿主机出口真实
独立。

V30 已实现真实 Webhook 网络 Dispatcher：Worker 将 Outbox 固化为不可变
Event/Delivery/Attempt，使用稳定 `delivery_id`、fenced lease、raw-byte HMAC 与
SSRF-safe HTTPS 发送并持久化有界脱敏结果。它不改变 Reconciler 的资金事实。

Webhook Endpoint 管理 API、真实商户接收端演练、商户履约 hold/ack 协议和真实
独立链上来源仍是生产阻断项。在这些边界完成前，`payment.paid` 仍不能直接作为
不可撤销自动发货信号。生产履约最终需要下游同时实现：

- `delivery_id` 去重；
- `payment.manual_review` 的即时 hold；
- 已发货后的资金事件升级；
- 人工解除 hold 的双人或 step-up 审批与审计。
