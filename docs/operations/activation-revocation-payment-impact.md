# 生产激活撤销后的支付与履约处置

本手册处理生产 discovery 激活凭证进入 `EXPIRED`、`REVOKED` 或
`INVALIDATED` 后的影响。撤销的语义是阻止该证明继续产生新的 discovery
事实；它不是链上交易、支付分配、`PAID`、Webhook 或商户履约事实的反向交易。

## 不可逆边界

必须立即停止并保持停止的只有以下四个生产 discovery 服务：

- `discovery-collector-a`
- `discovery-collector-b`
- `discovery-aggregator`
- `discovery-promoter`

数据库 money-path gate 也会拒绝失效证明下的新采集、聚合和提升。不得停止
`api`、`worker`、matcher、reconciler、finality、PostgreSQL、Redis 或 Nginx；这些
组件仍需提供查询、持久化告警、Webhook 重试与安全复核能力。

以下事实不得因激活撤销被删除、覆盖或回滚：

- `blockchain_transactions` 原始链上事实及证据摘要；
- `payment_allocations` 和 Invoice 状态历史；
- 已提交的 `PAID` 及其不可变 `payment.paid` Event；
- Webhook Delivery/Attempt 与已收到的 fulfillment ACK；
- 审计日志、手工复核记录和商户侧已完成履约记录。

已 ACK 或商户报告 `COMPLETED` 的订单只能告警和人工调查，禁止自动取消、退款、
重复发货或把商户订单反向改为未支付。ACK 只证明接收端持久处理了通知，不证明
实物已经发货，因此处置人员还必须向商户核实真实履约状态。

影响分类必须严格区分：

- `HOLD_REQUIRED`：精确归因且尚未交付商户的付款通知；经独立评估与审批后只能把
  现有 Hold 收紧到人工复核，不能修改 `PAID`、退款或删除 Allocation；
- `DELIVERED_UNACKNOWLEDGED_RISK`：Webhook 已成功交付但未收到 ACK，可能已经触发
  外部动作；只能告警、冻结后续自动投递并联系商户，不能假设尚未履约；
- `ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED`：商户已持久接受通知，外部履约可能完成；
  只能要求商户人工核查，禁止自动回滚、退款、取消或重新投递。

迁移前历史或其他 `AMBIGUOUS` 候选不能进入上述可处置集合，只能作为调查证据。
需要改变单个 Invoice 时，必须使用既有人工复核流程、验证链上证据并记录原因，
不能直接 SQL 更新 `PAID`。

## 影响报告

报告只使用 root-owned、`0400`/`0600` 的 `[activation-verifier]` libpq service
文件，固定 `user=w2cpay_activation_verifier_login`。旧版四参数调用仍可过渡使用，但
旧 `[activation-impact-readonly]` 文件只做配置兼容校验，不再连接或执行宽范围查询。

执行：

```sh
sudo /opt/w2cpay/deploy/discovery/report-activation-payment-impact.sh \
  /etc/w2cpay/database-activation-verifier.service.conf \
  /etc/w2cpay/production-activation.env
```

报告只调用 verifier 被授权的数据库汇总函数，读取最新的不可变影响评估 receipt。
它不持有通用表 SELECT 或任何写权限。`ACTIVE` 不查询影响；`EXPIRING` 只告警；终止
状态返回三类风险和历史模糊候选计数，绝不执行支付处置。影响评估本身使用不超过
1,000,000 区块的显式范围和独立 Assessor/Approver 流程。不要把报告加入高频 timer；
事件发生后按值班流程运行即可。

新迁移生效后创建的交易必须在同一提交边界保存不可变
`activation_attestation_id`，其归因状态为 `EXACT`。迁移前已存在的所有交易必须永久
保持 `AMBIGUOUS`；即使 Provider/Manifest/时间窗口只匹配一个证明，也只能记录为
候选证据，禁止事后升级成 `EXACT`。影响处置函数只能选择
`activation_attribution='EXACT' AND activation_attestation_id=<被撤销证明>` 的交易。

报告把历史候选单独输出为 `ambiguous_evidence_only`，且只把数据库评估中
`actionable=true` 的精确归因交易纳入三类 Invoice 风险。需要扩大区块范围时建立
新的、无重叠的受审计评估，不得通过无限制查询绕过资源边界。

## 人工调查顺序

1. 保存撤销 receipt、签名激活导出、监控输出和时间线，计算证据 SHA-256。
2. 确认四个 discovery 服务已停止，但 API/Worker/数据库仍健康。
3. 运行有界影响报告；分别处理 `HOLD_REQUIRED`、
   `DELIVERED_UNACKNOWLEDGED_RISK`、`ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED`，
   并将 `AMBIGUOUS_EVIDENCE_ONLY` 排除在自动处置外。
4. 对候选交易从独立节点重新验证合约、地址、金额、区块、执行结果和 finality。
5. `HOLD_REQUIRED` 等待独立审批；已交付未 ACK 和已 ACK 均联系商户、不自动逆转；
   `MANUAL_REVIEW` 追加新证据，不覆盖旧结论。
6. Webhook 已 `DELIVERED` 时禁止伪造新 Delivery ID 重发旧 Paid；如需重发，使用
   既有同一 Delivery 的审计化重试语义。接收方仍必须按 Delivery ID 去重。
7. Security 负责人批准证据结论，Operations 负责人执行恢复；撤销者不得兼任原激活
   请求人或任一审批人。新激活必须重新走请求、双审批和短期证明流程。

## 禁止事项

- 禁止批量 `PAID -> PENDING/EXPIRED` 或删除 Payment Allocation；
- 禁止因 discovery 事故停止全部支付平台；
- 禁止自动退款、自动取消商户订单或自动重新发货；
- 禁止将备份角色或写权限交给影响报告脚本；
- 禁止在命令行、日志或告警中输出数据库 DSN、Webhook Secret 或 API Secret；
- 禁止无上限全表扫描和并行启动多个影响报告。
