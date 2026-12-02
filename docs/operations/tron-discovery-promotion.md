# TRON Discovery Safe Promotion（V39）

## 能力边界

`discovery-promoter` 是只连接 PostgreSQL 的独立进程。它只领取 V38 Aggregator 已经
写成 `COMMITTED` 的 aggregation；`CONFLICT`、未完成或单来源 observation 均不能
进入晋升。Promoter 使用独立 `w2cpay_discovery_promoter_login`、独立 DSN Secret
和 internal-only 数据库网络，不挂载 TRON Provider credential，也没有公网出口。

数据库在一次原子操作中重新验证：

- TRON Mainnet 与 Tether 官方 USDT-TRC20 合约、6 位 decimals；
- A/B 不可变 manifest 和 transfer 集合完全一致，Provider Manifest 仍有效；
- 当前 ACTIVE 钱包目标集合与采集时冻结的版本指纹一致；
- 窗口内区块完整连续，首尾高度正确，时间与 parent hash 有效；
- 第一个窗口从可信 checkpoint 开始，后续窗口紧邻上一已晋升窗口且 parent hash
  等于上一窗口末块 hash；
- txid、event index、地址、原子金额和既有交易事实不存在冲突。

验证通过后，Promoter 幂等写入 `blockchain_transactions`、保存 A/B provenance，并
为合格 Provider Group 初始化 finality probe。它不会直接创建 Payment Allocation，
不会修改 Invoice 或付款状态，也不会产生支付 Webhook。`blockchain_transactions`
中的 `OBSERVED/PENDING` 只是待确认链上事实，不能解释为 `PAID`；独立 Finality
Attestor 必须先形成满足策略的 quorum，随后 Matcher 才能按地址、精确金额、时间、
账单和分配约束推进付款状态。

## BLOCKED 停链语义

确定性格式错误、过期或撤销的来源、钱包快照漂移、区块缺口、parent hash 冲突、
重复事件或既有交易冲突，不会留下部分晋升结果。数据库回滚内部写入，并把该
promotion 持久化为 `BLOCKED`。Promoter readiness 随即失败；顺序门禁阻止同一
链资产更高窗口越过该证据继续晋升。

V52 提供受审计的离线恢复流程，但没有一键跳过、`latest`、`force-unblock` 或直接解除
命令。操作员必须先停止生产 discovery，保存数据库、Provider 原始证据、日志和
Manifest 审批材料，并在 BLOCKED 之后重新采集独立 A/B 证据。恢复依次由 Requester、
Security、Operations、Executor 四个不同 LOGIN 执行；执行时会再次验证 Activation、
containment、链冲突、外部履约 ACK 和 replay anchor。原 promotion 只能永久变为
`ABANDONED`，fresh replay 保持 `COMMITTED` 并重新经过正常 Promoter/Finality 流程。
恢复不会修改 Transaction、Allocation、Invoice、Webhook 或 Fulfillment 状态。禁止
直接更新或删除 promotion、provenance、observation 或链上交易事实来恢复服务。

具体命令、职责边界与事故流程见
[Discovery Provider Auth 与 BLOCKED Recovery](discovery-provider-auth-and-recovery.md)。

## Production gate

Compose 的 `production-discovery` profile 默认不启动；
`W2CPAY_DISCOVERY_PRODUCTION_GATE` 默认值为 `BLOCKED`。启动脚本必须通过 Production
Provider Acceptance：绑定 A/B 外部独立性材料、file-only credential fingerprint、
数据库 Activation、不同审核人 detached signature，以及实时数据库状态。单独设置环境
变量不能放行 Collector A/B、Aggregator 或 Promoter，也不是链上 finality 或付款确认。

Collector 支持公共 Endpoint（`NONE`）或固定 Header 的 file-only API Key：

```text
auth_scheme = API_KEY_HEADER
credential_secret_ref = secret://discovery/<provider-and-version>
credential_fingerprint_sha256 = SHA256(private_key_file)
```

Key 只允许从所属 Collector 的只读私有文件读取，Ref 与 fingerprint 必须和数据库 Claim
及签名验收材料完全一致。不同容器、DSN、LOGIN、
Secret 名称和 Docker bridge 只能提供可审计的逻辑隔离，不能证明 A/B 上游属于不同
运营方、节点实现、云账户、ASN、地域或控制平面。上线前仍需外部证据、双人审批、
宿主机 DNS/路由/代理/防火墙审计，以及真实主网故障、分叉和停链演练。
