# Independent TRON Discovery（V38）

## 安全结论

V38 将旧的 combined Watcher 拆为三个运行身份：

- `discovery-collector-a`：只能使用 Slot A 的 DSN、LOGIN 和 Provider Group；
- `discovery-collector-b`：只能使用 Slot B 的 DSN、LOGIN 和 Provider Group；
- `discovery-aggregator`：只连接 PostgreSQL，不挂载 Provider Secret，不连接公网。

Collector 不从环境变量选择 Endpoint 或 Provider Group。PostgreSQL 根据
`session_user` 的 ACTIVE binding 返回唯一、版本锁定的扫描窗口；进程启动还会
验证 DSN 用户、`session_user=current_user` 和预期 A/B Slot。每个 Collector 只能
提交该身份租约下的不可变 observation，不能读取或填写另一来源的 observation。

Aggregator 只领取数据库中已经配对的两份 observation，并调用确定性数据库函数
形成 staging decision。它不能访问 Provider payload、credential、TRON RPC、
Invoice、Allocation、Webhook 或商户履约路径。

## Production-discovery 门禁

独立 discovery profile 默认关闭，必须由操作员显式启用。启用前至少应验证：

1. A/B 使用不同的 purpose-specific PostgreSQL LOGIN 和 DSN Secret；
2. 数据库 binding 的 Slot、Provider Group、配置版本和 Collector 身份均为 ACTIVE；
3. A/B 出口策略不允许访问对方 Endpoint；
4. Aggregator 没有 Provider Secret、Provider 环境变量和公网出口；
5. 两个来源的外部独立性材料已由两人复核并留档；
6. conflict、单边超时、stale lease 和进程重启演练均保持 fail closed。

逻辑隔离不等于现实世界的独立性。不同 Docker 容器、bridge network、Secret 文件
名称或数据库 LOGIN，不能证明上游由不同运营方、节点实现、云账户、ASN、地域或
控制平面管理。宿主机路由、DNS、代理和防火墙也必须另行审计。

## 当前 Provider 限制

V38 Collector 当前只接受公共 Endpoint：

```text
auth_scheme = NONE
credential_secret_ref = NULL
credential_fingerprint_sha256 = NULL
```

运行时不会加载 Provider API Key。任何要求 Header/API Key 的配置都会拒绝 Claim
或在合同验证阶段 fail closed。不得把 A/B 的共享密钥放入共同环境变量或共同挂载
目录来绕过此限制。

## Canonical observation

用于 A/B 比较的 manifest 只包含 block number、hash、parent hash 和 UTC timestamp；
event 只包含 block number、txid、event index、官方合约、from、to 和原子金额，并
按 `(block_number, txid, event_index)` 稳定排序。Batch ID、head 差异、分页数、交易
计数和 Provider response digest 不参与相等判断，避免把传输层差异误报为链冲突。

## V39 后续投影边界

V38 Aggregator 本身仍只形成 staging aggregation decision。V39 新增的独立
`discovery-promoter` 只消费状态为 `COMMITTED` 的一致 aggregation，并在重新验证
链、合约、钱包快照及跨窗口连续性后投影 `blockchain_transactions`、初始化
finality probe。详见 [TRON Discovery Safe Promotion](tron-discovery-promotion.md)。

Promoter 不建立 finality quorum，不创建 Payment Allocation，不更新 Invoice，
也不触发 Webhook、Telegram 或商户履约。确定性冲突会持久化为 `BLOCKED` 并停止
同一链资产的后续晋升；当前尚无受审计恢复流程。

因此 Collector、Aggregator 和 Promoter 全部显示健康，也不等于付款已确认；必须
继续获得独立 Finality Attestor quorum，并由 Matcher 按账单约束认款。生产 gate
仍默认 `BLOCKED`，完成外部独立性审计、BLOCKED 恢复设计和主网故障演练前，禁止
用于真实收款或自动发货。
