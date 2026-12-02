# 未付款账单自动过期运行手册

## 1. 安全边界

Worker 不直接更新 `payments.invoices`。它只用数据库时间筛选已到期的
`PENDING` 候选，并调用既有的 Worker-only `SECURITY DEFINER` 函数：

```sql
payments.expire_unfunded_invoice(uuid, bigint, text)
```

该函数在行锁内重新验证 Invoice Version、状态、`expires_at`、累计金额和
Allocation 证据，并在同一事务写入 `EXPIRED`、状态历史与
`payment.expired` Outbox 事件。任何状态或资金证据竞态都会回滚；Go 不推断支付
事实，也不提供截止时间。

运行边界还要求：

- 会话必须是 `w2cpay_worker_login`，且只能继承 `w2cpay_worker`；
- `max_prepared_transactions=0`；
- Worker 有上述函数的 `EXECUTE` 与 Invoice `SELECT`，但没有任何 Invoice
  `UPDATE` 权限；
- 多 Worker 对同一 Invoice 使用 transaction-scoped advisory lock。未取得锁只
  计为 contention，不视为成功过期。

## 2. 配置

| 变量 | 默认值 | 约束 |
|---|---:|---|
| `W2CPAY_WORKER_INVOICE_EXPIRY_POLL_INTERVAL` | `10s` | `1s..1m` |
| `W2CPAY_WORKER_INVOICE_EXPIRY_RUN_TIMEOUT` | `8s` | `100ms..30s`，不大于 poll interval，且小于 shutdown timeout |
| `W2CPAY_WORKER_INVOICE_EXPIRY_BATCH_SIZE` | `100` | `1..100` |
| `W2CPAY_WORKER_INVOICE_EXPIRY_INITIAL_BACKOFF` | `1s` | `100ms..poll interval` |

配置同时出现在 `.env.example` 与 Compose Worker service 中。每轮最多检查一个
batch；满批时短抖动后继续，空闲时按 poll interval 等待。

## 3. 健康与日志

Worker 首次过期扫描完成前不会发布健康 heartbeat。进程内快照和 JSON 日志只记录：

- last attempt / last success；
- consecutive failures；
- examined / expired / contended / skipped；
- saturation。

日志不记录 Invoice ID、地址、金额、Secret 或数据库错误正文。权限、身份、结果
契约漂移属于 fatal；数据库暂时不可用或超时会按有界 full-jitter 退避。

## 4. 故障处置

1. 先检查 Worker heartbeat、PostgreSQL 连通性和结构化日志中的
   `failure_kind`。
2. 若为 `contract`，停止所有 Worker 副本，核对 runtime LOGIN、角色成员关系、
   `search_path`、函数 owner/ACL 和 Invoice UPDATE 拒绝；不要扩大权限绕过门禁。
3. 若为 `database` 或 `timeout`，恢复 PostgreSQL 后观察一次成功扫描；不要直接
   批量 `UPDATE ... SET status='EXPIRED'`。
4. contention 持续升高时检查是否有过多 Worker 副本或长事务。advisory lock 会随
   事务结束释放，不应人工解锁未知会话。
5. 需要回滚应用版本时，先停止 Worker，再部署上一已批准镜像。数据库函数和迁移
   未被本功能修改，因此不需要 schema down。

## 5. 验证

```powershell
docker compose --env-file .env.example config --quiet
pwsh -NoProfile -File .\integrations\woocommerce\w2c-crypto-pay\tests\static-contract-test.ps1
```

Go 单元测试至少应包含：

```text
go test ./internal/invoiceexpiry ./internal/invoiceexpirypg \
  ./internal/platform/config ./internal/platform/process -count=1
```

如果宿主机没有 Go，只能使用 `tests/docker/W2CPayDockerTestLifecycle.psd1` 或同等
生命周期 runner 执行一次性测试；禁止创建固定名称、长期运行的测试容器。
