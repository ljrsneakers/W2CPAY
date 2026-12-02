# 过期运行时证据维护运行手册

## 1. 作用与边界

Worker 会在同一维护循环中有界删除两类已过期运行时协调证据：

- `auth.api_nonces` 中超过数据库保留窗口的防重放行；
- `pricing.payment_intent_quote_candidates` 中
  `status=ACTIVE AND consume_before <= clock_timestamp()` 的未消费候选。

- PostgreSQL 的 `(api_key_id, nonce_hash)` 唯一约束始终是防重放权威；
- Redis 只是已提交 replay 事实的快速层，不参与判定某行能否清理；
- Quote candidate purge 不删除 `CONSUMED` 行，也不删除不可变 Quote provenance；
- 清理不会创建 `PaymentIntent`、`Invoice`、钱包分配、链上付款或 Webhook；
- `POST /api/v1/auth/probe` 仍只是认证探针，不能把清理任务健康解释为支付就绪。

## 2. 配置

当前 Compose 已将以下非敏感变量传入 Worker，`.env.example` 给出同样的默认值。
变量名为兼容旧部署仍保留 `API_NONCE_PURGE`，但现在同时约束两类证据：

| 变量 | 默认值 | 有效范围/约束 |
|---|---:|---|
| `W2CPAY_WORKER_API_NONCE_PURGE_INTERVAL` | `1m` | `10s`–`5m` |
| `W2CPAY_WORKER_API_NONCE_PURGE_RUN_TIMEOUT` | `5s` | `100ms`–`30s`，不大于 interval，且必须小于 `W2CPAY_SHUTDOWN_TIMEOUT` |
| `W2CPAY_WORKER_API_NONCE_PURGE_BATCH_SIZE` | `1000` | `1`–`10000` |
| `W2CPAY_WORKER_API_NONCE_PURGE_MAX_BATCHES` | `10` | `1`–`100` |

每个批次对每类证据最多分别删除 `batch_size` 行，所以单轮理论上每类最多删除
`batch_size × max_batches` 行。任一类返回完整 batch 时继续下一批；达到最多
批次数标记 `saturated=true`，随后以 `min(5s, interval)` 让出后再尝试，避免
一个 Worker 无界占用数据库。修改配置后应重新创建 Worker，并先观察数据库锁、
WAL、CPU、Nonce 与 candidate 的独立删除计数及饱和度；不要为了追赶积压直接把
两个上限同时调到最大。

## 3. 并发与数据库权限

每个批次通过一个显式 PostgreSQL 事务执行：

1. 从本轮 context deadline 计算毫秒值并设置事务本地 `statement_timeout`；
2. 非阻塞获取固定命名空间的 `pg_try_advisory_xact_lock`；
3. 获取成功后调用 `auth.purge_expired_api_nonces(batch_size)`；
4. 在同一事务调用
   `pricing.purge_expired_payment_intent_quote_candidates_v1(batch_size)`；
5. 两个函数分别按自己的 deadline/id 顺序使用
   `FOR UPDATE SKIP LOCKED` 选取并删除；Go 校验各自返回值都在
   `0..batch_size`；
6. 成功显式 commit；第二个函数失败或返回非法计数会回滚第一个函数已经执行的
   删除。其他错误、超时或取消同样使用脱离已取消请求的独立、最长 2 秒
   cleanup context 执行 rollback。

因此多个 Worker 可以安全并存：每个事务只有一个副本执行删除，未获取锁的副本
只记录 `LastPeerObserved`，并在 `0..min(5s, interval)` 内抖动后重试；它不会
刷新 `LastSuccess`。锁在每批事务后释放，其他副本可在批次之间接管。若锁长期
不释放，所有未真正完成 purge 的副本最终都会因没有成功或成功过期而停止刷新
健康 marker，不能把持续 contention 隐藏为健康。外层 cluster-wide advisory
xact lock 控制调度并发，内层
`SKIP LOCKED` 仍保护候选行，二者不能互相替代。

staging/production 的 Worker 必须使用 `w2cpay_worker_login`。这个真实 LOGIN
只继承 `w2cpay_worker` capability：它对 `auth`/`pricing` 只有所需 schema
`USAGE` 和两个 purge 函数的精确 `EXECUTE`，没有 `auth.api_nonces` 或
`pricing.payment_intent_quote_candidates` 的直接
`SELECT/INSERT/UPDATE/DELETE`。不要为排障临时授予表权限；权限错误应修复迁移
或 provision 结果。

## 4. 调度、退避和健康

Worker 启动后立即做第一次维护尝试。只有第一次尝试已经结束，heartbeat 循环才
会启动；只有 PostgreSQL Ping、Redis Ping 和运行时证据维护调度器健康检查同时
通过，才会刷新 `/tmp/w2cpay-heartbeat`。第一次尝试若短暂失败或只观察到 peer
持锁，虽然启动门已打开，但在本副本实际取得锁并成功完成两类 purge 的同一事务
前不会写 marker。

成功时间超过
`interval + run_timeout + min(interval, 1m)` 会被判定为过期。Compose 健康检查
只检查 PID 和本地 marker 的新鲜度；Worker 没有 HTTP Server，当前也没有实现
`GET /health/worker`，不得把目标 API 清单写成现有端点。

Redis 客户端使用延迟连接，Compose 也不再要求 Redis `service_healthy` 才启动
Worker。因此 Redis 在启动时或运行中不可用都不会停止 PostgreSQL purge；但整体
Worker marker 会停止刷新并最终变为 unhealthy。Redis 恢复且 Ping 成功后，无需
重启即可再次刷新 marker。PostgreSQL 不可用则本轮 purge 失败，marker 同样停止
刷新。

短暂错误使用 full jitter 退避：初始上限为 `min(5s, interval)`，每次失败加倍，
最大不超过 interval；实际等待在 `0..当前上限` 内随机。成功后退避重置。以下
错误属于部署契约错误并立即退出 Worker，不会无限重试：

- 内部数据库结果契约不可能成立；
- SQLSTATE class `42`，包括 `42501` 权限不足及缺失 relation/function；
- `3F000` schema 无效；
- `22023` 清理参数违反数据库函数契约。

fatal 日志只输出安全分类字段 `failure_kind`、`postgres_sqlstate` 和
`retryable=false`，不回显底层错误文本；短暂错误还输出 `retry_in`。数据库
`statement_timeout` 与 Go context timeout 形成双层上限，独立 rollback context
保证取消路径仍尽力释放事务和 advisory xact lock。

## 5. 观察与排障

```sh
docker compose ps worker postgres redis
docker compose logs --since=15m worker
```

成功日志消息为 `expired runtime evidence maintenance completed`，只包含聚合
字段：

- `api_nonces_deleted_count`
- `quote_candidates_deleted_count`
- `batch_count`
- `saturated`

短暂失败日志包含 `error`、`failure_kind`、`postgres_sqlstate`、
`retryable=true` 和 `retry_in`；错误链不得携带 raw 认证材料。日志不得包含
raw Nonce、Nonce hash、API Secret、签名、认证 Header、candidate evidence 或
Checkout carrier。当前调度器的
`LastAttempt/LastSuccess/LastPeerObserved/ConsecutiveFailures/LastAcquired/
LastAPINoncesDeleted/LastQuoteCandidatesDeleted/LastBatches/LastSaturated`
snapshot 只供测试和未来内部健康报告使用，尚未通过 HTTP 暴露。

常见处置：

| 现象 | 判断与处置 |
|---|---|
| 偶发 `another worker holds the maintenance lock` | 正常副本竞争；短抖动后重试，不刷新成功时间 |
| contention 持续且 marker 过期 | 查找长期占用固定 advisory lock 的数据库会话/事务；不要把副本观测当作 purge 成功 |
| 持续 `saturated=true` | 分别检查 Nonce 产生速率、过期 candidate 积压与 PG 负载，再逐级调整 batch/max-batches 或缩短 interval |
| `42501` 或其他 class `42` 后进程退出 | 核对 schema 已迁移到 `000023`、provision 已完成、DSN 用户为 `w2cpay_worker_login`，且两个函数都有精确 EXECUTE；不要循环重启掩盖契约错误 |
| PostgreSQL timeout/连接中断 | 调度器抖动退避；恢复数据库并观察后续成功，避免手工并发 DELETE |
| Redis 不可用且 Worker unhealthy | purge 仍继续；修复 Redis 网络/ACL/密码，Ping 恢复后 marker 自动恢复 |
| marker 不刷新 | 依次检查 PG Ping、Redis Ping、最近一次 purge success 和 Worker 日志 |

## 6. 验证与回滚

Go 测试覆盖两类 purge 的同事务顺序、第二类失败时整体 rollback、独立计数与
饱和判定、事务本地 `statement_timeout`、取消后的独立 rollback、peer 不刷新
成功时间、短抖动接管、fatal 契约退出和单次 Runner；在提供两个测试 DSN 时，
集成测试还会以真实 Worker LOGIN 验证组合维护、锁竞争/接管和两张表的权限拒绝：

```sh
W2CPAY_TEST_DATABASE_ADMIN_URL='postgres://...' \
W2CPAY_TEST_DATABASE_WORKER_URL='postgres://w2cpay_worker_login:...' \
go test -count=1 ./internal/worker/noncepurge
```

不得对生产库运行测试 fixture。若评审后必须执行 `000023` 或 `000021` down，
先停止所有 Merchant API/Admin 流量和所有 Worker 副本，再处理 runtime LOGIN；
前者撤销 candidate purge，后者撤销 Nonce credential/consume/purge。仅停止 API
不足以保证正在执行的 Worker 不再调用即将删除的函数。普通 `make rollback`
只回滚应用，不执行 destructive schema down。
