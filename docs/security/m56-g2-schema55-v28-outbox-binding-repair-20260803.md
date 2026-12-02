# M56-G2 Schema55 V28/V35 outbox binding repair

日期：2026-08-03  
裁决：`REPAIR_VERIFIED / PROJECT_REJECT / MIGRATION_PATH_PRESENT / PRODUCTION_RELEASE_UNAPPROVED / BLOCKED / NOT_PRODUCTION_READY`

## 1. 结论

M56-G2 以 forward migration
`000055_v28_outbox_binding_repair` 修复了 G1 动态证明的一个窄缺陷：M35 已把
`funding_outcome` 写入 V28 immutable transition outbox payload，但 M28 deferred
assertion 仍按旧 payload 形状比较，导致真实 V2 exact matcher 返回 `1/1/0` 后在
deferred constraint 边界以 SQLSTATE `23514` 无法提交。

Schema55 现在使 assertion 的 expected payload 与 writer 的 immutable payload
精确包含同一个 `funding_outcome` 字段。PG16.14 正式 runner 已在三条独立迁移
路径上完成真实 V2 exact `COMMIT`、提交后新连接持久性检查、不可逆 down 拒绝、
并发 migration serialization 和零残留检查。

该结论只证明 **V28/V35 outbox binding 窄修复**，不证明完整资金语义已经正确。
同一 SQL088 中仍存在两笔各等于 invoice expected amount 的 V2/V3 final fact，
链上总额为 `2 * expected`；只有 V2 被 allocation，V3 仍为 `UNMATCHED`。因此资金
真实性 P0 仍然可达，项目总体状态不得改变。

## 2. 冻结工件

| 工件 | SHA-256 |
|---|---|
| `migrations/000055_v28_outbox_binding_repair.up.sql` | `c069e83fa24451b92b637a434537817aae4cf80e46e061d926d41699a8ffa772` |
| `migrations/000055_v28_outbox_binding_repair.down.sql` | `8e042655c6bdd1750e46e6f288d9a74c6d0fec11e810fc0d84e973394efc6a2f` |
| `internal/platform/migration/migration.go` | `d9d3f965e3ef783f4ddd1e7723d1556a0550d4229210ac9439b738c02d6332fa` |
| `internal/platform/migration/v55_outbox_binding_repair_down_integration_test.go` | `e075f29b78b96a968dfb867111be192abe617b7a07ff13ef6c3e256dc6d65d05` |
| `tests/sql/088_m56_g2_v28_outbox_binding_repair_commit.sql` | `b4c697b42a952afe32ee754fa8cf2757dc95c0c1600035b14dd295f5676107ec` |
| `tests/approved/run_schema55_v28_outbox_binding_repair.ps1` | `60960dad53b9ac22f7d39b48266ae293f688b8ec3a21acd4c5cfc17958c42d54` |
| `tests/fixtures/migrations/000056_m56_g2_concurrent_down_noop.up.sql` | `193cc34b34105a226d5f2bd543494141408b0400cdae2e21fc38bcf14257621c` |
| `tests/fixtures/migrations/000056_m56_g2_concurrent_down_noop.down.sql` | `455dadce7202119080686922c60333e3f6578f352d3a7af746e130ec2004ac37` |
| 复用的 `tests/sql/071_m55_authoritative_full_funding_fixture.sql` | `2f43068a9e3778c1a762b10f27893b3e9ed9b2a36d676ec829223de242f9d478` |

正式 runner 在运行前建立只读、带 canonical manifest 的两棵闭包快照，并在三条
路径完成后重新核验：

| 快照 | 文件数 | tree SHA-256 |
|---|---:|---|
| evidence | 473 | `3064f8072bd890fe53eb9821db233147b0aecd3db45ea2b43db80e4490235681` |
| Go build | 482 | `93e1361207063669185313e98598ca351faad02b78b5fc03e1350e237cb29dc6` |

这些 SHA 绑定的是正式 RunId 使用的冻结字节；文档本身不属于上述两棵 runner
输入闭包。

## 3. Migration 55 的窄修复合同

### 3.1 上行迁移

`000055...up.sql` 在一个数据库事务内完成以下操作：

1. 以 `w2cpay_table_owner` 设置 `SET LOCAL lock_timeout = '30s'`，并对
   `payments.invoices` 获取 `SHARE ROW EXCLUSIVE` lock。该锁先排空 invoice
   transition writer，避免一个资金事务在旧 assertion body 下开始、在新 body 下
   提交。
2. 先证明 `w2cpay_state_owner` 没有预存的 `payments` schema `CREATE` 权限，才
   临时授予该权限；patch 完成后立即撤销并再次证明权限不存在。
3. 只对 `payments.assert_v28_invoice_funding_v1()` 做一次精确 fragment replacement：
   在 `status` 与 `invoice_version` 之间加入
   `funding_outcome = NEW.funding_outcome`。不删除 writer 字段、不放宽 JSON equality、
   不禁用 deferred trigger。
4. 在 replacement 前后验证 owner、exact EXECUTE ACL、function catalog metadata、
   writer、trigger binding 和源码摘要。除目标 function body 外，`pg_proc` metadata
   必须字节等价。

冻结摘要为：

```text
Schema54 assertion = 83554533c2215d890acf8c6282656488ae99d80ad9515d2ba3fc40d2c713a28b
Schema55 assertion = d1a596db6769fb622f45c0738364b3db92b6105601a61a48a37d963b9993862c
V35 writer         = 8a01ee024245fbe218acb35b00de232064b06969c5b1f169a21d8dac3a590fb2
deferred trigger   = b3ab00c13b773f5d8cdc6e62aa08584274223601f5955c91c880f2a7fc92b389
```

SQL088 和 runner 在 Schema55 上再次核验 assertion/writer 的 owner、SECURITY
DEFINER/runtime config、精确 ACL、被拒 runtime roles、trigger OID/binding/enabled/
deferrable/initially-deferred 属性，以及 `payments` schema ACL。这里的“完整 guard”
限定于本次修复涉及的 V28/V35 function、trigger 和 ACL 邻域，不代表整个 Schema55
所有 catalog object 都已获得新的全量批准。

### 3.2 下行迁移与 Go typed preflight

Schema55 down 是故意不可逆的。直接执行 `000055...down.sql` 必须以 SQLSTATE
`55000` 和精确消息拒绝，因为退回 Schema54 会重新引入已证明的 non-committable
settlement path。正式 runner 对拒绝前后的全部业务 relation fingerprint 及目标
function/trigger/schema ACL catalog fingerprint 做字节比较，结果无变化。

Go migration runner 同时增加 typed
`ErrV55OutboxBindingRepairRollback` preflight。在 `golang-migrate` 写 dirty marker 前，
任何会跨越 `55 -> 54` 的 `Down(steps)` 都返回该 typed error；数据库版本保持 clean
Schema55。SQL `55000` guard 仍是绕过 Go runner 直接执行 down 文件时的最终权威。

### 3.3 migration operation serialization

Go runner 的 `Up`/`Down` 现在由固定 transaction-scoped advisory lock 串行化。
持锁事务不读取业务或 catalog 数据，只把 `Version/preflight/migrate` 操作与同库另一
W2C migration runner 隔离。由于 `golang-migrate` 使用另一连接，持锁事务在等待期间
会 idle；因此它在事务内把 `idle_in_transaction_session_timeout` 设为 `0`。

正式 V56 测试使用 test-only no-op migration，并把 runner role 默认 idle timeout
设为 `50ms`。两个并发 `Down(1)` 被同一 advisory lock 串行化：一个从 test-only
Schema56 成功降至 55，另一个随后命中 V55 typed irreversible refusal；结果严格为
`successes=1/refusals=1`，最终仍是 clean Schema55。该测试只验证 migration runner
并发合同，不是 payment matcher 双会话并发证明。

## 4. SQL088 提交回归

SQL088 是有写入和真实 `COMMIT` 的一次性 disposable fixture，只能由 approved
runner 在新建数据库执行。它首先要求：

- 32-character lowercase hexadecimal RunId、精确数据库名和数据库
  shared-object comment 三者一致；
- business tables 全空；
- exact PG16、clean Schema55 primary；
- 修复后的 function/trigger/ACL ABI 全部匹配。

其后先构造一个没有 V28 allocation graph 的伪 funded invoice，并强制
`SET CONSTRAINTS ALL IMMEDIATE`。deferred assertion 必须以 SQLSTATE `23514`、
精确消息 `funded invoice requires one full finalized exact V28 allocation` 拒绝，
异常子事务回滚后 invoice 仍为原始 `PENDING/NONE/0`。这证明 assertion 仍然在执行，
不是通过删 trigger 或放宽约束换来的“成功”。

正向路径随后复用 SQL071 authority fixture，创建同窗的 V2 与 authoritative V3
final fact，调用真实 M28 matcher。V2 exact 结果为 `scanned/matched/skipped=1/1/0`，
强制所有 deferred constraints 后执行第一笔真实 `COMMIT`。不同 transaction 检查
durable invoice、allocation、三条 history、三条包含 `funding_outcome=EXACT` 的
outbox event 和 exact `payment.paid` payload；matcher replay 为 `0/0/0`，再执行
第二笔真实 `COMMIT`。

SQL088 进程结束后，runner 另开一条 PostgreSQL 连接，要求持久结果严格为
`invoice/allocation/outbox/allocated-transaction = 1/1/3/1`。因此这不是只观察未提交
事务或仅强制 constraint 后回滚的假阳性。

同一回归也故意保留未解决的反例：V2 与 V3 是两笔独立、都成功、confirmed、
finality satisfied、地址/资产/金额/时间都匹配的 exact fact，总额为
`2 * expected`；V2 被 allocation 并使 invoice PAID，V3 仍 `UNMATCHED`。M52
cumulative matcher 仍以 `55000` 禁用，M29 V2 仍不存在。

## 5. 三条迁移路径

正式 runner 分别创建并销毁三个独立 PG16.14 cluster：

1. 空库完整安装 `1 -> 55`；
2. 完整安装至 Schema54，再直接 `54 -> 55`；
3. 先到 Schema34，再依次 `34 -> 35 -> 54 -> 55`，显式覆盖 M35 writer 变更后的
   forward repair。

每条路径都运行 SQL088 和新连接持久性检查；三份 canonical marker 必须字节相同。
Schema54→55 路径另外执行 typed down、test-only V56 并发 down 和直接 SQL down
拒绝矩阵。

## 6. 正式 runner 结果

最终红队指出旧 runner 把状态写成“无接线”不准确：`000055` 已进入 canonical
migration tree，Docker build 会复制该 migration tree，默认 migrate-up 路径能够
发现并应用 Schema55。旧 RunId 只保留为开发过程记录，不是本报告的最终 ABI。

修正后的正式 v3 结果：

```text
RunId=f5c6d7e8091a4b22c3d4e5f60718293a
exit=0
abi=schema55_v28_outbox_funding_binding_repair_commit_v3
paths=FRESH_1_55,SCHEMA54_55,SCHEMA34_35_54_55
markers=BYTE_IDENTICAL
evidence_files=473
evidence_sha256=3064f8072bd890fe53eb9821db233147b0aecd3db45ea2b43db80e4490235681
build_files=482
build_sha256=93e1361207063669185313e98598ca351faad02b78b5fc03e1350e237cb29dc6
cmd_down=TYPED_REFUSAL
concurrent_down=SERIALIZED_56_55_THEN_V55_REFUSAL
idle_timeout_fence=50MS_SURVIVED
direct_down=SQLSTATE_55000
rollback_residue=0
wiring=MIGRATION_PATH_PRESENT_RELEASE_BLOCKED
default_migrate_up=DISCOVERS_SCHEMA55
production_readiness=NOT_PRODUCTION_READY
```

唯一 stdout：

```json
{"status":"VERIFIED","code":"SCHEMA55_V28_OUTBOX_BINDING_REPAIR_VERIFIED","wiring":"MIGRATION_PATH_PRESENT_RELEASE_BLOCKED","production_readiness":"NOT_PRODUCTION_READY"}
```

exit `0` 只表示冻结 runner 的 **V28/V35 repair acceptance** 通过，不是项目 release
approval。正式 cleanup 的四类结果均为零：Docker resources、evidence tempdir、
build tempdir、RunId lock tempdir。Docker 类进一步覆盖该 RunId 的 containers、
networks、volumes 与 tools image/tag。上述数字只覆盖 runner-owned 的 exact-name/
label/token scope，不描述宿主机上的无关资源。

## 7. 多货币与外部交付边界

本证据不是“仅法币订单”测试。SQL071/SQL088 使用
`pricing.currencies.kind='CRYPTO'` 的 USDT 作为计价币，并走真实 chain asset、
invoice 和 matcher 路径，说明当前被修复的合同不以 fiat-only 为前提。

但它只覆盖一条 `CRYPTO/USDT -> TRON USDT` 组合，不证明所有法币、其他加密币、
稳定币、跨币汇率、markup、quote expiry 或多网络矩阵。后续多币验收必须按
`pricing currency × payment asset × network` 建立明确矩阵，金额继续使用 decimal/
atomic integer，不能把本轮单组合成功扩张为“多货币全部完成”。

SQL088 证明的是数据库 outbox row 与 immutable payload。它没有启动 webhook
worker，没有真实 HTTP 请求/响应，没有商户签名验证、delivery retry、ACK、
fulfillment ACK 或外部发货。因此不能声称 webhook delivery 已证明。

## 8. 仍然阻断生产的事项

- V2 exact + V3 exact 总资金为 `2 * expected`，但当前 invoice/outbox 仍只表达 V2
  exact，V3 保持 `UNMATCHED`；
- 没有唯一累计资金 writer，也没有能够覆盖 V3/contract-2 的 M29 V2；
- M52 mutator 继续 fail-closed，V3 funding writer 仍未接线；
- 没有证明 matcher 双会话、unknown commit、crash/restart、backup/restore、DR、
  外部 webhook/ACK/fulfillment 安全；
- `000055` 已存在于 canonical migration tree；Docker build 复制 migrations，
  只有同时设置精确 target 授权和 candidate 开关的 `candidate-up-to 55` 才能应用它，
  因此迁移路径存在但不是普通发布路径。
- 生产 startup/release gates 仍冻结在 Schema54，Compose/CI 的 production release
  合同没有批准 Schema55。G2 验收时默认 migrate up 会形成“数据库先升级、应用随后
  fail-down”的中断风险；M56-G3 已将 Compose/update/restore 改为显式 `up-to 54`，
  删除无界 CLI `up`，并在底层 migration lock 内复核 forward direction，普通部署
  不再自动或经检查后竞态越过 release ceiling。
- 本轮没有授权生产 migration execution、grant、service activation 或 rollout；
  在 release contract 更新并获批前，生产环境不得运行 `candidate-up-to 55`。

因此正式状态保持：

```text
REJECT / BLOCKED / MIGRATION_PATH_PRESENT / PRODUCTION_RELEASE_UNAPPROVED / NOT_PRODUCTION_READY
```

下一步必须在 Schema55 冻结字节上重跑原 G1 mixed witness，动态固定“V2 可提交、
V3 仍被忽略”的反例；随后设计一个覆盖 V2/V3 全部有效资金的单一累计 writer，
连同 M29 V2 reconciliation、单 writer cutover、outbox/hold/fulfillment 一致性和
并发/恢复矩阵作为同一安全边界审查。在该边界通过前，不更新生产 Schema54 gates、
Compose 或 CI。
