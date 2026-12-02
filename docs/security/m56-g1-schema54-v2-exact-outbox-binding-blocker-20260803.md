# M56-G1：Schema54 V2 exact outbox 绑定漂移阻断

日期：2026-08-03  
Schema54 历史裁决：`REJECT / BLOCKED / UNWIRED / NOT PRODUCTION READY`  
当前 G2 状态：`REJECT / BLOCKED / MIGRATION_PATH_PRESENT / PRODUCTION_RELEASE_UNAPPROVED / NOT_PRODUCTION_READY`  
阻断码：`SCHEMA54_V2_EXACT_OUTBOX_BINDING_DRIFT_REPRODUCED`  
证据 ABI：`schema54_mixed_v2_v3_money_defect_blocked_by_v2_outbox_binding_v1`

## 1. 执行结论

当前 Schema54 不能提交 M28 的 V2/V1 单笔 exact 控制路径。失败发生在
`payments.assert_v28_invoice_funding_v1()` 的 deferred outbox 精确绑定检查：
M35 已让实际 outbox writer 写入 `funding_outcome`，但 M28 assertion 构造的
expected payload 至今仍没有该字段。因此 writer 生成的 payload 与 assertion
期待的 payload 不可能相等。

SQL087 使用真实的 V3、V2 discovery/finality 数据库能力路径建立两笔独立的
`CONFIRMED / SATISFIED / UNMATCHED` exact 事实。M28 exact matcher 在函数内部返回
`scanned=1 / matched=1 / skipped=0`，但随后显式执行
`SET CONSTRAINTS ALL IMMEDIATE` 时精确捕获：

```text
SQLSTATE=23514
MESSAGE=V28 invoice transition is missing exact outbox event binding
```

异常子事务按 PostgreSQL 语义原子回滚 matcher 写入；本轮即时 count/digest 直接
覆盖 allocation、invoice transition、history、outbox、hold、finding/case，并另行
验证 transaction `match_status` 恢复。因而原计划的 mixed V2/V3 paid witness 没有
到达可提交的 V2 exact 基线；本轮不能声称已观察到 mixed paid 结果。

这不是放行证据，而是一个更早、更基础的 Schema54 阻断。项目状态必须保持：
`REJECT / BLOCKED / UNWIRED / NOT_PRODUCTION_READY`。

## 2. 精确根因

### 2.1 M28 assertion 的 expected payload

`migrations/000028_finalized_payment_matcher.up.sql` 中
`payments.assert_v28_invoice_funding_v1()` 构造 `v_expected_payload` 时包含：

```text
status
invoice_version
```

两者之间及 expected payload 的其他位置均没有 `funding_outcome`。该函数随后要求
同一 invoice version 的 outbox row 满足：

```sql
outbox.payload = v_expected_payload
```

不相等时固定抛出 SQLSTATE `23514` 和消息：

```text
V28 invoice transition is missing exact outbox event binding
```

### 2.2 M35 只更新 writer

`migrations/000035_paid_webhook_funding_fact.up.sql` 只读取并替换
`payments.record_v28_exact_transition_facts_v1(...)` 的函数定义，把 writer 的片段从：

```text
'status', v_invoice.status,
'invoice_version', v_invoice.invoice_version,
```

改为：

```text
'status', v_invoice.status,
'funding_outcome', v_invoice.funding_outcome,
'invoice_version', v_invoice.invoice_version,
```

M35 没有同步更新 `payments.assert_v28_invoice_funding_v1()` 的 expected payload。
从 M35 到 M54 也没有后续 migration 修复该不一致。当前 Schema54 因而具有稳定、
可复现的 writer/assertion 字节语义漂移：writer payload 多出
`funding_outcome='EXACT'`，deferred assertion 仍期待旧 payload。

SQL087 直接读取当前数据库中的两个函数定义，要求 writer 明确包含
`funding_outcome`，同时要求 assertion 的 `v_expected_payload` 明确不包含该字段；
若根因形状不再成立，测试会失败关闭。

## 3. SQL087 动态证据

证据文件：`tests/sql/087_m56_schema54_mixed_v2_v3_money_defect.sql`。

### 3.1 同一事务内的 authoritative 事实路径

SQL087 通过 SQL071 引入 SQL049，在一个 writable `READ COMMITTED` 事务中：

1. 通过 production activation、V3 observation/aggregation/promotion 与双来源
   finality 函数路径建立一笔 authoritative V3 exact transaction；
2. 通过 production watcher 的 V2 claim/commit 边界建立另一笔 V2 exact
   transaction，而不是直接插入该 transaction；
3. 通过两个独立 finality attestor capability 写入 V2 finality evidence，再由
   `chain.process_pending_finality_for_matcher_v1(10)` 评估；
4. 在调用 exact matcher 前先 flush 已排队且有效的 deferred base-image assertions，
   然后恢复 deferred mode。

这里的“authoritative”是 Schema54 数据库合同内的真实函数、角色、约束和 finality
路径；fixture 没有证明真实 TRON 节点、外部 provider 或 HTTP 网络交付。

V2 finality 的精确计数为：

```text
evaluated=1
satisfied=1
pending=0
conflict=0
```

### 3.2 deferred constraint 阻断

SQL087 在 PL/pgSQL inner exception block 中调用真实生产函数：

```sql
payments.process_finalized_tron_exact_matches_v1(10)
```

函数返回的 matcher 计数为：

```text
scanned=1
matched=1
skipped=0
```

这些计数只说明函数在 deferred 检查被强制结算之前执行了候选写入；它们不表示
transaction 已提交。紧接着的 `SET CONSTRAINTS ALL IMMEDIATE` 触发 deferred
assertion，SQL087 精确捕获 SQLSTATE `23514` 与以下完整 message：

```text
V28 invoice transition is missing exact outbox event binding
```

exception handler 只保留诊断行；PostgreSQL 异常子事务把 matcher 在 inner block
中的写入原子回滚。下面的即时动态摘要证明范围限定为已列出的 invoice-scoped
money surfaces 与 transaction `match_status`；`wallet.wallets.current_pending_count`
等 wallet 行没有单独纳入 inner-subtransaction 前后摘要。

### 3.3 money surfaces 的 count + SHA 恢复

SQL087 在 M28 尝试前后，分别对同一 invoice 范围的以下 money surfaces 保存
row count 与稳定的 JSONB row SHA-256：

- `payments.invoices`；
- `payments.payment_allocations`；
- `payments.invoice_status_history`；
- `infra.outbox_events`；
- `fulfillment.holds`；
- `payments.payment_reconciliation_findings`；
- `payments.manual_review_cases`。

尝试后的整行 count/digest 记录与尝试前 byte-equivalent；不是只比较总行数。
额外断言确认：

- invoice 仍为 `PENDING / funding_outcome=NONE`；
- received/confirmed 的 atomic 与 display amount 均为 `0`；
- `detected_at`、`paid_at` 均为 `NULL`；
- 没有 allocation；
- 没有 V28 `DETECTED / CONFIRMING / PAID` history；
- 没有 `payment.detected / payment.confirming / payment.paid` outbox；
- 没有 hold、reconciliation finding 或 manual-review case。

与此同时，V2 与 V3 两笔 chain transaction 都保持：

```text
transaction_status=SUCCESS
confirmation_status=CONFIRMED
finality_status=SATISFIED
match_status=UNMATCHED
```

两笔 transaction 都各自满足相同 invoice 的 asset、address、time window 与 exact
amount 条件；事实数为 `2`，金额和精确等于 `2 * expected_amount_atomic`。

### 3.4 后继能力仍不可用

SQL087 还确认：

- `payments.process_finalized_tron_cumulative_matches_v2(1)` 固定抛出 SQLSTATE
  `55000`，message 为 `M52 cumulative matcher capability is not activated`；
- 调用前后 allocation 数量不变；
- 任一签名的 `payments.process_paid_reconciliation_v2` 均不存在，且 catalog 中
  没有同名函数。

因此 M52 不是可替代的资金 writer，M29 V2 也不存在。修复 outbox assertion 只是
恢复 V2 control 的必要前置，不会自动完成 V3 cumulative funding 或 V2
reconciliation。

### 3.5 固定 marker

SQL087 在所有断言完成、最终 outer `ROLLBACK` 之前只接受以下固定 marker ABI：

```text
M56_G1_RESULT|{"abi":"schema54_mixed_v2_v3_money_defect_blocked_by_v2_outbox_binding_v1","pure_v3_exact":"UNALLOCATED_INVOICE_NOT_PAID","v2_exact_control":"DEFERRED_CONSTRAINT_REJECTED","v2_exact_constraint_sqlstate":"23514","v2_exact_constraint_reason":"OUTBOX_PAYLOAD_BINDING_DRIFT","mixed_v2_v3_witness":"NOT_REACHED_V2_EXACT_NONCOMMITTABLE","post_attempt_money_residue":"ZERO","conclusion":"BLOCKED","v3_money_path":"UNWIRED","production_readiness":"NOT_PRODUCTION_READY"}
```

`mixed_v2_v3_witness=NOT_REACHED_V2_EXACT_NONCOMMITTABLE` 是本轮证据的关键边界：
不能把两笔 final chain facts 误写成“mixed invoice 已 paid”或“mixed paid defect 已被
动态完成证明”。

## 4. 正式双集群 runner 证据

### 4.1 冻结输入

| 文件 | SHA-256 |
|---|---|
| `tests/sql/049_production_activation_attestation.sql` | `06EAA920995D3776517D249BDABC15314EE37A048D156AF8E3220AD7EBB88B54` |
| `tests/sql/071_m55_authoritative_full_funding_fixture.sql` | `2F43068A9E3778C1A762B10F27893B3E9ED9B2A36D676EC829223DE242F9D478` |
| `tests/sql/087_m56_schema54_mixed_v2_v3_money_defect.sql` | `9CF033A23BBF2878711106B7B50C7F6BA8D25942DC07658A38E0C75067888BCA` |
| `tests/approved/run_schema54_mixed_v2_v3_money_defect.ps1` | `BC8175D77007572B791A4496B2AB377467EDE5D37795745FC10B8D613FCA1F24` |

runner 同时快照并冻结按名称排序的 54 个 up migration，即
`000001` 至 `000054`；运行中重复核验 evidence/build snapshot 未改变。

### 4.2 正式运行身份与阶段

正式 RunId：

```text
08a1f31238a94323aa6caa18b614cfd8
```

环境与数据库边界：

- PostgreSQL `16.14`，runner 的精确边界值为
  `160014|54|false|false`；
- 两个独立 fresh primary，各自从空 volume 应用全部 54 个 migration 到 clean
  Schema54；
- 每个 fresh Schema54 fingerprint 均覆盖 `126` 个 user relations，并另行纳入
  roles、memberships、settings、default ACL 与 policies 的 catalog aggregate；
- SQL087 后再次验证仍为 clean Schema54 primary。

正式 stage 顺序：

```text
preflight
image_identity
tools_build
cluster_1_create
cluster_1_migrate
cluster_1_baseline
cluster_1_sql087
cluster_1_post_rollback
cluster_2_create
cluster_2_migrate
cluster_2_baseline
cluster_2_sql087
cluster_2_post_rollback
cleanup
```

### 4.3 baseline/post 与双集群一致性

| 集群 | relations | baseline SHA-256 | SQL087 outer rollback 后 SHA-256 | residue |
|---|---:|---|---|---:|
| cluster 1 | 126 | `676d5a7a63a09ef8d8462eb574480404b85bbbdcd95aba487325148d82f5e82e` | `676d5a7a63a09ef8d8462eb574480404b85bbbdcd95aba487325148d82f5e82e` | 0 |
| cluster 2 | 126 | `0bbfa8a62db7ce0bbbc08219f235ec55a63bb375f1fd710003f2f5fbdf21164f` | `0bbfa8a62db7ce0bbbc08219f235ec55a63bb375f1fd710003f2f5fbdf21164f` | 0 |

两个 cluster 的完整 fingerprint SHA 不要求彼此相同，因为 fixture-independent
Schema54 baseline 可含 cluster-local 值；runner 实际要求并证明的是：

- 每个 cluster 自身的 baseline document 与 post-rollback document 字节相同；
- 两个 fresh cluster 的 relation name + row-count shape 字节相同；
- 两次 SQL087 canonical marker 字节相同。

正式诊断末行：

```text
abi=schema54_mixed_v2_v3_money_defect_blocked_by_v2_outbox_binding_v1 fresh_clusters=2 canonical_marker=BYTE_IDENTICAL relation_shape=BYTE_IDENTICAL v2_exact_outbox_binding_drift_reproduced=true mixed_v2_v3_witness=NOT_REACHED_V2_EXACT_NONCOMMITTABLE wiring=UNWIRED production_readiness=NOT_PRODUCTION_READY external_http_webhook_ack=NOT_PROVEN
```

### 4.4 stdout、退出码与清理

正式 runner stdout：

```json
{"status":"BLOCKED","code":"SCHEMA54_V2_EXACT_OUTBOX_BINDING_DRIFT_REPRODUCED","wiring":"UNWIRED","production_readiness":"NOT_PRODUCTION_READY"}
```

正式退出码：`3`。

在本 runner 的 deny-only ABI 中，exit `3` 只表示“阻断已按预期被精确复现，且
证据与清理检查完成”。它不是 evidence test failure；evidence test failure 使用
exit `4`，cleanup failure 使用 exit `5`。它也绝不是正常资金成功或生产放行：
runner 没有 exit `0` 的 ALLOW 分支，stdout 明确为 `BLOCKED`。

cleanup 后，本 RunId 对应的 exact-name/label/tag 资源残留为：

| 资源 | 残留数 |
|---|---:|
| containers | 0 |
| networks | 0 |
| volumes | 0 |
| tools images/tags | 0 |
| temp directories（lock、evidence、build） | 0 |

这些数字只描述该 RunId 的 runner-owned/exact-scope 资源，不是对 Docker host 上
其他无关资源数量的声明。

## 5. 已证明与未证明

### 5.1 本轮已证明

- 当前 Schema54 的 M35 writer 与 M28 expected payload 存在精确、可动态复现的
  `funding_outcome` 漂移；
- 该漂移使真实 M28 V2 exact control 无法跨越 deferred constraint 提交边界；
- SQLSTATE、message 与 matcher 的 `1/1/0` 计数均被精确捕获；
- matcher 异常子事务后，invoice-scoped money surfaces 的 count + SHA 完整恢复；
- V2 与 V3 两笔独立 final facts 保持 confirmed/satisfied/unmatched，总额为
  `2 * expected`；
- pure V3 exact 仍未 allocation、invoice 未 PAID，V3 money path 仍 `UNWIRED`；
- M52 仍以 `55000` 禁用，M29 V2 仍不存在；
- 两个 fresh PG16.14 Schema54 集群得到 byte-identical marker、相同 relation shape、
  cluster-local baseline/post byte identity 与零 runner residue。

### 5.2 本轮没有证明

- 没有证明可提交的 mixed V2/V3 paid 结果；V2 exact control 已在更早边界失败；
- 没有执行或证明 M29 对该 mixed 资金集合的 reconciliation；
- 没有证明 webhook/outbox dispatcher 的发布行为；
- 没有进行真实外部 HTTP delivery，也没有商户 webhook ACK 或 fulfillment ACK；
- 没有覆盖 two-session/concurrent matcher、writer cutover、deadlock 或 lost update；
- 没有覆盖 unknown commit、进程崩溃、重启、backup/restore、DR 或运行时恢复。

本轮直接证明了已列 invoice-scoped surfaces、transaction `match_status` 与 outer
transaction 全关系 fingerprint 的零残留。M28 还会触及 wallet pending/version；其
inner-subtransaction 恢复依赖 PostgreSQL 原子异常子事务语义，当前没有独立的 wallet
即时 count/digest。全库 fingerprint 也未绑定 `pg_proc/proacl`、relation/schema ACL、
trigger 与函数定义全集。fixture 没有持久改写这些对象，但上述两项仍是 P2 证据增强
边界；不得将本轮窄结论扩张为并发安全、外部交付安全或灾难恢复已通过。

## 6. 强制修复与重跑顺序

在任何 production wiring、grant、migration activation 或 release 申请之前，必须按
以下顺序处理：

1. 先修复 `payments.assert_v28_invoice_funding_v1()`，使其 expected outbox payload
   与 writer 的 immutable payload 精确一致，并明确包含同事务中的
   `funding_outcome`；不得通过删除 writer 字段、放宽 JSON 比较或绕过 deferred
   constraint 规避根因。
2. 新增 upgrade 回归与 clean-install 回归。upgrade 路径必须证明已经应用旧 M35
   的数据库能获得修复；clean 路径必须从空库应用完整 migration chain，并证明
   V2 exact 可在 `SET CONSTRAINTS ALL IMMEDIATE` 与最终 `COMMIT` 下保持精确
   history/outbox binding。只改旧 migration 文件不能替代已部署数据库的 forward
   upgrade 证明。
3. 在修复后的冻结字节上重跑原始 mixed witness，使 V2 exact control 真正可提交，
   再验证 V2 + V3 全部资金的 allocation、invoice aggregate、M29 containment、
   outbox/webhook 与 fulfillment 边界。
4. 补齐 two-session 并发、unknown-commit、crash/restart、backup/restore 与恢复矩阵；
   同时 M52/V3 funding writer 和 M29 V2 仍须作为独立生产能力完成审计。
5. 在上述证据全部完成且通过独立审批之前，继续保持
   `REJECT / BLOCKED / UNWIRED / NOT PRODUCTION READY`，不得先连接生产。

修复 outbox assertion 是重新获得有效 V2 control 的必要条件，不是 V3 funding、
M29 V2、webhook/ACK、并发或恢复安全的充分条件。

## 7. M56-G2 后续状态（2026-08-03）

G1 的根因现已由窄 forward migration
`000055_v28_outbox_binding_repair` 修复，并在 fresh `1→55`、`54→55`、
`34→35→54→55` 三条路径通过真实 deferred boundary、真实 `COMMIT` 和提交后新
连接持久性检查。Schema54 assertion、Schema55 repaired assertion、V35 writer、
deferred trigger 与精确 ACL 均有冻结 digest/metadata guard；migration 以 Invoice
lock 和 `30s` lock timeout 排空旧 writer，down 以 SQLSTATE `55000` 故意不可逆，
Go runner 也在 dirty marker 前返回 typed refusal。完整证据见
[M56-G2 Schema55 V28/V35 outbox binding repair](./m56-g2-schema55-v28-outbox-binding-repair-20260803.md)。

G2 repair acceptance 的正式 v3 RunId
`f5c6d7e8091a4b22c3d4e5f60718293a` exit `0`，唯一 stdout 为：

```json
{"status":"VERIFIED","code":"SCHEMA55_V28_OUTBOX_BINDING_REPAIR_VERIFIED","wiring":"MIGRATION_PATH_PRESENT_RELEASE_BLOCKED","production_readiness":"NOT_PRODUCTION_READY"}
```

旧 v2 RunId 的“无接线”分类已被最终红队否决，不作为当前正式发布证据；准确
边界是 `MIGRATION_PATH_PRESENT / PRODUCTION_RELEASE_UNAPPROVED`。v3 还精确记录
`default_migrate_up=DISCOVERS_SCHEMA55`。

这只把本报告第 6 节的第 1、2 项窄修复要求变为已验证。SQL088 已使 V2 exact
真实提交，同时保留另一笔相同 exact 金额的 authoritative V3 fact；两笔总额为
`2 * expected`，但 V3 仍 `UNMATCHED`。它只证明数据库 outbox row，不证明 HTTP
webhook。其计价币为 `CRYPTO/USDT`，不是 fiat-only，但也不是全多货币矩阵。

原 SQL087 mixed runner 仍需在 Schema55 上重跑，单一累计资金 writer、M29 V2、
单 writer cutover、并发/恢复和外部 ACK 边界均未完成。`000055` 已在 canonical
migration tree；无界 `up` 已删除，只有精确授权的 `candidate-up-to 55` 证据运行才能
应用它。生产 Schema54 gates、Compose release contract 与 CI 尚未批准 55。M56-G3 已把
普通 Compose/update/restore 路径冻结为 `up-to 54`，并把方向/dirty/ceiling 检查移入
底层 migration lock；这不批准 Schema55。因此当前项目级结论为：
`REJECT / BLOCKED / MIGRATION_PATH_PRESENT / PRODUCTION_RELEASE_UNAPPROVED / NOT_PRODUCTION_READY`。
