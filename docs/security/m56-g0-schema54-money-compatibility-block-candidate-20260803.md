# M56-G0 Schema54 V3/V2 资金语义兼容性阻断候选

日期：2026-08-03  
Schema54 历史结论：`REJECT / UNWIRED / BLOCKED`  
当前 G2 状态：`REJECT / BLOCKED / MIGRATION_PATH_PRESENT / PRODUCTION_RELEASE_UNAPPROVED / NOT_PRODUCTION_READY`  
固定代码：`DISCOVERY_V3_MATCHER_V2_INCOMPATIBLE`

## 1. 原子边界

M56-G0 是只读、deny-only 的证据基础，用于证明当前 Schema54 同时存在以下不兼容边界：

- V3 discovery promotion 可以生成 `discovery_contract_version=3` 的链上事实；
- M28 finality、exact matcher 与 M29 paid reconciliation 仍消费 V2/V1 资金语义；
- M52 cumulative matcher 仍为 owner-only、未授权且固定抛出 SQLSTATE `55000`；
- M53 classifier 仍只接受 discovery contract V2；
- M54 只增加 V3 allocation provenance topology，没有启用 V3 funding writer。

该原子没有兼容性成功路径。即使证据完整、字节完全一致，候选也必须退出 `3` 并保持 BLOCK。未来真正兼容的状态必须使用新 ABI，不能在本 V1 ABI 上翻转为 ALLOW。

明确不在本原子内：

- 不新增 migration `000055`；
- 不新增 `tests/sql/087_*`；
- 不修改资金 allocation、invoice 或 reconciliation 写路径；
- 不授予 M52 EXECUTE；
- 不接入 API、matcher、reconciler、watcher、promoter、Compose、CI 或 release gate；
- 不把 candidate digest 当作外部批准或支付真实性。

## 2. 冻结文件

| 文件 | SHA-256 |
|---|---|
| `internal/fundingcompatgate/evidence_v1.go` | `AEF67C0FA376321FD63F51588513849BB02A41F07121000CB0988A13CC1747F6` |
| `internal/fundingcompatgate/evidence_v1_test.go` | `5E9B2D2AEEE5423DBD2C8D3B658FE9119869815F1D2D42E5BABAF5AAE114D9FD` |
| `internal/fundingcompatgate/validator.go` | `7948891ADD8FB16D65B9F03563099DD22C75477B69942E9CFB2A9443EC1B55C0` |
| `internal/fundingcompatgate/validator_test.go` | `B8B4E51D04B20E5EE8F2BCADBE9CB5968794F7D9F6FCC8A3E8511D3A35BC05D1` |
| `cmd/schema54-money-compatibility-candidate/main.go` | `6FC296FDAED9A7F5E5530FC1F17997259B91B872C2DF8488A800B0A1003440EB` |
| `cmd/schema54-money-compatibility-candidate/main_test.go` | `C9CFB453D0A7B0E4D019D637225465D0FBF8396CB1301DB81AE070DE0524D888` |
| `tests/sql/schema54_v2_v3_money_compatibility_negative.sql` | `1C3FAA0956F9AFAE3E97E9FFDB232ED616FF254AFCC4241564199EA49A1D4BEE` |
| `tests/approved/run_schema54_money_compatibility_candidate.ps1` | `D6BF7780755CDD893BDAFA0274D41D668E2F74CB83A4087DA6B080A5BAB6AB87` |
| `tests/approved/test_schema54_money_compatibility_candidate_ownership.ps1` | `07CCFF9319D86E86B7B8EBAC16D82194C0773C17595A85A33EEF9062B701E6FA` |
| `tests/approved/test_schema54_money_compatibility_candidate_concurrency.ps1` | `5A148BBB8B4FE0FB630B257BAB69C6C573669F729B57F7011CEA0153891D86D2` |

固定 ABI：`schema54_v2_v3_money_compatibility_evidence_v1`。

## 3. 固定拒绝合同

Go evidence ABI 固定：

- 18 个精确、排序且唯一的 money-path member；
- 12 个精确 digest key 和当前干净 Schema54 的精确 digest value；
- PostgreSQL `160014`、Schema `54`、`dirty=false`；
- producer/finality/matcher/reconciler 的 `3/2/2/1/1/2` 版本向量；
- `DISABLED_SQLSTATE_55000 / ABSENT / ABSENT / UNPROVEN` 能力向量；
- Linux/amd64、空 variant、OCI index 与 platform manifest 不同；
- 54 个 migration、21 个精确 runtime source；
- compatibility SQL、SQL086、runner、migration/build/runtime manifest、两套基础镜像和本次 tools image 身份。

合法证据的 CLI 合同：

```text
status=BLOCKED_CANDIDATE_NOT_APPROVED
decision=BLOCK
code=DISCOVERY_V3_MATCHER_V2_INCOMPATIBLE
...
external_trust=UNAVAILABLE
```

退出码：合法阻断候选 `3`，证据拒绝 `1`，CLI 使用错误 `2`，不存在 `0` 分支。Validator 对结构上完整的伪造 approval 仍固定返回 `ErrCompatibilityBlocked` 与 `ErrExternalTrustUnavailable`，没有 caller key、trusted bool 或 nil 成功路径。

## 4. 双集群 SQL 证据

动态检查 RunId：`ca62ebd1afdd45dfb2559b6c0c310260`。

- 两套全新 PostgreSQL 16.14 primary；
- 每套应用精确 54 个 up migration；
- 每套连续读取兼容性 SQL 两次；
- 四份原始 JSON byte-identical；
- 每份 3227 bytes、18 members、12 digests；
- 数据库 locale：`en_US.utf8 / en_US.utf8 / UTF8`；
- SQL 内所有 canonical 文本排序显式使用 `COLLATE "C"`；
- Docker 容器、网络、卷残留为 0。

冻结的 12 个摘要：

```text
M28_FINALITY_V1.catalog_sha256=e090d6a8c7469990405fc9189a0a4cb3bb19cbe0342120fb3bcedd08f0fe580b
M28_MATCHER_V1.catalog_sha256=52984e39aa16cbef0c2832a737c1c6ec871e4481b8b8c48c641afe051c06efd1
M29_RECONCILER_V1.catalog_sha256=f1755101e00ed2df5e51ae093ce6f95d6607bcbdd1cf5d174f2097a8e9a51157
M34_FULFILLMENT_V1.catalog_sha256=a4e365b41aebb27f46be643f3400dbbb72e74d16763d828de0942bd26657dc66
M38_PROMOTER_V3.catalog_sha256=fcc50fb9e5d1e47622cd3cf58ac80f124cf6b23b58eedae24f94441fcac715b4
M44_ACTIVATION_PROVENANCE_V1.catalog_sha256=0537080573d271c9dec019a30792066f301e0e89888ecd1f2994de1a6c1bb3d2
M45_CONTAINMENT_V1.catalog_sha256=ef3c9fae1e7395db75e00ceb4894e3f3e72b9f7437966a0519c6fc7b20759845
M52_STUB.catalog_sha256=762c3100ae9679de77bc5db3084955f1b43db4a0bbede627dffcc9a132c4f894
M53_CLASSIFIER_V2.catalog_sha256=94dbfc97a243ba0d3fd3dc930ebd0624d5367b54c79cc57d8343c238120ae3c2
M54_TOPOLOGY.catalog_sha256=c39f9a851e6a2c541efa2466d38049f126a097c0f1d25be4a89d1ebb0a532298
MONEY_PATH.acl_sha256=ece57484d47405fabcb20867843c1d1bde740036c9ebc3088a56a8a9abd56b0b
MONEY_PATH.behavior_sha256=af50ffd111cc1fe00949a583334cd50695c8846d5cfcfd836c803f2d84b94d4c
```

## 5. 完整 runner 证据

旧版 runner 曾连续完整运行两次，第二次 RunId 为 `8f3a9e04e36c41caafe2487c1be72029`。完成精确名称预检、随机 owner-token 与定向清理修复后，当前冻结 runner 又完成一次带真实同 RunId 竞争者的无污染完整运行，RunId：`248fcdc2888d4603ab9cd90185040f1f`。

完成阶段：

```text
preflight
image_identity
tools_build
postgres_start
migrate
read_only_evidence
candidate_deny_only
cleanup
```

当前完整并发验收结果：

- 主 runner 在持锁并创建 network、volume、evidence 与 build 快照后继续执行，退出 `3`；
- 同 RunId 竞争者在锁处 fail-closed，退出 `4`；
- 竞争前后主 runner 所有的 network/volume identity 不变；
- 竞争者没有删除主 runner 的 lock/evidence/build 路径；
- 主 runner 的全部八个阶段均出现；
- 主、竞争者的唯一 stdout 都是同一固定 BLOCKED JSON；
- 主 runner 结束后 exact label/tag Docker 资源和三个 RunId 临时目录残留均为 `0`。

唯一 stdout：

```json
{"status":"BLOCKED","code":"DISCOVERY_V3_MATCHER_V2_INCOMPATIBLE"}
```

所有权负测覆盖六个独立场景并全部 exit `4`：预存 lock、预存 exact-label Docker network/volume、预存无标签 exact-name network+volume、只预存无标签 exact-name volume、预存 evidenceRoot、预存 buildRoot。所有预存对象身份均保持不变；volume-only 场景确认没有 network 掩盖；runner 自己创建的路径只清理自身所有部分，lock 最后释放。

授权后外来对象注入也已动态验证，RunId：`05c87664bda2473d9af15fd76bf4292c`。主 runner 已持锁并创建自有 network/volume 后，测试注入仅带公开 RunId label、但没有随机 owner-token 的外来 volume。结果为：

- 主 runner 不删除或修改外来 volume，保留其完整 identity；
- 最终 broad residue guard 发现污染，主 runner 以 exit `5` fail-closed；
- 同 RunId 竞争者仍为 exit `4`；
- 两者 stdout 均为精确的一行 BLOCKED JSON，没有 `.Trim()` 宽松比较；
- 测试夹具随后按自身记录的精确名称清理外来 volume，独立复核最终残留 `0`。

## 6. Go 验证

固定 builder：`golang:1.26.5-bookworm`，OCI index digest `sha256:1ecb7edf62a0408027bd5729dfd6b1b8766e578e8df93995b225dfd0944eb651`，workspace 只读且测试网络关闭。

- `gofmt -l`：空；
- `go vet`：通过；
- `go test -race -count=1`：两个目标包通过；
- `internal/fundingcompatgate` statement coverage：`91.2%`；
- candidate CLI statement coverage：`85.1%`；
- facts golden：`a9c835ba10a3fb396c79bb50d83fe3fcb19f5c2ae887d6c5d38fec16ad8db1c3`；
- fixture evidence golden：`0d8f5aab13e6750fd19869084e73fa2d3d90fe9e26e6e64daf3fec447422e595`。

## 7. 红队修复记录

本轮在接受候选前修复：

- 非法 schema-qualified `pg_catalog.coalesce`；
- `CASE ELSE 1/0` 被 planner 常量折叠；
- Schema version/dirty 的 NULL 三值逻辑绕过；
- evidence view 的 PUBLIC ACL 三值逻辑漏检；
- 列级 `attacl` 未进入 guard 和 catalog digest；
- 空 `aclitem[]` 传入 `aclexplode` 的维度错误；
- canonical 文本排序依赖数据库 collation；
- 函数体关键词可被注释伪造：通过固定 12 个双集群摘要，使任何 body/ACL/topology digest 漂移直接被 Go V1 拒绝；
- CLI output short-write 未拒绝；
- 同 RunId 并发进程或预存目录可被旧 `finally` 误删：增加原子 lockRoot、Docker cleanup 授权和 evidence/build created-by-this-process 标志；
- 同名无标签 volume 可被 `docker volume create NAME` 采用并写入：预检 exact container/network/volume 名称，并在首次挂载前核验 volume 的精确名称、RunId 与随机 owner-token；
- cleanup 按公开 RunId label/tag 广泛枚举可能误删授权后注入对象：改为仅清理记录的 container/network/image ID，以及 owner-token + exact-name 的本进程 volume/遗留容器；最终 broad guard 只发现污染并阻断；
- image 删除不使用 `-f`，且删除前要求记录 ID、双标签与唯一 exact tools tag，新增外部 tag 时 fail-closed；
- 两个测试脚本改用原始 stdout 行比较，并为 Docker 与子进程等待增加超时/终止处理。

G0 冻结时的静态接线复核：candidate 包/命令只出现在六个 Go 实现/测试文件、approved runner 和本文档；没有生产 import 或调用。当时 `migrations/000055_*` 与 `tests/sql/087_*` 数量均为 `0`。后续 G1 已新增 rollback-only SQL087 证据文件；它不是迁移，也没有生产接线。

## 8. 尚未解决

M56-G0 只固化“当前不兼容并必须阻断”，没有修复资金语义。当前证据层仍保留以下 P1 边界：

- SQL086 动态查询结果只做双读一致与非空检查；evidence 中的 `SQL086SHA256` 绑定的是 SQL 源文件，不是动态结果摘要；
- OCI index 与 platform manifest 来自对可变 tag 的两次 inspect，尚未从固定 index digest 验证 parent-child descriptor，存在 retag TOCTOU 证据身份缺口；
- 12 个 catalog/ACL digest 尚未 canonical 纳入 `pg_policy` 内容、`pg_default_acl` 与 `pg_db_role_setting`。当前 clean Schema54 未启用 RLS，相关集合为空或不影响既有对象，因此不是当前资金 P0，但仍属于证据完整性 P1。

测试运行器的宿主边界：owner-token 是可读 Docker label，只用于本进程资源关联，不是密码或授权凭证。本验收假设可信、单租户 Docker daemon，竞争者是同一冻结 runner 且不能绕过 runner 直接写 Docker API。拥有 Docker socket/API 写权限的恶意共租户通常已经能直接删改 daemon 内任意对象；若要抵御该主体，必须使用独立 Docker daemon/context 或 daemon 授权隔离，不能依赖 label token。该边界、强杀后 stale lock/资源需人工恢复、Linux `pwsh` 可移植性未证明，以及 image 外部追加 tag 路径尚未单独动态覆盖，均保留为 P2/运维测试边界。

G1 动态执行结果：原计划的 mixed V2/V3 paid witness 无法诚实到达。clean Schema54 中，M35 已在 V28 writer 的 outbox payload 加入 `funding_outcome`，但 M28 deferred assertion 仍按旧 payload 比较；真实 V2 exact matcher 返回 `1/1/0` 后，`SET CONSTRAINTS ALL IMMEDIATE` 以 SQLSTATE `23514` 拒绝。G1 没有使用 shim、禁用 trigger 或读取未通过约束的状态来伪造成功。完整证据见 [M56-G1 Schema54 V2 exact outbox binding blocker](./m56-g1-schema54-v2-exact-outbox-binding-blocker-20260803.md)。

仍需后续独立原子：

1. 先修复 V28 writer 与 deferred assertion 的 payload 合同，并同时覆盖 clean install、Schema34→35→54 upgrade、强制 deferred constraints 与回滚测试；修复前不得声称 legacy V2 exact 可提交。
2. 修复通过后，重新执行原 M56-G1 同窗 V2 exact + V3 positive 动态 witness，覆盖 allocation、invoice、reconciliation、received amount 与 webhook/fulfillment；当前结果只能是 `NOT_REACHED_V2_EXACT_NONCOMMITTABLE`。
3. 设计并实现唯一累计资金 writer、M29 V2 reconciliation、单 writer cutover 与回滚/恢复合同；在此之前不得生产接线。
4. 建立真实外部 pinned root、透明日志证明和不可回滚 monotonic floor；G0 candidate 不能替代批准。
5. 独立第二 finality 来源、parent supervisor 动态证明、DR approval 仍是独立未完成风险。

因此 G0 冻结时的项目总体状态为：`REJECT / UNWIRED / NOT PRODUCTION READY`。

## 9. M56-G2 后续状态（2026-08-03）

G0/G1 发现的 V28/V35 immutable outbox payload 漂移现已由
`000055_v28_outbox_binding_repair` 窄修复。PG16.14 正式 runner 在 fresh
`1→55`、`54→55`、`34→35→54→55` 三条路径完成真实 V2 exact `COMMIT` 与新连接
持久性检查；migration 具备 Schema54/55 目标 function digest、deferred trigger、
owner/ACL guard、Invoice lock + `30s` lock timeout、SQLSTATE `55000` 不可逆 down
和 Go typed preflight。test-only V56 还证明 migration advisory lock 在 role 默认
`50ms idle_in_transaction_session_timeout` 下串行化两个并发 down。

G2 repair acceptance 的正式 v3 RunId
`f5c6d7e8091a4b22c3d4e5f60718293a` exit `0`：

```json
{"status":"VERIFIED","code":"SCHEMA55_V28_OUTBOX_BINDING_REPAIR_VERIFIED","wiring":"MIGRATION_PATH_PRESENT_RELEASE_BLOCKED","production_readiness":"NOT_PRODUCTION_READY"}
```

旧 v2 RunId 将 `000055` 误标为“无接线”，已被最终红队否决；准确分类是
`MIGRATION_PATH_PRESENT / PRODUCTION_RELEASE_UNAPPROVED`，v3 还冻结
`default_migrate_up=DISCOVERS_SCHEMA55`。

完整证据见 [M56-G2 Schema55 V28/V35 outbox binding repair](./m56-g2-schema55-v28-outbox-binding-repair-20260803.md)。G0 第 8 节后续清单中的“先修复 V28/V35
payload 合同并建立 clean/upgrade commit control”现已完成；其他资金项没有因此
完成。SQL088 已动态到达 V2 paid，同时存在另一笔 authoritative V3 exact fact，
两笔链上总额为 `2 * expected`，但 V3 仍 `UNMATCHED`。这正是下一轮必须继续
阻断的 mixed money defect。

该 fixture 使用 `CRYPTO/USDT` 计价，不是 fiat-only；它仍只覆盖一个计价币/支付
资产/网络组合，不是完整多货币矩阵。它验证数据库 outbox，不验证真实 HTTP
webhook。`000055` 已在 canonical migration tree；当前无界 `up` 已删除，只有同时给出
`candidate-up-to 55`、精确 target 授权和 candidate 开关的证据运行才能应用它。生产
Schema54 gates、Compose release contract 与 CI 尚未批准 Schema55。M56-G3 已将普通
Compose/update/restore 迁移冻结为 `up-to 54`，并在底层 migration lock 内复核方向与上限，
封住默认先升级再拒启及检查后竞态风险。
下一步仍是设计并验证覆盖 V2/V3 的单一累计资金
writer、M29 V2 与单 writer cutover。项目状态保持：
`REJECT / BLOCKED / MIGRATION_PATH_PRESENT / PRODUCTION_RELEASE_UNAPPROVED / NOT_PRODUCTION_READY`。
