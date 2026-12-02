# 架构进度更新（2026-08）：README v28 快照之后到 schema 57 的进展

文档版本：`0.1.0`
覆盖区间：`README v28（0.3.5, 2026-07-31, 迁移 000028）` 之后 → 截至最新代码 `迁移 000057 / schema 57`
状态：进度补充说明，非新基线；不改变 [`README.md`](README.md) 的架构要求，也不宣称任何里程碑已生产就绪。

> 本文只补充 [`README.md`](README.md) 的落地快照。README 的进度描述停在
> `2026-07-31 的 v28`（迁移 000028）。8 月仓库继续推进到迁移 000057，但主 README
> 的「当前已实现能力」段落尚未回写这段 gap。本文按里程碑/版本组织这段增量，
> 并对每个里程碑标注**当前是否被生产阻断**。README 第 415–423 行已用「已有 / 已实现」
> 概述 V28→V36，但那段语气容易被误读为「已生产就绪」；本文的目的之一就是把
> 该误读拆开（见 §1 与 §10）。

---

## 0. 醒目：当前生产状态（务必先读）

以下三条是理解本文所有里程碑的前提。它们来自
[`docs/security/h1-finality-authority-v28-exact-paid-candidate-chain-closure-20260825.md`](../security/h1-finality-authority-v28-exact-paid-candidate-chain-closure-20260825.md)
的机器可读状态块，并已在 Go 代码中硬钉：

```text
RELEASE_SCHEMA_MAX = 54        # 生产放行天花板只到 schema 54（迁移 000054）
H1_STATUS          = OPEN      # 核心付款授权链（finality authority）未闭合
schema 55 / 56 / 57 = candidate / test-only，禁止进入生产
```

代码侧对照证据：
`internal/fundingcompatgate/evidence_v1.go` 固定 `migrationCountV1 = 54`，并在 gate
中拒绝 `SchemaVersion != 54`；多个 `internal/finalityanchorwitness*` 契约测试断言
迁移源码里 `ReleaseSchemaMax uint = 54` 常量与 `RELEASE_SCHEMA_MAX=54` 字面量不得漂移。

**关键结论（本文最重要的判断，细节见 §10）：**

1. **schema 版本号 == 迁移编号。** 生产天花板 schema 54 = 迁移 `000054`；迁移
   `000055 / 000056 / 000057` 全部在天花板之上，均为 candidate / test-only，任何一条
   都不得进入生产。「代码已走到 000057」不等于「生产运行在 000057」。
2. **「schema ≤ 54 可迁移」不等于「可收款」。** 即便所有 ≤ 54 的迁移都能上生产库，
   真实 `PAID` 结算仍被两件事同时阻断：H1 finality authority `OPEN`（付款授权链
   未闭合），以及独立 finality attestor / discovery collector 尚未真正投产运行。
3. **8 月主线实际方向与部分设计文档标题不一致。** ADR-011 计划中的「schema 56 =
   累计资金 writer」并没有落地成迁移 000056；迁移 000056 是「finality authority
   foundation」。累计资金（超付/多笔 containment）writer 至今 **dark（未激活）**。
   详见 §7 与 §10。

---

## 1. 里程碑与迁移编号对照

| 里程碑（README V-号） | 迁移 | 主题 | 相对天花板(54) | 生产阻断 |
|---|---|---|---|---|
| V29 | `000029` | 付款后 Reconciler + fulfillment hold Outbox | ≤ 54 | 是（H1/attestor 未投产） |
| V30 | `000030`–`000033` | 持久化 Webhook 投递 / Endpoint 生命周期 / 验证 fencing / Admin 边界 | ≤ 54 | 是（无生产商户域/TLS，Admin 未做） |
| V34 | `000034` | `PAID` 后 fulfillment hold + Store HMAC ACK 边界 | ≤ 54 | 是 |
| V35–V36 | `000035`（+Go Receiver/WooCommerce 插件） | 不可变 Event 携带 `funding_outcome`；Receiver 参考实现与 WooCommerce 安全插件 | ≤ 54 | 是（无外网 TLS/域名/故障演练） |
| （TRON 独立性 & 激活/恢复治理） | `000036`–`000050` | 独立 Provider manifest、独立 discovery 边界、安全 promotion、生产 activation attestation/verifier/revocation/provenance、restore/DR 治理 | 部分 ≤ 54 | 是（H1 P0 未闭合，见 §6） |
| M51 / 累计资金基础 | `000051`–`000054` | Restore Manifest V2 补域 + 累计资金 V2 契约基础（M52/M53/M54，全 capability-disabled） | 至 54 | 是（无 runtime writer 授权） |
| schema 55 | `000055` | V28 outbox binding repair（修 `funding_outcome` payload 不匹配） | 55 > 54 | 是（candidate） |
| schema 56 | `000056` | finality authority foundation（NOLOGIN 身份，无 runtime capability） | 56 > 54 | 是（candidate） |
| schema 57 / H1-finality | `000057` | V28 exact-paid runtime cutover（拒绝未预配/合并池） | 57 > 54 | 是（candidate，H1 `OPEN`） |

> 注意：README 用的 V-号是**里程碑序号**，在 V28/V29 处恰好等于迁移号，但从 V30
> 起一个里程碑对应多条迁移；而「schema 版本号」严格等于迁移号。迁移 `000036` 是
> TRON 独立 Provider manifest（finality 独立性线），并不是 README「V35–V36」标签
> 所指的 Receiver/WooCommerce 工作。二者在 ~V34 之后编号已分叉，阅读时须区分。

---

## 2. V29：付款后 Reconciler 与 fulfillment hold Outbox（迁移 000029）

**加了什么。** 迁移 `000029_paid_payment_reconciliation` 为「V28 已证明 PAID」的
Invoice 增加持续对账。它刻意只消费在一次 exact V28 结算之后仍未被记录的不可变证据：
矛盾的 finality attestation、针对已结算事件的 V27 `RECORDED_CONFLICT` exact witness
（batch range 只是搜索前置过滤，block witness 还要求在结算高度有一份完整且相异的
区块观测），或另一笔具有相同 exact tuple 的已提交 V2 `SHARED SUCCESS` 转账。当前
Provider/Endpoint/policy/wallet/compliance 配置**不是**对账证据，常规配置轮换不得触发对账。

**解决什么问题。** 对应风险 **R-47（P0）**：付款提交后才发现额外转账、相反
finality 或极端 canonicality 变化，系统却继续保持无告警 `PAID`。V29 在此类事件出现时
将 Invoice 转入 `MANUAL_REVIEW`、创建/维持 fulfillment hold、追加不可变 incident 证据，
绝不删除 PAID 历史、绝不再次发 `payment.paid`。这正是 README 明确写的「v28 exact-only
不是生产放行」的补齐。

**对应包。** `cmd/reconciler`；`internal/paymentreconciler`、`paymentreconcilerpg`、
`paymentreconcilerjournalpg`（对账扫描/发现/持久 journal）；`internal/fulfillmenthold`、
`fulfillmentholdpg`（hold outbox）；`internal/paidkeyset`（首个 PAID generation 的
Allocation 键集，防止重启后被替换）。

**是否生产阻断。** 迁移本体在天花板内（29 ≤ 54），但整条 money path 仍被 H1 与
attestor 未投产阻断，且 R-48（错误分类 fatal stop）、R-49（证据态 down 的 runner
预检）作为其运行前提仍是上线门槛。

## 3. V30：持久化 Webhook 投递契约（迁移 000030–000033）

**加了什么。**
- `000030_webhook_dispatcher`：`webhook` schema、Endpoint/Event/Delivery/Attempt 持久
  模型；worker 仅 EXECUTE，raw webhook secret 始终 AEAD 密文落库。
- `000031_webhook_endpoint_lifecycle`：Endpoint 注册/验证生命周期。
- `000032_webhook_verification_fencing`：验证态 fencing。
- `000033_webhook_endpoint_admin_boundary`：Endpoint 的管理 API 边界。

**解决什么问题。** 提供 HMAC-SHA256、事务 Outbox、有界重试、稳定 `delivery_id` 去重，
以及每次发送重新解析 DNS、验证目标 IP 并固定连接到已验证 IP 的 SSRF / DNS-rebinding
防护（README 第 435 条安全结论的落地）。

**对应包。** `cmd/worker`（运行 dispatcher）；`internal/webhookdispatcher(pg)`、
`webhookendpoint(pg)`、`webhooksecret`、`webhooksender`、`webhooktransport`、
`webhookprotocol`、`webhookverifier(pg)`、`webhookverify`、`webhookchallenge`。

**是否生产阻断。** 是。尚无生产商户域名、外网 TLS，Admin 侧的 Webhook Endpoint
列表/验证页面（ADM-006）未做；README `TEN-004` 的注册模型与 A6 发送尚未形成闭环。

## 4. V34：`PAID` 后 fulfillment ACK 边界（迁移 000034）

**加了什么。** 迁移 `000034_fulfillment_ack_boundary` 建立 `fulfillment` schema：
`fulfillment.holds`（`invoice_id` 唯一）、Store HMAC ACK 记录、拒绝/超时 → 人工复核
与持久告警。开头即声明「链上付款成功不是商户已履约的证据」。

**解决什么问题。** 严格分离「链上 PAID」与「商户已履约」：平台不得在 ACK 前删除
Hold，也不得因 ACK 超时自动成功；`REJECTED`/超时进入 `MANUAL_REVIEW`。这是
[`10-webhook-fulfillment-contract.md`](10-webhook-fulfillment-contract.md) 中
`payment_success` / `fulfillment_ready` / `fulfillment_hold_required` 三布尔分离语义
的数据库侧承载。

**对应包。** `internal/fulfillmentack`、`fulfillmentackpg`、`fulfillmenthold`、
`fulfillmentholdpg`；`cmd/worker`。

**是否生产阻断。** 是（同 money path 的整体阻断）。

## 5. V35–V36：不可变资金分类 + Receiver / WooCommerce（迁移 000035）

**加了什么。** 迁移 `000035_paid_webhook_funding_fact` 让不可变支付 Event 在**同一
事务**内携带观测到的 `funding_outcome` 分类；Receiver 不得在投递时读取更晚的 Invoice
快照来推断 `EXACT`。里程碑还包含 Receiver 参考实现、WooCommerce 安全插件与隔离的
真实 HTTP E2E。

**解决什么问题。** 保证「Paid 事件所声明的资金结果」与产生该事件的事务原子一致，
Receiver 侧按 `invoice_version` 处理乱序/跳号、按 `delivery_id` 去重。

**对应包。** `internal/paymentcontract`（含
`testdata/webhook_fulfillment_contract.json` 可执行语义固件）、`webhookprotocol`
（canonical payload）、`checkoutview(pg)`（投影）。

**是否生产阻断。** 是。README 明确列出「尚未完成生产商户域名、外网 TLS、进程
kill/队列接管和不可逆业务故障演练」。

> **编号提醒。** 迁移 `000036` 名为 `tron_independent_provider_manifest`，属于下节
> 的 finality 独立性线，**不是** V35–V36 的 Receiver/WooCommerce 工作。README 的
> 「V35–V36」是里程碑标签，与迁移 036 不对应。

## 6. TRON 独立性与激活 / 恢复治理（迁移 000036–000050）

这是 8 月体量最大的一段迁移块（15 条），承载 README 收尾段与「与生产的距离」反复
点名的 **TRON-015B 独立 collector 隔离** 及 DR/restore 治理，故单列一节。

**加了什么（分组）。**
- **独立性声明与发现边界：** `000036` 独立 Provider manifest（operator / trust-root /
  infrastructure-control / collector-deployment 四类 32-byte 声明摘要）、`000037`
  独立 discovery 边界（`w2cpay_discovery_collector` 等 NOLOGIN 角色）、`000038`
  安全 promotion、`000039` blocked-promotion recovery、`000040` discovery endpoint auth。
- **生产 activation 治理（双职责审批）：** `000041` production activation attestation
  （requester / security-reviewer / operations-approver）、`000042` activation
  verifier capability、`000043` activation revocation health、`000044` activation
  attestation provenance、`000045` retroactive impact containment。
- **Restore / DR 治理：** `000046` restore candidate isolation（「恢复库是证据，不是
  生产 runtime」）、`000047` streaming/resumable restore manifest（`drdrillpg` 校验
  `SchemaVersion == 47`）、`000048` restore capability role hardening、`000049`
  blocked-promotion recovery v2、`000050` schema-versioned restore manifest 域与
  recovery health gate。

**解决什么问题。** 为「两个独立信任域一致的终局性证明」提供声明、激活、撤销、影响
遏制与恢复治理骨架，并把 restore/DR 变成显式标记 + 独立验证 + 独立审批的流程。

**对应包。** `cmd/`：`discovery-aggregator`、`discovery-collector`、`discovery-promoter`、
`discovery-recovery`、`activation-impact`、`activation-operations`、`activation-verifier`、
`restore-candidate`、`dr-drill`、`provider-failure-drill`、`release-evidence`。
`internal/`：`discoveryaggregator`、`discoverypromoter`、`discoveryrecovery`、
`activationimpact`、`activationops`、`activationverifier`、`restorecandidate`、`drdrill`、
`drdrillpg`、`providerdrill`、`releaseevidence`。

**是否生产阻断。** 是，且这是 H1 的 P0 核心之一。据
[`h1-finality-current-state-audit-20260804.md`](../security/h1-finality-current-state-audit-20260804.md)：
数据库只证明「不同的已登记声明」，**不证明现实世界上游独立**——不同 hash/主机名/
API key 仍可能指向同一 CNAME/IP/ASN、云租户、SaaS 后端或法律主体；finality startup
verifier 只比对 manifest 字符串。`000041` 的 activation runtime 断言只 join V3
discovery collector 绑定，没有任何 finality attestation / decision / V28 结算行获得
精确的生产 activation provenance 绑定。此外，一个 Watcher 同时读 A/B 双来源仍不是
两个独立 collector 执行域，Compose 的 finality-attestor A/B profile 仍默认关闭、
示例 manifest 故意失败。

**相关风险。** R-43/R-44（committed-history continuity、conflict latch）、R-45（pending
competitor 阻断 exact 自动认款）、R-46（`READ COMMITTED` + 锁后重验）——这些是
V27/V28 discovery 与 matcher 的既有护栏，在本段的独立性激活未完成前不能被解释为
「已具备独立 quorum」。

## 7. M51 / 累计资金基础（迁移 000051–000054，全部 capability-disabled）

**背景与缺陷。** [`m51-cumulative-funding-database-blueprint.md`](m51-cumulative-funding-database-blueprint.md)、
[`10-authoritative-funding-model.md`](10-authoritative-funding-model.md)（ADR-010）与
[`11-schema56-confirmed-cumulative-funding-contract.md`](11-schema56-confirmed-cumulative-funding-contract.md)
（ADR-011）共同描述要修的缺陷（SQL088）：schema 55 下同一 Invoice 可能存在两笔各等于
期望额、各自成功且独立 finalized 的真实转账（不同 txid）；V28 exact-only matcher 只
分配其中一笔并标 `PAID + EXACT`，另一笔留 `UNMATCHED`——链上真相是 `2 * expected`，
Invoice 只报告 `expected`。正确结果是**累计超付 containment**，而非去重或删除第二笔事实。

**加了什么（全部无 runtime writer 授权）。**
- `000051_restore_manifest_v29_evidence_domains`：仅 manifest 完整性升级，补入三个被
  schema-50 restore roots 遗漏的不可变 V29 证据关系（finality policy snapshots、
  paid reconciliation scan state、payment reconciliation findings）。不改任何付款匹配。
- `000052_cumulative_funding_foundation`（M52）：引入 disjoint 的 V2 allocation 契约
  （`match_contract_version=2`、`match_method=CUMULATIVE_ATOMIC`、`allocation_sequence`、
  `funding_contract_id`、`eligibility_class`、versioned evidence digest）与 restore
  覆盖，**刻意 capability-disabled，不授予任何能创建 V2 allocation 的 runtime 函数**。
- `000053_cumulative_candidate_classifier`（M53）：只读的累计候选分类器，是可独立测试
  的前置件，**不是累计资金命令的激活**。
- `000054_v3_funding_evidence_foundation`（M54）：V3 discovery-provenance 基础，
  **无 matcher 写能力**；up 时若已存在 `match_contract_version=2` allocation 直接
  `55000` 拒绝。**这一条就是 `RELEASE_SCHEMA_MAX=54` 的天花板本体。**

**对应包。** `internal/cumulativefundingv2`（自述为「dark Schema56 cumulative funding
candidate」的 transport-neutral 结果/证明 ABI，**刻意没有数据库 adapter 或 runtime
scheduler**）、`v3funding`、`schema56eligibility`、`schema56projection`、
`fundingcompatgate`（deny-only 的 Schema54 V3-discovery/V1-money 边界 gate）、
`paymentmodel`（`ApplyCompleteSet` 纯函数算术 oracle）。`cmd/schema54-evidence-candidate`、
`cmd/schema54-money-compatibility-candidate`。

**是否生产阻断。** 是，但方式特殊：这些迁移**在**天花板内（至 54），却全部
capability-disabled——即在生产天花板上，唯一的资金 writer 仍是 V28 exact-only matcher，
**累计/超付 containment writer 尚未激活**。因此 SQL088 缺口在天花板 54 上并未被修复
（详见 §10 结论 3）。`fundingcompatgate` 是 deny-only，正是为此故意 fail-closed。

## 8. schema 55：V28 outbox binding repair（迁移 000055，candidate）

**加了什么。** 迁移 `000055_v28_outbox_binding_repair`。V35（000035）给不可变 V28
transition outbox payload 增加了 `funding_outcome`，但 V28 的 deferred invoice 断言
仍按旧 payload 形状比较。本迁移只修补该断言的期望 payload，并用精确形状 + catalog
守卫让任何非预期的 Schema54 漂移在替换定义提交前 fail-closed；替换前用锁排空写者、
保留普通读可用性。

**是否生产阻断。** 是。55 > 54，candidate。h1 现状审计明确：「隔离的 Schema55
outbox-binding repair 存在，但生产天花板仍是 Schema54」。

## 9. schema 56 / 57：finality authority 与 exact-paid 运行时切换（迁移 000056–000057，candidate，H1 OPEN）

**schema 56（`000056_finality_authority_foundation`）。** 开头即声明「Schema56 只安装
authority foundation；这些 purpose-specific 身份刻意 NOLOGIN 且此处不接收任何 runtime
capability」。对应包 `internal/finalityauthoritysql` 与庞大的
`internal/finalityanchorwitness*`（v2/v3）家族。

> **重要不一致（见 §10 结论 1）。** ADR-011 标题与正文把「Schema56」定义为
> **confirmed-only 累计资金 writer**、把「Schema57」定义为累计 Matcher + M29 V2
> reconciler 的 **grant cutover**。但实际落地的迁移 `000056` 是 **finality authority
> foundation**，`000057` 是 **V28 exact-paid runtime cutover**。同一个「schema 56/57」
> 编号在设计文档与实际迁移里指向不同内容；8 月主线实际转向了 H1 finality-authority /
> exact-paid 写入链，而非 ADR-011 计划的累计资金激活。

**schema 57（`000057_v28_exact_paid_runtime_cutover`）。** V28 exact-paid 运行时切换；
preflight 拒绝未预配的 admission/fence principal 或被合并的连接池。对应包
`internal/finalityanchorwitnessworkflowauthorityexactpaidpgv1`（自述为「V28 exact-paid
facade 唯一的 PostgreSQL 调用路径」）、`finalityanchorwitnessconsumptionassemblyexactpaidpgv1`、
`finalityanchorwitnesscoordinatorpgv1`；`cmd/finality-exact-paid-coordinator`。

**H1 现状（2026-08-25 chain closure 文档）。** A34–A46 已组成**一条经复核、test-only
的 Workflow 调用链**（closed candidate boundary），但状态块把生产侧全部标 `UNASSIGNED /
ABSENT`：

```text
EXACT_PAID_SQL_SOURCE        = UNASSIGNED
MIGRATION_SOURCE_APPROVAL    = UNASSIGNED
RUNTIME_ROLE_IDENTITIES      = UNASSIGNED
COORDINATOR_EXECUTABLE       = UNASSIGNED
H1_AUTHORITATIVE_CONSUMPTION_JOIN = ABSENT
H1_PRODUCTION_WORKFLOW_AUTHORITY  = ABSENT
H1_STATUS = OPEN     RELEASE_SCHEMA_MAX = 54
```

文档自己写明：candidate 闭合**不**分配受保护 Invoice/effect-envelope carrier、
owner-derived producer、locked-facts loader、SQL source、Schema57 迁移、生产
owner/runtime 角色、grant、coordinator 或投递接线，也不抬高 release ceiling，并要求
**「Candidate success 绝不能被报告为 production Workflow authority 或 H1 closure」**。

**相关风险。** R-49（证据态 down 时 Go runner 在跨越 V28 前只读预检
Allocation/Transaction/History/Outbox，证据存在则保持 `28:clean`，SQL `55000` 守卫
继续关闭绕过 runner 的竞态）——这是 schema56 up 业务数据拒绝与迁移 driver 锁配合的
上线前提。

**是否生产阻断。** 是。56/57 > 54，candidate；H1 `OPEN`。

---

## 10. 最重要的三个结论（文档 vs 代码 / 易被误读为「已生产就绪」）

1. **「schema 56」在设计文档与实际迁移里是两个东西；累计资金 writer 至今 dark。**
   ADR-011（`11-schema56-...`，2026-08-03）把 schema 56 定义为 confirmed-only 累计
   资金 writer、schema 57 为其 grant cutover。但实际迁移 `000056` 是 finality authority
   foundation、`000057` 是 V28 exact-paid runtime cutover。累计/超付 containment 的
   money writer 从未被授予 runtime capability——它停在 M52/M53/M54（迁移 052–054）的
   capability-disabled 基础，`internal/cumulativefundingv2` 本身自述为「dark …
   deliberately has no database adapter or runtime scheduler」。**只读 ADR-011 会误以为
   超付 containment 已随 schema56 落地；实际它仍未激活，8 月主线转到了 finality
   authority / exact-paid 线。**

2. **README 的 V28→V36 段落语气易被读成「已生产就绪」，但真实 `PAID` 结算被双重
   阻断。** README 第 415–420 行的「V28 已有 / V29 已有 / V30 已实现 / V34 已实现 /
   V35–V36 已实现」是**能力已编写**，不是**已投产**。`RELEASE_SCHEMA_MAX=54`、
   `H1_STATUS=OPEN`，且独立 finality attestor / discovery collector 尚未真正运行。
   即使 ≤ 54 的迁移都能上生产库，也不能收款——**「schema ≤ 54 可迁移」≠「money path
   live」**。README 收尾段其实已写「当前代码不得用于真实收款或自动发货」，但那句与
   前文「已实现」的距离容易被忽略。

3. **「exact-paid candidate chain closure」的 “closed” 极易被误读为「H1 已闭合」。**
   2026-08-25 文档标题含 “closure/closed”，但全篇是 test-only：SQL source、migration
   approval、runtime role identities、coordinator executable 全 `UNASSIGNED`，
   authoritative consumption join `ABSENT`，`H1_STATUS=OPEN`。文档明令 candidate 成功
   不得被报告为生产 workflow authority 或 H1 闭合。**「候选调用链闭合」只是把 A34–A46
   的 test-only 形状定死，与「H1 闭合 / 可放行」相差整整一层生产授权。**

> 附带的具体 fail-closed 事实（h1 现状审计 §Runtime observations）：生产 V3 discovery
> promoter 产生 `discovery_contract_version = 3` 的交易，而现行 matcher 的 finality /
> exact-match 函数只选 version 2，且 Schema54 刻意不含授权的 V3 funding mutator——
> 这正是 `fundingcompatgate` deny-only 的原因，也是当前 money path「fail-closed 而非
> 生产就绪」的直接证据。

---

## 11. 与生产的距离（仍未闭合的生产门槛）

以下门槛必须闭合，才能把 money path 从 candidate 推向生产；未闭合前，schema 天花板
维持 54，H1 维持 `OPEN`。

1. **H1 finality authority 闭合（P0，最高优先）。** 需要：外部独立签名的 admission
   receipt + 把选定 finality 证据集精确绑定到当前未撤销 receipt（两个字符串解析到同
   一现实后端只能算一票）；decision / settlement / outbound claim/send / 各撤销路径
   共享一个 trust-generation fence；结算断言派生并锁定每个 exact principal 并要求其
   trust 状态；对历史已满足 decision / confirmed allocation / paid invoice 的
   provenance 分类（provable / ambiguous / unprovable / revoked-stale / escaped）。

2. **TRON-015B 独立 collector 隔离。** 每个 Provider Group / Trust Domain 使用独立
   进程、独立 LOGIN/capability、独立 Secret/network/deployment 故障域（或等价的隔离
   签名身份 + 独立 verifier 验签）；完成凭据/签名密钥轮换与撤销、按 Source 异常监控、
   单域攻陷故障注入与「quorum 不可被单一 collector 满足」的安全测试。当前 finality
   attestor A/B Compose profile 仍默认关闭、无真实 Provider Group / 身份 / DSN / 宿主机
   出口规则；一个 Watcher 读 A/B 不是两个独立 collector 执行域。

3. **schema 55 / 56 / 57 激活（需独立审批的 grant cutover）。** 必须在数据库、Go、
   restore/DR、webhook/ACK、并发验收全部通过后，静默所有 money runtime、撤销 V1
   Matcher/M29 V1 的 EXECUTE、只授予一个累计 Matcher + 一个 M29 V2 reconciler
   capability，并**先**部署兼容的 Go caller 再放流量；capability 创建与生产 grant
   不得在同一迁移，绝不允许出现两个独立 Invoice money writer 并存的时段。**累计资金
   writer（超付/多笔 containment）在激活前，天花板 54 上的 SQL088 缺口不被修复。**

4. **exact-paid 生产授权装配。** `EXACT_PAID_SQL_SOURCE` / `MIGRATION_SOURCE_APPROVAL`
   / `RUNTIME_ROLE_IDENTITIES` / `COORDINATOR_EXECUTABLE` 全部从 `UNASSIGNED` 落到
   具体、经审批的实体，`H1_AUTHORITATIVE_CONSUMPTION_JOIN` 从 `ABSENT` 变为存在。

5. **Rate collector 故障域隔离（R-015）。** `COINBASE_EXCHANGE` / `KRAKEN_SPOT` /
   `MANUAL_FIXED` 当前共用一个 `cmd/rate-ingestor` 进程与一个
   `w2cpay_rate_ingestor_login`/capability；独立 `trust_domain` 只证明上游经济来源
   独立，不隔离 collector 进程/凭据被攻陷的风险。生产前须选定并验证进程/身份/网络
   隔离或签名 attestation + 独立 verifier 之一。

6. **Admin 前端与商户面（全新工作）。** `ADM-001`–`ADM-008`（登录/TOTP、布局与权限
   路由、Merchant/Store/域名/IP/品牌、API Key 一次显示、Webhook Endpoint 列表与验证
   状态、用户/角色、Audit 查询）尚未开始；Checkout 公共查询/状态页与 Merchant 查询/
   list/cursor API 亦未完成。

7. **DR / 演练与生产参数。** restore-candidate / dr-drill / provider-failure-drill /
   release-evidence 工具已存在，但生产环境的备份恢复演练、密钥轮换演练、watcher
   断点恢复演练尚未完成（README §5 成功标准的最后一项）；README §6 的 P0 部署参数
   （生产域名/证书、两个独立 trust_domain 的 Provider group、KEK 保管方式、RPO/RTO、
   每 Pair 的边界/偏差/commit margin、税务/制裁/AML）仍须写入配置基线。

---

## 变更记录

| 版本 | 日期 | 说明 |
|---|---|---|
| 0.1.0 | 2026-09-01 | 首版：补充 README v28（迁移 000028）之后到 schema 57 的进展；覆盖 V29 / V30 / V34 / V35–36 / TRON 独立性与激活恢复治理 / M51 累计资金基础 / schema 55 / 56 / 57；标注生产天花板 54、H1 OPEN 与三处易被误读为「已生产就绪」的不一致。|
