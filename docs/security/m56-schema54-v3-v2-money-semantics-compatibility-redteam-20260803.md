# M56：Schema 54 V3 发现事实与 V1 资金路径兼容性独立红队审计

- 审计日期：2026-08-03
- 审计基线：仓库当前 Schema 54 字节；未假定任何尚未提交的 `000055`
- 审计范围：M38/M44 V3 权威发现、M25 最终性、M28 V1 exact matcher、M29 V1 paid reconciliation、M34 履约 hold、M45 撤销影响隔离、M52/M53/M54 累计资金基础及当前 Go/Compose 生产接线
- 审计性质：只读资金语义兼容审计；本文不是 migration、grant、运行时或上线批准
- 最终裁决：**REJECT / P0 RELEASE BLOCKED**
- 当前 G2 状态：`REJECT / BLOCKED / MIGRATION_PATH_PRESENT / PRODUCTION_RELEASE_UNAPPROVED / NOT_PRODUCTION_READY`

> **G1 动态补遗（2026-08-03）：** fresh Schema54 的真实 V2 exact 路径在到达本文分析的 mixed V2/V3 paid 状态之前，已经被一个更早的 P0 阻断。M35 只给 `record_v28_exact_transition_facts_v1` 的 outbox payload 增加了 `funding_outcome`，没有同步更新 M28 `assert_v28_invoice_funding_v1` 的 expected payload；matcher 返回 `scanned=1, matched=1, skipped=0` 后，deferred constraint 以 SQLSTATE `23514` 拒绝整个资金子事务。本文关于 V2+V3 隐藏超付的分析仍是必须修复并动态验证的潜在兼容风险，但不能再表述为 clean Schema54 当前可提交的运行结果。动态证据见 [M56-G1 blocker](./m56-g1-schema54-v2-exact-outbox-binding-blocker-20260803.md)。

## 1. 执行结论

当前系统已经能够把 M38 V3 双来源聚合提升为 `chain.blockchain_transactions.discovery_contract_version=3` 的权威链上发现事实，并保存不可变 provenance、canonical evidence digest 与 activation attestation。但是，当前实际运行的资金路径仍然是：

1. `chain.process_pending_finality_for_matcher_v1(integer)`：只选择 discovery V2；
2. `payments.process_finalized_tron_exact_matches_v1(integer)`：只选择 discovery V2，只允许一笔全额 exact allocation；
3. `payments.process_paid_reconciliation_v1(integer)`：只理解 `match_contract_version=1 + EXACT_AMOUNT`，其“额外到账”扫描也只选择 discovery V2；
4. M34/M45 只能沿已经生成的 invoice/allocation/event 关系实施履约 hold 或 containment。

所以，M38 V3 的“权威”只到达链交易层，并没有到达 invoice funding aggregate：

- **纯 V3 到账会失败关闭，不会被错误自动置为 PAID，但会成为已真实到账却未识别的资金，订单可能继续 PENDING/EXPIRED。**
- **若先修复当前 V2 deferred outbox binding blocker，而不同时修复 V3 资金聚合，V2 exact 与另一笔 V3 到账共同存在时，M28 将只看 V2 单笔，M29 也看不到 V3 额外到账；这会使 `received_crypto_amount`、`funding_outcome` 和商户履约信号低估真实累计到账。** 这是修复顺序必须覆盖的潜在资金真实性与履约边界风险，当前 G1 尚未诚实到达该状态。
- M52/M54 只准备了 `match_contract_version=2` 与 V3 allocation evidence 的结构约束；M52 mutation function 永久抛出 SQLSTATE `55000`。M53 classifier 仍明确排除非 discovery V2。Go `v3funding` 与 `paymentmodel` 是纯只读 oracle，没有生产调用链。
- 全量 `production-release-gate.sh` 当前能够阻断已知 V3/V2 组合；但受支持的 `start-production-discovery.sh` 并未调用该兼容检查，只设置 `W2CPAY_DISCOVERY_PRODUCTION_GATE=INDEPENDENCE_REVIEWED` 后启动 V3 promoter。因而阻断不是数据库不变量，也不是所有生产入口共同不变量。

本审计**不批准创建、合并、授权或启用 `000055`**。任何 journal/dispatcher 状态也**不得**被解释为 payment truth。

## 2. 事实层、资金层与履约层必须分开

```mermaid
flowchart LR
    A["V3 collectors A/B"] --> B["V3 observations + manifests"]
    B --> C["V3 aggregation"]
    C --> D["M38 promotion"]
    D --> E["blockchain_transactions V3\nOBSERVED / PENDING / UNMATCHED"]
    D --> F["immutable provenance\ncanonical digest + activation"]

    E -. "当前生产 finality scheduler 只取 V2" .-> G["M25 finality decision"]
    G -. "M28 matcher 只取 V2" .-> H["payment_allocations"]
    H -. "M29 只认 V1 exact" .-> I["invoice funding aggregate"]
    I --> J["payment.paid outbox/webhook"]
    J --> K["M34 fulfillment hold/ACK"]

    E --> L["M52/M54 V2/V3 cumulative schema"]
    L --> M["disabled mutator: SQLSTATE 55000"]
```

三个边界的含义如下：

| 边界 | 可以证明什么 | 不能证明什么 |
|---|---|---|
| V3 promotion + provenance | 某个 TRON event 已由规定的两路 discovery evidence 聚合、提升，并与 activation 证据绑定 | 该 event 已满足最终性；该 event 属于哪张 invoice；invoice 已足额 |
| finality decision | 某个 chain transaction 在当前最终性策略下达到 `SATISFIED/CONFIRMED`，或进入冲突 | 该交易已被分配给 invoice；多笔累计结果为 exact；可以履约 |
| allocation + invoice aggregate | 在同一线性化事务中，符合证据、时间窗、地址、币种与金额规则的交易已被纳入 invoice 累计 | Webhook 已被商户处理；商品已经或应该无条件交付 |
| fulfillment hold/ACK | 商户对指定 paid delivery 的处理结果进行了幂等确认，或系统已将履约置于人工审查 | 链事实不会在稍后发生矛盾；外部已完成的不可逆动作能够被数据库撤销 |

`infra` journal 的 `PENDING/LEASED/RESOLVING/COMPLETED/TERMINAL` 仅表示命令调度与恢复状态。它不能替代 chain finality、allocation、invoice aggregate、paid event 或 fulfillment hold 中任一事实。

## 3. 版本兼容总表

| 组件 | 输入/输出版本 | 当前生产行为 | V3 兼容结论 |
|---|---|---|---|
| M38 `commit_tron_discovery_promotion_v1` | 输出 `discovery_contract_version=3` | 新交易写为 `SUCCESS/OBSERVED/PENDING/UNMATCHED`，保存 canonical evidence | 是，仅到 chain discovery 层 |
| M44 activation provenance | V3 promotion/provenance | live commit 绑定 `activation_attestation_id` 且 attribution=`EXACT`；历史候选保持 `AMBIGUOUS` | 是，且禁止捏造历史 exact attribution |
| M25 finality evaluator | 通用 transaction/finality probes | SQL 能把满足的交易改成 `SATISFIED/CONFIRMED`，冲突改为 `CONFLICT/CONFIRMING` | 数据库函数可处理；当前 matcher 调度器不选 V3 |
| M28 pending finality scheduler | `discovery_contract_version=2` | 只为 V2 pending transaction 调 evaluator | **否** |
| M28 exact matcher | discovery V2 → match contract V1 | 单笔、exact、全额 allocation，直接推动 DETECTED→CONFIRMING→PAID | **否** |
| M29 paid reconciliation V1 | match contract V1 + `EXACT_AMOUNT` | late contradiction、V27 reorg/conflict、额外 exact V2；必要时 PAID→MANUAL_REVIEW | **否** |
| M34 fulfillment boundary | invoice PAID + `payment.paid` delivery | 创建一张 hold；ACK 是商户处理确认，不是 payment truth | 间接；V3 未进入 invoice 就不可见 |
| M45 activation containment | V3 provenance → allocation → invoice | 仅 `EXACT` attribution 且已有 allocation 才能建立受影响 invoice | 部分；未 allocation 的 V3 无 invoice containment 连接 |
| M52 cumulative foundation | match contract V2 | 表约束、字段、索引存在；mutation function 固定 `55000` | **无可执行资金写路径** |
| M53 candidate classifier | discovery V2 only | read-only；明确不授权 allocation | **否** |
| M54 V3 allocation evidence | match contract V2 + evidence contract V3 | 只约束未来 allocation 必须绑定 provenance/aggregation/promotion/activation | 结构兼容，不是运行时实现 |
| Go `internal/v3funding` | locked snapshot → classification | pure read-only oracle；只接受 `IN_WINDOW` | 未接线、无持久化 |
| Go `internal/paymentmodel` | aggregate reference model | pure oracle；无持久化、无副作用 | 未接线 |
| Go M55 candidate packages | future journal/reconciler/gate | `m55startupgate` 明示 intentionally unwired；仓库无 migration 000055 | 不存在生产能力 |

## 4. V3 字段传播矩阵

图例：`使用` 表示该组件以该字段作为资金决策条件；`保存` 表示只保留事实；`拒绝` 表示上游版本过滤使记录无法进入；`间接` 表示必须先有 allocation/invoice 关系。

| 字段/事实 | M38/M44 | M25 finality | M28 matcher V1 | M29 recon V1 | M34 | M45 | M52/M54 |
|---|---|---|---|---|---|---|---|
| `network`, `chain_asset_id`, official token contract | 验证并保存 | transaction 关联 | 有通用校验，但 V3 先被版本过滤 | 只沿 V1 allocation | 间接 | 间接 | future evidence 可引用 |
| `to_address(_canonical)` | 验证 active wallet target snapshot 后保存 | 不负责 invoice match | 仅 V2 按地址找 invoice | 只沿 V1 allocation/竞争 V2 | 间接 | 间接 | future command 尚不存在 |
| `amount_atomic` / decimal amount | 精确保存 | 不做 invoice aggregate | 仅一笔等于 expected amount | 要求 V1 exact 单笔自洽 | 使用 invoice snapshot | 间接 | 有累计字段，但无写命令 |
| `block_number/hash/timestamp` | 保存并验证 window/block manifest | finality evidence 使用 | V2 时间窗与 block 范围匹配 | V1 finding 使用 | 不直接使用 | assessment 按 block scope | future evidence view 可见 |
| `transaction_status=SUCCESS` | promotion 必须成功 | 输入条件 | V2 条件 | V1 settlement 条件 | 间接 | 间接 | future command 必须重验 |
| `confirmation_status` | 初始 `OBSERVED` | 可更新为 `CONFIRMING/CONFIRMED` | 只选择 V2 `CONFIRMED` | 只验证 V1 allocated transaction | 间接 | 间接 | 仅 schema，无 command |
| `finality_status` / decision id | 初始 `PENDING` | 可更新 `SATISFIED/CONFLICT` | 只选择 V2 `SATISFIED` | 只沿 V1 allocation 检查 contradiction | 间接 | 间接 | future command 必须重验 |
| `match_status` | 初始 `UNMATCHED` | 不分配 | 仅 V2 可改 `ALLOCATED` | 只沿 V1 allocation | 间接 | 间接 | 无 V3 writer |
| provider group/provider/endpoint id + config versions | V3 保存 source identity | finality不是这些字段的替代 | V3 被拒绝；字段不传播到 V1 allocation | 不理解 | 不理解 | 通过 provenance 间接 | future allocation V3 topology 可校验 |
| `discovery_event_fingerprint_sha256` | 保存 | 不建立 invoice identity | V3 被拒绝 | 不理解 V3 | 不理解 | provenance 间接 | future command 尚不存在 |
| `raw_response_digest_sha256` | V3 必须为 NULL | 无关 | V2 path 期望自己的 discovery graph | 不理解 V3 | 无关 | 无关 | 明确区分 evidence version |
| `canonical_evidence_digest_sha256` | V3 必须 32 bytes，promotion/provenance 一致 | 不自动成为 finality | V3 被拒绝 | 不理解 V3 | 无关 | impact snapshot 保存 | future V3 allocation 需 provenance 绑定 |
| aggregation + source A/B observation ids | immutable provenance | 不替代 finality | V3 被拒绝 | 不理解 | 无关 | 扫描 impact transaction | M54 要求 future allocation 引用 |
| `activation_attestation_id` | live exact 绑定 | 不代表 finality | V3 被拒绝 | 不理解 | 无关 | exact attribution 可 action | M54 future allocation 必填 |
| `activation_attribution` | `EXACT` 或历史 `AMBIGUOUS` | 无关 | V3 被拒绝 | 不理解 | 无关 | 仅 EXACT 建 invoice impact；AMBIGUOUS 只计数 | future V3 funding 不得把 ambiguous 当 exact |
| `match_contract_version=2` + `CUMULATIVE_ATOMIC` | 不创建 | 不创建 | V1 不创建 | V1 不读取 | 间接 | 若未来有 allocation 才可连接 | 字段/约束存在，mutator 禁用 |
| allocation V3 provenance/aggregation/promotion/activation FKs | 不创建 | 不创建 | 全部忽略 | 全部忽略 | 间接 | 沿 allocation 连接 | M54 只强制未来行自洽 |
| `allocation_sequence`, eligibility, cumulative/idempotency digest | 不创建 | 不创建 | 不理解 | 不理解 | 不理解 | 不理解 | schema 已有，M53 只读，M52 writer 禁用 |

关键语义：M54 的外键和 CHECK 只能保证“如果未来有人插入 V3 allocation，则引用关系必须完整”；它不能证明当前存在任何能够安全创建该行的事务。

## 5. 状态与金额场景矩阵

| 场景 | 链上真实累计 | 当前 M38/M25 可能状态 | 当前 M28/M29 结果 | 当前 invoice/履约表现 | 裁决 |
|---|---:|---|---|---|---|
| 一笔 V3，窗口内，金额 exact | expected | `V3 + UNMATCHED`；即使人工/测试调用 evaluator 可到 `CONFIRMED/SATISFIED` | matcher 仍不选择 | PENDING，随后可能 EXPIRED；无 paid event/hold | 真实资金未识别，P0 可用性/账实风险 |
| 一笔 V3，少付 | `< expected` | V3 transaction 可保存 | 无 allocation | 不会进入 PARTIAL | 资金与状态不一致 |
| 两笔 V3，合计 exact | expected | 两笔 V3 transaction 可保存 | 无累计 matcher | 不会 PARTIAL→PAID | 分次支付完全不可用 |
| 多笔 V3，合计 overpaid | `> expected` | 交易均可保存 | 无累计 matcher | 不会 OVERPAID/MANUAL_REVIEW | 超付不可见 |
| V3 late/post-paid/post-cancelled | 任意 | chain fact 可保存 | M53/M52 eligibility 只是 schema/分类基础，无 command | invoice 不形成可靠 review/containment | 风险分类未执行 |
| 一笔 V2 exact | expected | V2 finality scheduler 可处理 | M28 V1 单笔 allocation，PAID；M29 V1 可复核 | paid event + hold 可生成 | 当前旧路径的设计范围 |
| V2 exact + 另一笔 V2 exact | `2 * expected` | 两笔 V2 final | M28 competing check 阻断或 M29 additional exact finding | 应进入 review | 旧路径覆盖的有限冲突 |
| V2 exact + 另一笔 V3 exact | `2 * expected` | V2/V3 均是真实链事实 | M28/M29 的 competing query 都只看 V2；只记录 V2 allocation | invoice 显示 EXACT/PAID，received 仅一笔；paid webhook/ACK 可继续 | **P0：隐藏 V3 超付并允许履约信号逃逸** |
| V2 exact + V3 任意正金额 | `> expected` | 同上 | V3 不参与累计，也不一定符合“additional exact”形态 | received/funding outcome 低估 | **P0：累计资金真实性错误** |
| V2 PAID 后 V2 finality contradiction/V27 conflict | 原 paid 证据被挑战 | M29 V1 能创建 finding/case | invoice PAID→MANUAL_REVIEW；未发布 paid outbox 被杀死 | M34 hold 同步 review；已外发动作不可逆 | 旧路径有事后 containment |
| 未来 V3 match-contract-2 PAID 后 finality/reorg/activation revocation | 证据被挑战 | schema 能表达部分证据 | 当前 M29 V1 不扫描 contract 2 | paid 信号可能不被现有 reconciler 收回 | 未来 activation 前的 P0 前置缺口 |
| V3 activation 被撤销但交易尚未 allocation | 发现证据被撤销/质疑 | M45 能列 transaction | impact invoice 查询必须 join allocation，因此 invoice_count=0 | 无 invoice hold/paid fence | P1 containment 盲区；不得伪造 allocation 修补 |
| 同一 V3 txid/event 重放 | 不增加真实金额 | `(network,txid,event_index)` 与 provenance PK 去重 | 仍无 invoice match | 不重复 allocation，但资金仍未识别 | 结构去重有效，不等于支付完成 |

### 5.1 最危险的混合版本时序

1. 地址 `A` 在 invoice 有效期内收到 V2 exact transfer `T1`。
2. 同一地址和窗口内还收到另一笔权威 V3 transfer `T2`。
3. M28 候选和 competing 检查带有 `discovery_contract_version=2`，因此只看到 `T1`。
4. M28 创建一条 `match_contract_version=1 / EXACT_AMOUNT` allocation，把 invoice 的 confirmed/received 金额都写成 `T1.amount`，并发送 `payment.paid`。
5. M29 的 paid invoice 基线只接受 V1 exact allocation，额外到账查询也只看 discovery V2，因此 `T2` 不是 finding。
6. M34 创建 hold；商户可对 paid delivery ACK，外部履约可能发生。
7. 系统保留了 `T2` 的链事实，却对 invoice 和 webhook 声称累计到账仅为 exact，而真实总额已经 overpaid。

这不是“仅少展示一条交易”。它破坏了 `invoice.received_crypto_amount == 所有有效 confirmed allocations 的和`、`funding_outcome` 与真实资金集合的一致性，并把错误的资金摘要跨越 webhook/履约边界传播出去。

## 6. 最终性接线审计

M25 evaluator 本身具有两类关键结果：

- provider/attestation 发生冲突时，decision 转为 `CONFLICT`，transaction 转为 `finality_status=CONFLICT`、`confirmation_status=CONFIRMING`；
- 条件满足时，decision 转为 `SATISFIED`，transaction 转为 `finality_status=SATISFIED`、`confirmation_status=CONFIRMED` 并绑定 decision。

但是当前生产最终性 attestor capability 只负责 claim/ingest/complete probe；provisioning 明确不授 evaluator EXECUTE。当前唯一随 matcher 周期调用 evaluator 的 `process_pending_finality_for_matcher_v1` 又只选择 discovery V2。因此：

- SQL070/SQL071 能通过显式 evaluator 调用构造 authoritative V3 finality fixture，证明数据库能力；
- 它们随后都断言 V3 allocation 数量为零，证明 finality 仍未跨越 funding boundary；
- 生产常规周期不能用这些测试 fixture 推断“V3 会自动 final”。

本审计没有重新批准 finality provider independence。即使独立 attestation 设计完全可信，当前 V3 scheduler/matcher 断层仍独立成立。

## 7. 锁、隔离级别与线性化矩阵

| 路径 | 当前主要锁序 | 隔离/线性化特征 | 与未来 V3 累计写路径的关系 |
|---|---|---|---|
| M38 promotion | promotion `FOR UPDATE` → aggregation `FOR SHARE` → asset `FOR UPDATE` → prior promotion `FOR SHARE` → existing transaction `FOR UPDATE` | promotion 内验证 manifest、events、wallet target、canonical evidence 后插入 transaction/provenance | 只线性化 discovery promotion，不线性化 invoice aggregate |
| M25 finality evaluator | transaction `FOR UPDATE` → policy/decision/provider config locks | finality monotonic assertions；不会创建 allocation | future funding 必须在自己的事务中重新读取最终性，不能信陈旧 snapshot |
| M28 V1 matcher | transaction first；address/amount advisory lock + conflict advisory lock → asset/policy/decision/config/batch share → wallet/intent/invoice/reservation update | `READ COMMITTED`；单笔 exact；post-lock recheck；一 reservation 一 allocation | 与 M55 design 的 asset-before-transaction、SERIALIZABLE 累计 owner 不是同一锁契约，不能在同一 invoice 上并行写钱 |
| M29 V1 reconciler | scan singleton `FOR UPDATE` → invoice `FOR UPDATE SKIP LOCKED` → V1 allocation/settlement evidence → review/outbox locks | `READ COMMITTED`；只复核 V1 exact | 不能为 match-contract-2 提供事后安全网 |
| M34 ACK | merchant/store/key share → hold `FOR UPDATE` | ACK 幂等；可在 delivery `PROCESSING` 或 `DELIVERED` 时确认 | 要求 paid event 本身已经由正确 aggregate 产生 |
| M45 assessment/approval | attestation advisory/assessment update → delivery attempts/delivery/outbox/hold updates | 已有 allocation 才能建立 invoice impact；已 ACK 外部动作只能记录风险 | future V3 activation revocation 必须有不依赖“已错误 allocation”的 quarantine 入口 |
| M52 V2 cumulative | 无生产 mutation，函数固定 `55000` | 无资金写线性化点 | 不能据 schema 推断任何并发安全性 |
| M55 lock design 文档 | asset → transaction；SERIALIZABLE；完整 V3 topology 和 allocation sum recheck | 只是候选合同，不是当前代码/SQL | 正式实现前必须证明不与 M28 transaction-first writer 共存 |

最低锁不变量：同一 invoice/asset 的资金 writer 必须只有一个；在一个 SERIALIZABLE 事务内重新读取 chain asset、所有候选 transaction、V3 provenance/activation/finality、invoice/reservation、已有 allocations 及累计和，再原子写 allocation、invoice history/outbox。不得先由一个事务声明 PAID，再由另一个异步任务“补算”累计金额。

## 8. 生产调用链与可达性

| 进程/入口 | 实际调用 | 结论 |
|---|---|---|
| `cmd/matcher` | `process.RunMatcherProcess` → `paymentmatcherpg.NewRepository` → M28 pending-finality V1 + exact matcher V1 | 硬编码旧路径；无 V3 funding |
| `cmd/reconciler` | `process.RunReconcilerProcess` → `paymentreconcilerpg.NewRepository` → `payments.process_paid_reconciliation_v1` | 硬编码 M29 V1 |
| Compose default matcher/reconciler | 常驻服务，周期健康基于 DB/cycle | 处理零个 V3 仍可能显示健康 |
| Compose production-discovery profile | collector A/B + aggregator + promoter | 能生成 V3 transaction/provenance |
| full `production-release-gate.sh` | 调 `verify-payment-matcher-compatibility.sh`，当前字节会报 `DISCOVERY_V3_MATCHER_V2_INCOMPATIBLE` | 当前完整 release path 会失败关闭，这是有效但局部的保护 |
| `verify-payment-matcher-compatibility.sh` | 对两个 function body 做 `LIKE` 字符串检查 | 未检查 V3 finality scheduler、M29、M34/M45、M52 mutator/ACL、实际行为；可被无效字符串误导 |
| `start-production-discovery.sh` | 运行 discovery readiness/activation/recovery 后直接导出 `INDEPENDENCE_REVIEWED` 并启动 profile | **没有调用 matcher compatibility gate；是当前可达旁路** |
| `start-discovery-role.sh` | 只验证 env token 等 discovery 条件 | 不验证 funding/reconciliation capability |
| `internal/m55startupgate` | 明示 intentionally unwired；构造 future journal/reconciler/epoch promoter repository | 不是当前生产启动门，也不包含 cumulative funding matcher |
| `internal/paymentreconcilerv2pg` | future `payments.process_paid_reconciliation_v2` adapter | 只为未来 M29 V2；数据库 function 目前不存在；不是 funding matcher |
| `internal/paymentreconcilerjournalpg` | future durable caller journal | 调度/恢复状态，不是 payment truth |
| `internal/v3funding`, `internal/paymentmodel` | 无生产 import/caller | oracle，不是运行时 |

仓库当前没有 `migrations/000055*`，也没有 production command/Compose service 调用上述 M55/V3 funding candidate。不能把“Go package 能编译”写成“生产资金能力已上线”。

## 9. 安全发现

### P0-1：V3 discovery 可达，但 V3 finality/funding 不可达

**证据**

- M38 固定生成 discovery V3 transaction；
- M28 两个生产周期函数都固定过滤 discovery V2；
- `start-production-discovery.sh` 不调用现有 compatibility gate；
- matcher health 没有 authoritative V3 backlog 或 version compatibility 指标。

**影响**

真实到账长期 `UNMATCHED`，invoice 可能过期，客服/财务账实不符。系统对错误 PAID 是失败关闭，但对“客户已经付钱”的业务承诺不是安全完成。若运营人员基于链浏览器人工补单，会进一步增加绕过链证据合同的压力。

**裁决**：所有能够启动 V3 promoter 的生产入口必须保持阻断，直到 V3 finality scheduler、资金 writer 和 V2 reconciliation 同时成为一个被验证的生产合同。

### P0-2：混合 V2/V3 到账可绕过额外资金发现并跨越履约边界

**证据**

- M28 主候选与 competing finalized exact transfer 都过滤 discovery V2；
- M29 baseline 只认 V1 exact allocation，additional exact transfer 也过滤 discovery V2；
- M34 只依据 invoice PAID/paid delivery 建 hold，不重新计算链上累计；
- M45 只沿 allocation 找受影响 invoice。

**影响**

V2 单笔 exact 可使 invoice PAID，而同窗 V3 资金被忽略；received amount 与 funding outcome 被低估，overpayment/review 不触发，paid webhook 可被 ACK 并驱动外部履约。链表中虽然保存了真实交易，但 invoice/webhook 的资金摘要并不真实。

**裁决**：V3 promoter 与 V1 money writer 不能在缺少全版本竞争/累计规则的生产环境共存。

### P1-1：兼容 gate 是局部 source-string 检查，不是可组合的运行时不变量

当前 gate 对已知字节有效，但：

- 只检查 M38 promotion body 和 M28 exact matcher body；
- 不检查 M28 finality scheduler 的 V2 filter；
- 不检查 M29 reconciliation contract；
- 不检查 M52 writer 是否仍 `55000`、function owner/ACL 或 production wiring；
- 不跑行为 fixture；在函数中加入无效 `discovery_contract_version = 3` 字符串就可能改变结论；
- 并非所有 V3 startup path 都调用它。

### P1-2：M45 对未 allocation 的已撤销 V3 事实没有 invoice containment 连接

M45 正确地拒绝把 `AMBIGUOUS` 历史 attribution 当 actionable，但它建立 impacted invoice 的唯一桥梁是 `payment_allocations`。因此未被当前 matcher 识别的 V3 交易在 activation 被撤销时只会出现在 transaction impact，invoice_count 为零。修复不能通过捏造 allocation 达成；应建立独立、保守的 address/time/asset candidate quarantine，并保持人工审查语义。

### P1-3：Schema/Go 基础容易造成“已实现”错觉

M52/M54 字段、约束、view，M53 read-only classifier，`v3funding`/`paymentmodel` oracle，以及 M55 journal/reconciler adapter 都不是资金 mutation owner。M52 函数主动 `55000`、M55 SQL 不存在、Go package 未接线，是刻意的安全阻断，不应被绕开或改写成上线声明。

### P1-4：未来 V3 funding 若先于 M29 V2 containment 激活，会制造新的 paid-after-reorg 风险

当前 M29 V1 的保护对象被写死为 match contract V1。未来一旦能够创建 contract-2/V3 allocation，finality contradiction、canonical reorg、activation/manifest revocation、配置漂移和额外到账必须在同一发布单元中获得 V2 reconciliation；否则新 PAID 事件没有等价的事后安全网。

### P1-5：当前 M28 与候选 V3 全局锁合同不兼容

M28 是 transaction-first、READ COMMITTED、单笔 writer；候选设计要求 asset-before-transaction、SERIALIZABLE、累计 allocation sum。允许两者同时对同一资金域写入，会引入锁序反转、重复归属或基于旧累计的 PAID。升级必须明确单 writer cutover，而不是把 V3 matcher 并排加到 Compose。

## 10. 最小可执行修复顺序

以下是修复依赖顺序，不是对 `000055` 的批准：

1. **立即保持 release BLOCKED。** 把相同的资金兼容拒绝置于每一个 V3 discovery/promoter 启动入口、matcher/reconciler startup 与 readiness；只要发现 V3 可写而 V3 funding/reconciliation 合同不完整，就 fail down。不要删除现有 full release gate。
2. **用 manifest + catalog + behavior gate 替换 `LIKE` 判断。** 至少验证 migration/schema digest、function identity/owner/ACL、M28 finality 与 matcher 版本、M29 contract、M52 mutator 状态、实际 process wiring；在数据库 fixture 中证明 V3 backlog 会令 readiness 失败。
3. **只在一次性、可丢弃的候选 overlay 中实现一个 V3 cumulative funding owner。** 必须 SERIALIZABLE、遵循统一全局锁序，在一个事务中重新验证 official asset、地址、完整 V3 provenance/aggregation/promotion/exact activation、finality、时间资格、invoice/reservation、已有 allocation 与累计和；为每笔真实转账建立不可丢失的 contract-2/V3 allocation。
4. **同时实现 M29 V2，而不是随后补做。** 覆盖 contract-2/V3 的 finality contradiction、canonical reorg、activation/manifest revocation、provider/config drift、额外 transfer；复用 M29 case/history/outbox 和 M34/M45 hold/fence，保留链交易与 allocation 事实，不通过删除证据“回滚付款”。
5. **集中派生 invoice 状态和副作用。** `received_crypto_amount` 必须等于全部有效 confirmed allocation 的精确和；PARTIAL 不发 paid；EXACT 且最终性满足才发一次 paid；OVERPAID、LATE、POST_PAID、POST_CANCELLED 进入明确 review/hold。禁止建立第二套影子 ledger。
6. **执行单 writer cutover。** V3 funding 启用时，旧 M28 writer 必须对同一 money domain 被撤权/停用；不能让 V1 与 V2 matcher 并发竞争。M29 V1 历史 reconciliation 可保留只读职责，但新 contract-2 必须由 V2 owner 处理。
7. **为 funded matcher 与 M29 V2 建立独立生产 runtime 和可证 readiness。** journal 只负责 durable dispatch/unknown-commit recovery；startup gate 只证明 capability identity；两者都不能替代 payment mutation 成功证据。
8. **完成 PG16 双会话/故障矩阵后再申请外部审查。** 冻结 manifest，验证 exact/partial/split/over/late/post-paid/post-cancelled、V2+V3 competition、duplicate、rollback、reorg、activation/manifest revocation、config change、unknown commit、outbox/ACK race、backup restore 和缺依赖 fail-down。
9. **只有外部独立审查通过后，才可另案提出 Schema 55 foundation。** migration、grant 和 activation 必须分离审批；本文不批准其中任何一步。

## 11. 必须通过的验收矩阵

| 测试 | 必须证明的结果 |
|---|---|
| 纯 V3 单笔 exact | 自动 finality + 一条 V3 allocation + invoice PAID + 一个 paid event；重复周期不产生第二次副作用 |
| 纯 V3 partial | 保存真实 allocation，invoice PARTIAL，不发 paid |
| V3 两笔累计 exact | 两条 allocation 均保留；累计 exact 后才 PAID |
| V3 cumulative overpaid | 全部交易保留，invoice OVERPAID/MANUAL_REVIEW，不能自动履约 |
| late/post-paid/post-cancelled | 不丢交易；资格分类稳定；进入 review/hold，不伪装为正常 exact |
| V2 exact + V3 任意额外到账 | 聚合包含两个版本的全部有效资金，或保守进入 review；绝不能输出只含 V2 的 exact paid 摘要 |
| V3 duplicate/replayed page | transaction/provenance/allocation 幂等，累计只计一次 |
| finality conflict/reorg before paid | 事务内拒绝 allocation/PAID |
| finality conflict/reorg after paid, before publish | 创建 finding/case，invoice/hold review，杀死未发布 paid outbox |
| conflict after delivery/ACK | 永久记录外部动作风险，禁止静默恢复 paid；需要人工处置 |
| activation/manifest revocation without allocation | V3 backlog 被 quarantine；不捏造 invoice allocation；不得继续宣称系统 healthy |
| two-session same invoice | 单一全局锁序，无 deadlock、double allocation、lost update 或 stale cumulative PAID |
| worker unknown commit/restart | 通过数据库 truth resolver 判定，不用 journal `COMPLETED` 猜测付款 |
| 任一受支持生产入口 | 缺 V3 funding/M29 V2 capability 时全部一致 fail down，无 discovery-only 旁路 |
| restore/rollback | schema/manifest/function/ACL 任一不匹配时 startup 拒绝，旧 paid 事实和审计证据不丢失 |

## 12. 不可妥协的资金不变量

1. V3 promotion 是 authoritative discovery evidence，但不是 invoice payment truth。
2. finality 是 allocation 的必要条件，不是充分条件。
3. 一笔真实、验证成功的 transfer 一旦进入资金候选集合，不能因为它是 partial、overpaid、late 或不同 discovery version 而被静默丢弃。
4. `received_crypto_amount` 必须由同一 canonical allocation set 精确派生，不得从某一笔 transaction 覆盖写入。
5. `PAID` 只允许由 exact confirmed aggregate 派生；`OVERPAID` 不是可自动履约的 `PAID` 同义词。
6. webhook/outbox/fulfillment hold 必须消费同一 invoice aggregate version，不能重新发明金额事实。
7. finality contradiction/reorg/activation revocation不删除历史交易和 allocation，而是追加 finding、状态历史和 containment。
8. 历史 `AMBIGUOUS` activation candidate 永远不能被后台任务自动提升为 `EXACT`。
9. 任一资金域同一时刻只能有一个 mutation owner；V1/V2 writer 不得并行。
10. journal、lease、dispatcher completion、健康心跳和 startup capability 都不是 payment truth。

## 13. 主要源码证据索引

- `migrations/000038_tron_discovery_safe_promotion.up.sql`：V3 transaction constraint、promotion validation/locks、V3 insert 与 provenance。
- `migrations/000044_activation_attestation_provenance.up.sql`：live exact activation binding 与 historical ambiguous candidates。
- `migrations/000025_tron_finality_pipeline.up.sql`：finality conflict/satisfied decision 与 transaction 状态变更。
- `migrations/000028_finalized_payment_matcher.up.sql`：V2-only pending-finality/exact matcher、single exact allocation、PAID transition。
- `migrations/000029_paid_payment_reconciliation.up.sql`：V1 exact-only baseline、V2-only additional transfer finding、PAID→MANUAL_REVIEW containment。
- `migrations/000034_fulfillment_ack_boundary.up.sql`：payment 与 fulfillment 分界、hold/ACK/manual-review synchronization。
- `migrations/000045_activation_retroactive_impact_containment.up.sql`：V3 activation impact，但 impacted invoice 依赖 allocation join。
- `migrations/000052_cumulative_funding_foundation.up.sql`：contract-2 schema 与永久禁用 mutation stub。
- `migrations/000053_cumulative_candidate_classifier.up.sql`：read-only classifier 且排除 discovery V3。
- `migrations/000054_v3_funding_evidence_foundation.up.sql`：future V3 allocation topology constraint/view，明确不启用 mutator。
- `internal/paymentmatcherpg/postgres.go`、`internal/paymentreconcilerpg/postgres.go`：当前生产硬编码 M28/M29 V1。
- `internal/v3funding/validator.go`、`internal/paymentmodel/model.go`：pure oracle，无生产 side effect。
- `internal/paymentreconcilerv2pg/postgres.go`、`internal/paymentreconcilerjournalpg/postgres.go`、`internal/m55startupgate/types.go`：未接线的未来候选边界。
- `deploy/discovery/verify-payment-matcher-compatibility.sh`、`deploy/scripts/production-release-gate.sh`：当前局部阻断。
- `deploy/discovery/start-production-discovery.sh`、`deploy/discovery/start-discovery-role.sh`：不检查资金兼容的 V3 startup 路径。
- `tests/sql/070_authoritative_v3_finality_fixture.sql`、`tests/sql/071_v3_funding_topology_fixture.sql`：V3 finality/topology 可构造但 allocation 必须保持为零，M52 mutator 必须 `55000`。

## 14. 审计边界声明

本次只新增这一份报告。没有修改 Go、SQL、migration、Compose、部署脚本、ACL/grant 或生产配置；没有创建或批准 `000055`；没有把 journal、测试 fixture、Go oracle 或 Schema 54 的结构字段描述为已上线资金能力。

## 15. M56-G2 后续状态（2026-08-03）

第 14 节是本报告形成时的历史边界；后续 G1 精确证明 M28/M35 outbox binding
导致 V2 exact 无法提交，G2 因此新增了一个 **仅修复该已证缺陷** 的 forward
migration：`000055_v28_outbox_binding_repair`。这不是对本报告所设想的 V3
cumulative funding foundation、M29 V2 或生产 activation 的批准。

G2 migration 对目标 Schema54 assertion、Schema55 repaired assertion、V35 writer、
deferred trigger 与 exact ACL/owner 做 digest/metadata guard，以 Invoice lock 和
`30s` lock timeout 排空旧 transition writer；down 固定为 SQLSTATE `55000`
不可逆，Go runner 在 dirty marker 前返回 typed refusal，并以 advisory operation
lock 串行化 migration。test-only V56 双 runner 测试证明该 serialization 在
`50ms idle_in_transaction_session_timeout` 下仍成立。

G2 repair acceptance 的正式 v3 RunId
`f5c6d7e8091a4b22c3d4e5f60718293a` 在 fresh `1→55`、`54→55`、
`34→35→54→55` 三条路径 exit `0`：

```json
{"status":"VERIFIED","code":"SCHEMA55_V28_OUTBOX_BINDING_REPAIR_VERIFIED","wiring":"MIGRATION_PATH_PRESENT_RELEASE_BLOCKED","production_readiness":"NOT_PRODUCTION_READY"}
```

旧 v2 RunId 把 canonical `000055` 误标成“无接线”，已被最终红队否决；当前准确
边界是 `MIGRATION_PATH_PRESENT / PRODUCTION_RELEASE_UNAPPROVED`，v3 明确记录
`default_migrate_up=DISCOVERS_SCHEMA55`。

SQL088 的真实 `COMMIT` 和提交后新连接证明 V2 exact control 已恢复；同时它把本
报告的 P0-2 动态带到可达状态：同一 invoice 窗口存在 V2/V3 两笔各等于 expected
的 final fact，总额 `2 * expected`，invoice/outbox 只表达 V2 exact，V3 继续
`UNMATCHED`。因此 G2 验证的是 repair，不是 money semantics closure。它只验证
database outbox row，不验证 HTTP delivery/ACK/fulfillment。

本 fixture 使用 `pricing.currencies.kind='CRYPTO'` 的 USDT 计价，并非 fiat-only；
也不能代表法币、其他加密币、跨币汇率和多网络的完整矩阵。`000055` 已在
canonical migrations；当前无界 `up` 已删除，只有精确授权的 `candidate-up-to 55`
证据运行能够应用它。生产 Schema54 gates、Compose release contract 和 CI 未批准 55。
M56-G3 已把普通 Compose/update/restore 路径冻结为 `up-to 54`，并在底层 migration lock
内验证 forward direction，避免默认部署先升级再拒启和检查后竞态。本报告第 10～12 节的单一累计资金 owner、
M29 V2、单 writer cutover、全资金集合派生与故障矩阵仍全部有效。下一步先在
Schema55 上重跑原 mixed witness，再设计上述单 writer 边界；总体状态保持
`REJECT / BLOCKED / MIGRATION_PATH_PRESENT / PRODUCTION_RELEASE_UNAPPROVED / NOT_PRODUCTION_READY`。完整 G2 证据见
[M56-G2 Schema55 V28/V35 outbox binding repair](./m56-g2-schema55-v28-outbox-binding-repair-20260803.md)。
