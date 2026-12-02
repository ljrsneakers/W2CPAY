# 从 schema54 到真实收款：逐道门禁与风险

生成日期：2026-09-01
范围：资金主线（money path）从"现役 exact-only V1（硬编码封顶 schema 54）"到"能收第一笔真实小额款"之间的每一道门禁/关卡。
方法：以 Grep/Read 定位常量、CLI/Runner 校验、compose 编排、迁移 preflight、H1 授权契约与运营 runbook，逐条给出 `file:line` 或 `doc` 级证据。未执行任何迁移或测试，未改动任何代码。
配套阅读：`docs/reports/code-doc-consistency-report.md`（四条主线代码/文档一致性核对，已定位大量门禁代码）。

---

## 总述

W2CPAY 的资金主线是**双层结构**：

- **现役层（legacy V1 / schema54）**：v28 exact-only Matcher —— 只自动认"单笔足额"，SQL 层硬性排除少付/多付/分次/迟到。它是当前唯一的 money call chain（`docker-compose.yml:1145` 归入 `profiles: ["legacy-schema54"]`），生产 schema 天花板硬编码在 54，`H1_STATUS=OPEN`。
- **继任层（successor / schema55-57）**：累计资金/超付 containment + `finality-exact-paid` 授权链（apply_or_resolve facade + Workflow-owner 单写 + 三隔离池 coordinator）。代码几乎写完（coordinator 二进制、约 40 个 SQL 单元、候选迁移 55-57、compose cutover profile、provisioning 脚本全部成形），但被**多重门禁"完整但未接线"地冻结**。

关键洞察是：这两层各自被**不同性质**的门禁挡住，通往"真实收款"要区分两个完全不同的目标：

1. **"能不能信任一笔到账"** —— 这是现役 legacy V1 就要面对的问题，主要卡在**运营独立性**（真实独立的 finality attestor、discovery/rate collector 隔离、DR 演练、mainnet shadow）。这些**改代码关不掉**。
2. **"用哪一代资金写入器"** —— legacy V1 还是 schema55-57 继任者，这是**代码装配 + 授权评审**问题（翻开关、指派 H1 那批 `UNASSIGNED` 项、评审 SQL 源与原子 cutover）。

> **一句话结论**：现在系统被**双闸**卡在最保守状态——技术上停在 `ReleaseSchemaMax=54` + 运行时 `W2CPAY_PAYMENT_RUNTIME_SCHEMA_VERSION=54` 两道解耦闸后面（继任者"成形未接线"），运营上停在"没有任何真实独立 finality/discovery 基础设施在运行"的 payment-integration Gate 后面。**通往真实收款的最重瓶颈是运营独立性，不是代码装配**：即便把 54 天花板和整套继任者全部接线，只要没有 ≥2 个真正独立信任域的 finality attestation 在运行，任何自动 `PAID` 都不成立，而这是物理/运营事实。

---

## 门禁清单表（从代码门禁到运营门禁）

| # | 门禁/关卡 | 它守什么 | 当前状态 | 打开它需要完成什么 | 打开后的残余风险/影响 | 证据位置 |
|---|---|---|---|---|---|---|
| A1 | 迁移天花板 `ReleaseSchemaMax=54`（Go 常量） | 普通部署的 schema 上限；`UpTo` 不能越过 54 | 硬编码 54 | 改常量（需重新评审）或走 A2 候选路径 | 一旦抬高，55-57 的 DDL 可被应用；但仍受 A3/A5 保护 | `internal/platform/migration/migration.go:34`；`internal/fundingcompatgate/evidence_v1.go:26,254` |
| A1' | 迁移天花板（四处强制点） | 常量 + Runner + CLI + 编排四处一致封顶 | 四处一致钉死 54 | 四处都要改/绕过 | 任一处漏改则 fail-closed，不会静默越界 | Runner `migration.go:162-180`(`UpTo`)、`185-260`(`UpToCandidate`)；CLI `cmd/migrate/main.go:154-200`；compose 默认 `docker-compose.yml:208`(`up-to 54`)、restore `:978`、`deploy/scripts/update.sh:525`、`deploy/scripts/restore.sh:157`、`Makefile:62` |
| A2 | 候选迁移门（编译期 SHA 绑定 + 描述符 + 环境审批） | 唯一能越过 54 的路径，且钉死 55/56/57 的 SQL 字节 | 全部默认关闭 | `candidate-up-to N` + `IsCompiledCandidateTarget` + `W2CPAY_ALLOW_CANDIDATE_MIGRATION=true` + `W2CPAY_APPROVED_CANDIDATE_MIGRATION_TARGET==N` + 命中编译 SHA + 目标专属 preflight | 允许把 55/56/57 DDL 落库；仍不产生任何运行时 EXECUTE（见 B、A3） | `candidate_source.go:30-45`（55/56/57 的 up 文件名+SHA256）；`migration.go:216-260`；`cmd/migrate/main.go:161-200` |
| A3 | 运行时 schema tripwire `W2CPAY_PAYMENT_RUNTIME_SCHEMA_VERSION=54` | 与迁移天花板**解耦**的第二道闸：抬高迁移天花板绝不能隐式启动 legacy V1 money writers | 生产 compose 钉死 "54" | 显式改 env 并重新评审运行时接线 | 这是 legacy V1 的启动闸，不是 DB 授权；改错会启动旧写入器 | `internal/platform/process/payment_runtime_schema_gate.go:5-35`；调用点 `matcher.go:52`、`reconciler.go:51`；compose 绑定 `docker-compose.yml:1154`(matcher)、`:1201`(reconciler) |
| A4 | Compose `finality-exact-paid-cutover` profile | 继任者的全部生产件（迁移 55/56/57、provisioning、coordinator）默认不参与编排 | profile 未启用 | `--profile finality-exact-paid-cutover` + 各 `W2CPAY_ALLOW_SCHEMA5{5,6,7}_*_MIGRATION` 默认 false 需置 true | 一步之遥即可拉起整条继任链；但每个子服务仍各自 fail-closed | `docker-compose.yml:138/173/374`（migrate-55/56/57）、`:156/191/392`（三个 ALLOW 默认 false）、`:289/334`（两个 provision 服务）、`:410`（coordinator 服务） |
| A5 | schema56/57 preflight `SQLSTATE 55000` fail-closed | 迁移本体内部：56 只建 NOLOGIN 角色无运行时能力；57 拒绝未被外部精确 provision 的 LOGIN 池 | 内置 fail-closed 守卫 | 必须先由外部激活方精确 provision 角色池，否则迁移自身回滚 | 即使 A2/A4 都开，缺角色 provision 仍整体回滚 | `migrations/000056_finality_authority_foundation.up.sql`；`migrations/000057_v28_exact_paid_runtime_cutover.up.sql`（详见 code-doc-consistency-report `主线1` 证据） |
| A6 | `fundingcompatgate` deny-only 评估器 | schema54 V2/V3 money 兼容边界：结构上无法授权任何生产能力 | 恒定拒绝 | 需要**新 ABI**（含 pinned root + 单调 floor + 真实 verifier）才能授权 | 当前 `Validate` 通过所有结构/摘要检查后仍恒返回 blocked | `internal/fundingcompatgate/validator.go:49-83`（`return errors.Join(ErrCompatibilityBlocked, ErrExternalTrustUnavailable)`） |
| B1 | `EXACT_PAID_SQL_SOURCE=UNASSIGNED`（reviewed SQL 源 + 原子 cutover） | 唯一 facade `apply_or_resolve_v28_exact_paid_v1(text,text)` 的经评审生产 SQL 实现 | 需求已冻结、源未指派 | 按 8 步写序 + Schema57 六步原子 cutover 实现并通过评审 | 实现风险高：任何 dual-writer/early grant/拆事务/second facade 都被显式拒绝 | `docs/security/h1-...-sql-source-cutover-requirements-20260821.md`（§Sole facade / §Atomic Schema57 cutover / §Explicit refusals） |
| B2 | `MIGRATION_SOURCE_APPROVAL=UNASSIGNED` | 000056/000057 的迁移字节与注册审批 | 未指派 | 合并依赖评审后批准 56（authority 基础，零 grant）与 57（cutover）字节 | 编译 SHA 已钉死候选字节，但"批准可执行"是独立决定 | `h1-authoritative-consumption-...-20260820.md:72,111-145`（编号/依赖冲突 §2、topology 选项1 §2） |
| B3 | `RUNTIME_ROLE_IDENTITIES=UNASSIGNED` | 三隔离池的生产 LOGIN 角色名与凭据 | 未指派（仅候选 ACL 下界） | 选定生产角色名/凭据，满足 §4 最小 ACL 全部约束（owner NOLOGIN、runtime 仅 USAGE+EXACT EXECUTE、PUBLIC 零权限等） | 不得复用候选口令/合并凭据/第二装配路径接受 caller 池 | `h1-authoritative-consumption-...-20260820.md:73,188-221`（§4 候选 ACL 下界，非生产 grant） |
| B4 | `COORDINATOR_EXECUTABLE=UNASSIGNED` | 唯一生产装配（dedicated coordinator 进程/部署）的批准 | 二进制已存在但未批准为生产件 | 批准 §6.1 的生命周期进程：三池/凭据 owner、启停序、HA/restore lease 绑定 | 代码自称 "sole production assembly"，但 `cmd/api`/worker/matcher 均未引用 exact-paid 工作流 | 进程 `internal/platform/process/finality_exact_paid_coordinator.go:40-43`；二进制 `cmd/finality-exact-paid-coordinator`；契约 `h1-...-20260820.md:147-186`（§3 唯一 Go 授权路径）、`:265-284`（§6 仍需冻结项） |
| B5 | `H1_AUTHORITATIVE_CONSUMPTION_JOIN=ABSENT` / `BUSINESS_EFFECT_DELIVERY=UNASSIGNED` | 权威消费 join + 外部 outbox 投递协议（payment/webhook/queue，含 ACK-loss 不重放 effect） | 均缺席/未指派 | 冻结 §6 的 3/4：外部投递协议、authoritative-current-primary fencing、restore disable/re-enable、admin GRANT 串行化 | 缺席时 candidate receipt 不是生产 payment/webhook/fulfillment 权威 | `h1-authoritative-consumption-...-20260820.md:77,265-284`（§6.3-6.4） |
| B6 | 原子 Schema57 money cutover（禁用旧 V28 + 替换 M34 trigger） | "不存在两个 Invoice money writer 的时刻" | 要求已冻结、未执行 | 一个 drained 事务内：证 authority→装 facade（EXECUTE 仍为 0）→令 `process_finalized_tron_exact_matches_v1` 对 `w2cpay_matcher` 不可用→替换/禁用 `trg_invoice_create_fulfillment_hold`+`create_paid_hold_v1()`→deferred 断言→才 grant+commit | 任一步失败必须回滚恢复旧写入器与 trigger；不得留 dual-writer interval | `h1-...-sql-source-cutover-requirements-20260821.md:59-82`（§Atomic Schema57 cutover）；`h1-...-20260820.md:252-256`（§5） |
| C1 | `TRON-015B` 独立 discovery collector 隔离 | 每个 discovery group 独立 LOGIN/进程/Secret/出口；防单一 Watcher/capability 攻陷同时伪造 A/B | **未完成**，是 production payment-integration Gate | 每 group 独立 LOGIN/collector 进程/Secret/egress + 单域攻陷隔离演练 | A/B 现由同一 `w2cpay_watcher_login` 与同一 Watcher 进程读取，两个 group 不能当两个独立 collector/quorum | `06-phase-one-plan-and-risks.md:652-654,696-702`；风险 `R-38`(`:981`) |
| C2 | Rate collector 隔离（`R-35` / `RATE-015`） | 防单一 Rate Ingestor 进程或其 DB LOGIN 被攻陷后伪造多域 observation 满足 quorum | **未实现** | 每 Source/domain 独立进程+LOGIN 由 DB identity 限定 `provider_id`，或隔离签名 attestation + 独立 verifier；含轮换/撤销、按源监控、单域攻陷演练 | 不同 `trust_domain` 只证上游经济独立，不隔离 collector compromise | `06-...:533-544`(`RATE-015`)、`978`(`R-35`) |
| C3 | 独立 Finality Attestor 真实投产 | 任何最终付款要求 ≥2 个不同 trust domain 一致、未过期的 finality attestation | 代码/身份预配/compose 槽位齐备，但**无真实运行闭环** | ≥2 个已审核、group-bound LOGIN/进程**实际隔离运行**；上游运营方证据、路由/ASN 观测、独立计费/控制账户、独立 DSN LOGIN、Provider 独立禁用演练 | Docker bridge/容器隔离只是进程隔离，**不证明**上游/凭据/网络/Internet 路径独立；空 claim 不置绿 | `docs/operations/finality-independence-manifest.md:1-61`；`06-...:248-264,699-702`；provisioning `docs/operations/finality-attestor-provisioning.md`；风险 `R-01`(`:944`) |
| C4 | Production Activation 生命周期 + Revoker 职责分离 | 生产激活/撤销的实时状态门禁与 break-glass 撤销 | 脚本/systemd/cron 为**示例**，默认不自动启用 | 人工安装 monitor/timer、验证终态停止 allowlist、配置独立 Revoker LOGIN 与 break-glass 主机 | 激活过期/撤销/漂移只停 4 个 discovery 服务，不停 API/Matcher/Attestor | `docs/operations/production-activation-lifecycle.md:1-75` |
| C5 | DR/restore 演练（`R-09` RPO gap、`R-37` 只读 restore、isolated DR drill） | 恢复不误把 destructive SQL 当只读、不跳过 v28 付款证据边界；RPO 窗口丢单但链上到账的处置 | 演练是上线 Gate，未完成 | 独立 fresh cluster 全序列恢复/PITR/RPO-gap 演练成功、orphan 不自动归属 | 单机 Compose 故障域；恢复误操作可扩大人工恢复面 | `06-...:952`(`R-09`)、`980`(`R-37`)；`docs/operations/isolated-dr-drill.md`、`dr-drill-preflight.md` |
| C6 | Mainnet shadow → 小额灰度分级放行 | 不直接全量：先影子只读、再单店小额、逐笔人工核对 | 阶段化流程已定义，未走完 | shadow 连续跑数天验证 cursor/lag/duplicate/遗漏/finality/failover/restart；shadow 通过≠允许小额 | 未走完不得进入小额灰度；`v28 exact-only 明确不是生产放行` | `06-...:994-1034`（§15 发布策略）、`990`(`R-47`) |

> 门禁总数：**19 道**（A 层技术门禁 7 道：A1/A1'/A2/A3/A4/A5/A6；B 层授权/装配缺口 6 道：B1-B6；C 层运营/独立性门禁 6 道：C1-C6）。

---

## A. 技术门禁（代码/迁移/运行时闸）——多为"翻开关 + 装配"级别

这一层的共同特征：**代码里已经准备好，靠默认值/环境变量/compose profile 维持关闭**。它们大多不是"要实现的功能"，而是"要显式打开的闸"。但打开每一道都会暴露新的操作面。

### A1/A1' 迁移天花板：四处一致封顶 54
- `ReleaseSchemaMax uint = 54`（`migration.go:34`）是唯一权威常量；`fundingcompatgate` 另在证据 ABI 里把 `SchemaVersion==54`、`migrationCountV1==54` 独立钉死（`evidence_v1.go:254,26`）作为交叉校验。
- 四处强制点彼此独立、任一漏改即 fail-closed：**Runner**（`UpTo` 拒绝 `>54`，`migration.go:162-180`）、**CLI**（`cmd/migrate/main.go:154-159`）、**compose 默认 migrate**（`docker-compose.yml:208` `up-to 54`，restore `:978`）、以及 **update/restore/Makefile 脚本**（`update.sh:525`、`restore.sh:157`、`Makefile:62`）。
- **打开方式**：抬高常量（触发全套编译期 AST 测试，如 `cmd/schema56-*-candidate/main_linux_test.go` 正则校验 `ReleaseSchemaMax uint = 54`），或不动常量而走 A2 候选路径。
- **打开后暴露面**：允许 55-57 的 DDL 被应用到生产 schema——但**不**产生任何运行时能力（那由 A5 preflight + B3 role provision 决定）。

### A2 候选迁移门：唯一能越过 54 的窄路径
- `UpToCandidate` 是唯一被允许越过 `ReleaseSchemaMax` 的 Runner API，且要求 `approvedTarget==target`、命中 `compiledCandidateTargetDescriptors()`、protected 目标还要有非空 preflight 工厂（`migration.go:185-260`）。
- CLI 侧四重门：`target>54` + `IsCompiledCandidateTarget` + `W2CPAY_ALLOW_CANDIDATE_MIGRATION=true` + `W2CPAY_APPROVED_CANDIDATE_MIGRATION_TARGET` 精确等于目标（`cmd/migrate/main.go:161-200`）。
- 字节层：`candidate_source.go:30-45` 为 55/56/57 各钉死 up 文件名 + SHA256（如 57=`c8a2e1cd…a60e7`），注释明确"authorizes immutable SQL bytes, not their execution"——即**授权字节不等于授权执行**。
- **打开后暴露面**：DDL 可落库；这是 A5/B 的前置，但本身仍不接线运行时。

### A3 运行时 schema tripwire：与迁移天花板**解耦**的第二道闸
- `payment_runtime_schema_gate.go:5-35` 的核心设计意图（注释原文）："Bumping the migration ceiling must never activate the legacy V1 Matcher/Reconciler call chain implicitly."
- 它是**部署代际 tripwire，不是数据库证明**：matcher/reconciler 启动时校验 `W2CPAY_PAYMENT_RUNTIME_SCHEMA_VERSION` 必须等于字面量 "54"（`matcher.go:52`、`reconciler.go:51`），compose 把它钉死（`docker-compose.yml:1154/1201`）。
- **为什么要两道闸**：A1（迁移天花板）守的是"数据库 schema 能到几版"，A3 守的是"运行时进程愿不愿意跑 legacy money writers"。二者解耦，才能保证"抬高 DB 版本"这件事**永远不会顺手把旧写入器启动起来"**——这是防止"改一个数字导致资金写入器被静默激活"的关键纵深。

### A4 Compose cutover profile：整条继任链的编排级开关
- 继任者的**全部生产件**都挂在 `finality-exact-paid-cutover` profile 下：候选迁移 55/56/57（`:138/173/374`）、两个 provisioning 服务（`:289/334`）、coordinator（`:410`），且三个 `W2CPAY_ALLOW_SCHEMA5{5,6,7}_*_MIGRATION` 默认 false（`:156/191/392`）。
- **打开方式**：`docker compose --profile finality-exact-paid-cutover ...` + 三个 ALLOW 置 true + A2 的两个审批 env。
- **易误读**：`h1-...-20260825.md` 状态块把 coordinator/SQL/角色/迁移源审批全标 `UNASSIGNED`，只读文档者会以为"代码里还没这些东西"；实际产物均已存在，仅靠编排与默认值维持关闭。审计若只看该文档、不看 compose profile + env 默认值，会低估"一步之遥即可越过 54"的操作面。

### A5 迁移内 preflight（`SQLSTATE 55000`）与 A6 deny-only 评估器
- 即使 A2+A4 都开，56 只建 `w2cpay_fa_*` NOLOGIN 角色（无运行时能力），57 preflight 会**拒绝未被外部精确 provision 的 LOGIN 池**并整体回滚（fail-closed）。这把"运行时授权"从"迁移执行"里彻底剥离。
- `fundingcompatgate.Validate`（`validator.go:49-83`）**结构上无法授权**：通过全部摘要/结构检查后仍恒定返回 `ErrCompatibilityBlocked + ErrExternalTrustUnavailable`；要真授权必须换一套带 pinned root + 单调 floor 的新 ABI。

> **A 层小结**：技术门禁基本是"翻开关 + 装配"，但它们**只决定"用哪一代资金写入器 + DB schema 到几版"，不决定"能不能信任一笔到账"**。全部打开后，真正的资金写入仍要过 B（授权/装配）与 C（运营独立性）。

---

## B. 授权/装配缺口（H1 那批 UNASSIGNED 项）——真正的实现/评审工作量

这一层是 H1 两篇 cutover 契约里那批 `UNASSIGNED`/`ABSENT` 状态位。**它们不是"翻开关"，而是"还没有被批准/指派/评审的生产制品"**——尽管候选代码已存在，"批准其作为生产件"是独立且份量很重的决定。

`h1-...-sql-source-cutover-requirements-20260821.md` 与 `h1-authoritative-consumption-...-20260820.md` 的状态块共同声明：
`EXACT_PAID_SQL_SOURCE=UNASSIGNED`、`MIGRATION_SOURCE_APPROVAL=UNASSIGNED`、`RUNTIME_ROLE_IDENTITIES=UNASSIGNED`、`COORDINATOR_EXECUTABLE=UNASSIGNED`、`BUSINESS_EFFECT_DELIVERY=UNASSIGNED`、`H1_AUTHORITATIVE_CONSUMPTION_JOIN=ABSENT`、`H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT`、`H1_STATUS=OPEN`、`RELEASE_SCHEMA_MAX=54`。契约明确："Every `UNASSIGNED` value is still a refusal state."（`20260820.md:92`）

- **B1 SQL 源（最重的实现项）**：唯一 facade `apply_or_resolve_v28_exact_paid_v1(text,text)` 的经评审 SQL 实现——固定 search_path 的 `SECURITY DEFINER`，caller 不能提供 row/payload/id/version/status/time/digest/SQL/callback。必须复现冻结的 8 步写序（allocation→三段 Invoice/History/Outbox→hold→receipt→protected ACK），全部**一起 commit 或一起 rollback**。这不是"接线"，是要写一个满足极严格拒绝清单的新 SQL 源（`20260821.md:26-57`）。
- **B2 迁移源审批**：批准 56（authority 基础，零 runtime grant）与 57（operational cutover）的字节与注册；且 56/57 是被"合并依赖评审"约束的已保留 review 单元，不能随意塞（`20260820.md:111-145`）。
- **B3 运行时角色身份**：选定三隔离池的生产 LOGIN 名/凭据，满足 §4 全部最小 ACL 约束（owner NOLOGIN 无高权属性、runtime 仅 `USAGE`+精确 `EXECUTE`、PUBLIC 零权限、不得复用候选口令）（`20260820.md:188-221`）。
- **B4 coordinator 可执行文件**：批准 dedicated coordinator 为生产件——三池/凭据 owner、启停序、HA/restore lease 绑定；且**唯一** Go 授权路径是 `NewAssemblerV2 → NewWorkflowCoordinatorV2 → CompleteAndApply`，任何其他进程（api/worker/matcher/webhook/queue）都不得独立装配这三个 adapter（`20260820.md:147-186`）。
- **B5 权威消费 join + 外部投递**：`H1_AUTHORITATIVE_CONSUMPTION_JOIN` 缺席、`BUSINESS_EFFECT_DELIVERY` 未指派——还要冻结外部 outbox 投递协议（ACK-loss 不重放 effect）、primary/HSM fencing、restore disable/re-enable、admin GRANT 串行化（`20260820.md:265-284`）。
- **B6 原子 Schema57 money cutover**：一个 drained 事务里禁用旧 V28 matcher 入口、替换/禁用 M34 的 `trg_invoice_create_fulfillment_hold`+`create_paid_hold_v1()`、deferred 断言、才 grant+commit——**保证不存在两个 Invoice money writer 的时刻**（`20260821.md:59-82`；`20260820.md:252-256`）。

> **B 层小结**：这是"代码 + 评审"的重活，但**只关系到继任者（schema55-57）能否投产**。若选择"继续用现役 legacy V1 收款"，B 层可以整体延后——它不是"收第一笔款"的必经项，而是"升级到累计资金/超付资金写入器"的必经项。

---

## C. 运营/独立性门禁——无法靠改代码关闭

这一层是**物理/运营事实门禁**：需要真实独立的外部基础设施与真实演练，任何代码开关都关不掉。**这才是"能收第一笔真实小额款"的主瓶颈，且对现役 legacy V1 同样成立。**

- **C1 TRON-015B（独立 discovery collector 隔离）**：现在 A/B discovery 仍由**同一个** `w2cpay_watcher_login` + 同一个 Watcher 进程读取（`06-...:696`）。这意味着两个 Provider Group 不能被当成两个独立 collector 或 finality quorum（`R-38`）。要打开必须给每个 group 独立 LOGIN/进程/Secret/出口策略，并完成单域攻陷隔离测试（`06-...:652-654`）。契约措辞："在 corroboration 可影响 finality 条件或不可逆状态前完成隔离 compromise 测试"，即这是硬性 payment-integration Gate。
- **C2 Rate collector 隔离（R-35 / RATE-015）**：`COINBASE_EXCHANGE`/`KRAKEN_SPOT`/`MANUAL_FIXED` 现共用一个 `cmd/rate-ingestor` 进程 + 一个 `w2cpay_rate_ingestor_login`。单进程/单 LOGIN 被攻陷即可伪造多域 observation 满足 quorum。要打开需每 Source 独立进程+LOGIN（DB identity 限定 `provider_id`）或隔离签名 attestation + 独立 verifier，含轮换/撤销与单域攻陷演练（`06-...:533-544,978`）。
- **C3 独立 Finality Attestor 真实投产（最硬的一道）**：`finality-independence-manifest.md` 直言——独立容器与 Docker bridge 网络**只是进程隔离**，"do **not** prove that the upstream Providers, operators, credentials, infrastructure, or Internet paths are independent"。真正 promotion 还需：两个上游运营方的证据、真实 egress 的路由/ASN 观测、独立计费/控制账户、独立 DB LOGIN、以及"任一 Provider 被独立禁用"的事故演练（`:23-27`）。且没有 ≥2 个已审核、group-bound LOGIN/进程**实际隔离运行**的 attestor，"现有 runtime/数据库边界仍不会产生可用于付款的最终资金证据"（`06-...:699-702`）。这是 `R-01`（P0）的关闭条件。
- **C4 Production Activation 生命周期 + Revoker 分离**：monitor/timer/cron 全是**示例**，"仓库默认状态不会执行这些命令"（`production-activation-lifecycle.md:75`）；需人工安装、验证终态停止 allowlist、配置独立 `w2cpay_activation_revoker_login` 与 break-glass 主机。
- **C5 DR/restore 演练**：`R-09`（RPO gap 丢单但链上到账）、`R-37`（恢复误把 destructive SQL 当只读审计）都要求独立 fresh cluster 全序列恢复/PITR 演练成功、orphan 不自动归属（`06-...:952,980`；`isolated-dr-drill.md`、`dr-drill-preflight.md`）。
- **C6 分级放行**：mainnet shadow 连续跑数天（只记录不改 Invoice、不发 Webhook），且"shadow 通过不等于允许进入小额灰度"（`06-...:1018-1020`）；小额灰度仅一个内部 Store、逐笔人工核对（`:1022-1029`）。契约再次强调 `v28 exact-only 明确不是生产放行`（`R-47`, `:990`）。

> **C 层小结**：这些门禁**改代码关不掉**。即便 A 全开、B 全部指派完成，只要没有真实独立的 finality/discovery/rate 基础设施在运行、没有走完 DR 演练与分级放行，任何自动 `PAID` 都不成立。

---

## 结尾：通往"能收第一笔真实小额款"的关键路径排序

把目标定死为**"用现役 legacy V1（schema54 exact-only）收第一笔真实小额款"**（这是最短路径，不涉及继任者投产），关键路径如下。用【改代码就能过】/【必须有真实外部基础设施才能过】明确区分性质。

### 必经且最重（关键路径主干，串行）
1. **C3 独立 Finality Attestor 真实投产**（【外部基础设施】，P0，最重瓶颈）：≥2 个真正独立信任域的 attestor 实际隔离运行 + 上游运营/ASN/计费/事故演练证据。**没有这一条，legacy V1 也不能信任任何一笔到账**——这是整条路径的地基。
2. **C1 TRON-015B discovery collector 隔离**（【外部基础设施】，P0）：拆分 Watcher LOGIN/进程/出口，完成单域攻陷演练。与 C3 是"发现"与"终局性"两个必须同时独立的维度。
3. **C5 DR/restore 演练 + C4 Activation 生命周期**（【外部基础设施 + 少量人工装配】，P0）：独立 fresh cluster 恢复/PITR/RPO-gap 演练、orphan 处置、激活监控与 Revoker 分离落地。
4. **C6 mainnet shadow → 小额灰度**（【外部基础设施 + 时间】，P0）：shadow 连续跑数天，逐笔人工核对，分级放行。这是时间成本，无法压缩。

### 可与主干并行（不阻塞"第一笔款"，但阻塞"升级到继任者"）
- **C2 Rate collector 隔离**（【外部基础设施】）：报价 quorum 的独立性，可与 C1/C3 并行推进。
- **A 层全套（A1-A6）**（【改代码就能过】）：只在"决定切到 schema55-57 继任者"时才需要动；收 legacy V1 第一笔款**不需要碰** A2/A4，只需保持 A1=54、A3=54 现状即可。
- **B 层全套（B1-B6）**（【改代码/评审就能过，但工作量大】）：这是继任者投产的必经路径，与"第一笔 legacy 款"**完全解耦**，可作为独立工作流并行推进；其中 B1（SQL 源）与 B6（原子 cutover）是份量最重的实现/评审项。

### 关键判断（回应任务核心问题）
- **通往真实收款的最重瓶颈是"运营独立性"，不是"代码装配"。** 代码侧（A 翻开关、B 指派/实现）无论怎么推进，都无法凭空产生"两个真正独立信任域的 finality attestation 在运行"这一事实；而没有这个事实，legacy V1 与继任者**都**不能自动 `PAID`。C3/C1 是物理门槛，是关键路径上最长、最不可压缩、最不能靠工程排期赶工的一段。
- **代码装配是"更远且可并行"的一条线**：A 层是分钟级的开关 + 编译期测试；B 层是有实打实工作量的实现 + 评审，但它只决定"用哪一代资金写入器"，不决定"能不能信任一笔到账"。因此在排期上，B 应作为独立并行工作流，而不应被误当作"收第一笔款"的前置。
- **一个反直觉但重要的结论**：整套 schema55-57 继任者"成形未接线"的状态，很容易让人以为"离投产就差接线"；但即便把继任者完整接线（A+B 全过），**它仍然停在与 legacy V1 完全相同的 C 层运营门禁后面**。换句话说，把工程精力优先投在 A/B 上，并不会让"第一笔真实款"来得更早——真正的关门人是 C。
