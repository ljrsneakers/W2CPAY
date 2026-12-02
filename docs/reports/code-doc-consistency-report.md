# W2CPAY 代码/文档一致性核对报告

生成日期：2026-09-01
核对范围：资金主线（money path）四条主线的文档声称 vs. 代码实现
方法：以 Grep/Glob 定位关键函数签名、SQL 函数名、路由注册、守卫常量、迁移与 compose 编排；每条结论给出 `file_path:line` 级证据。未实际执行测试或迁移。

---

## 总体结论

四条主线整体**高度一致**，资金安全相关的关键不变量在代码中真实存在且与文档一致：

- **主线 1（finality 授权 / exact-paid 链 + 生产天花板）：一致，但代码/部署脚手架已超前于该 08-25 文档的状态块。** 生产 schema 天花板 `ReleaseSchemaMax=54` 在 Go 常量、迁移 CLI、Runner API、docker-compose 默认 `migrate` 服务四处强制；schema 55/56/57 全部是 candidate，被「编译期 SHA 绑定 + 独立审批环境变量 + compose profile + 逐迁移开关」多重门禁；exact-paid 工作流包只被那个被门禁的 coordinator 进程消费，未接进 `cmd/api` / `cmd/matcher` / `cmd/worker`。但该文档把 coordinator 可执行文件、SQL 源、运行时角色身份、迁移源审批都标为 `UNASSIGNED`，而代码中这些产物**均已存在**（只是被门禁未激活）。
- **主线 2（v28 exact-only Matcher）：一致。** 迁移 000028 的 SQL 精确实现「单笔足额 exact-only、READ COMMITTED、锁后重验、CONFIRMED Allocation + DETECTED/CONFIRMING/PAID 三段 history/outbox」，且明确排除少付/多付/分次/迟到。
- **主线 3（v30 Webhook dispatcher）：一致。** HMAC raw-body、SSRF（DNS 解析 + 公网 IP 校验 + 连接 pin + safe dialer）、`0/1m/5m/15m/1h/6h/24h` 重试表、Outbox at-least-once + `DEAD_LETTER` DLQ 全部有对应实现，并接入 worker 生产进程。
- **主线 4（A2 八个受控写）：一致。** `cmd/api` 恰好注册 6 个只读 + 8 个受控写租户路由，对应 DB 函数在迁移 000018-000020 齐备，create-once（唯一约束）与 CAS revoke（`p_expected_version`）语义到位。README 声称的「HTTP E2E 已通过」由 Go 集成测试与 SQL 安全测试支撑（本报告未执行）。

最需要关注的是**主线 1 的「看起来生产就绪但被门禁」**特征：finality-exact-paid 整套东西（binary + SQL + 迁移 + compose cutover profile + provisioning 脚本）都已成形，一旦有人打开 `finality-exact-paid-cutover` profile 并置若干 `W2CPAY_ALLOW_SCHEMA5x_*=true`，即可越过 54 天花板。当前所有默认值都令其保持关闭。

---

## 主线 1：finality 授权 / exact-paid 写入链与生产天花板

### 文档声称
`docs/security/h1-finality-authority-v28-exact-paid-candidate-chain-closure-20260825.md`：
- `RELEASE_SCHEMA_MAX=54`、`H1_STATUS=OPEN`、`H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT`
- schema 55-57 为 candidate/被门禁，A34-A46 workflow 调用链是「test-only、production authority 未分配」
- `EXACT_PAID_SQL_SOURCE=UNASSIGNED`、`MIGRATION_SOURCE_APPROVAL=UNASSIGNED`、`RUNTIME_ROLE_IDENTITIES=UNASSIGNED`、`COORDINATOR_EXECUTABLE=UNASSIGNED`
- 候选闭合「不创建 command、runtime consumer 或 migration，不抬高发布天花板」

### 代码证据
- **天花板常量**：`internal/platform/migration/migration.go:34` `ReleaseSchemaMax uint = 54`。
- **Runner 强制**：`internal/platform/migration/migration.go:162-180` `UpTo` 对 `target > ReleaseSchemaMax` 直接返回 `ErrMigrationTargetNotreleased`；`:182-260` 只有 `UpToCandidate/UpToCandidateContext` 能越过 54，且要求 `approvedTarget == target` 且命中编译期候选描述符。
- **迁移 CLI 强制**：`cmd/migrate/main.go:154-159` `up-to` 拒绝 `>54`；`:161-200` `candidate-up-to` 要求 `target>54` + `IsCompiledCandidateTarget` + `W2CPAY_ALLOW_CANDIDATE_MIGRATION=true` + `W2CPAY_APPROVED_CANDIDATE_MIGRATION_TARGET` 精确等于目标。
- **候选源 SHA 绑定**：`internal/platform/migration/candidate_source.go:30-45` 为 55/56/57 各钉死 up 文件名与 SHA256（例如 57 = `c8a2e1cd…a60e7`），注释明确「authorizes immutable SQL bytes, not their execution」。
- **迁移本体存在且带门禁**：`migrations/000055_v28_outbox_binding_repair.up.sql`、`000056_finality_authority_foundation.up.sql`、`000057_v28_exact_paid_runtime_cutover.up.sql` 均存在。000056 preflight（`:17-49`）只创建 `w2cpay_fa_*` **NOLOGIN** 角色、无运行时能力；000057 preflight（`:9-60`）拒绝未由外部激活方精确 provision 的 LOGIN 角色池；均以 `ERRCODE='55000'` fail-closed。
- **compose 层门禁**：`docker-compose.yml:204-208` 默认 `migrate` 服务执行 `up-to 54`；候选迁移 `:138/173/373` 三个 `candidate-up-to 55/56/57` 服务全部挂 `profiles: ["finality-exact-paid-cutover"]`，且各自 `W2CPAY_ALLOW_SCHEMA5{5,6,7}_*_MIGRATION` 默认 `false`（`:156/191/392`）。
- **coordinator 被门禁**：`cmd/finality-exact-paid-coordinator/main.go` 调 `process.RunFinalityExactPaidCoordinatorProcess`（`internal/platform/process/finality_exact_paid_coordinator.go:40-43` 注释自称「sole production assembly」）；但 `docker-compose.yml:409-444` 该服务 `profiles: ["finality-exact-paid-cutover"]`、`depends_on: migrate-finality-cutover`（即候选迁移 57），且连的是独立的 `fa_admission/fa_fence/fa_exact_paid` DB 秘密。
- **未接入真实付款路径**：exact-paid workflow 包（`finalityanchorwitnesscoordinatorpgv1`、`finalityanchorwitnessworkflowauthorityexactpaidpgv1`、`finalityanchorwitnessconsumptionassemblyexactpaidpgv1`）的非测试消费者只有 `internal/platform/process/finality_exact_paid_coordinator.go` 与它们彼此；`cmd/api` 仅引用 `finalityanchorwitnesscredentialrotationhttpv2`（管理面凭据轮换路由），未引用 exact-paid 工作流。
- **运行时侧「stopped-safe and unwired」自证**：`docker-compose.yml:1152-1154` 对 matcher 的注释「Schema56 remains stopped-safe and unwired. Do not make this operator-overridable」。

### 一致性判定
**一致（核心不变量），但代码/部署脚手架超前于该文档的状态块。**
- 与文档核心断言一致：生产天花板 54、H1 OPEN、55-57 候选被门禁、exact-paid 链未接进真实付款路径 —— 均在代码中真实成立。
- 超前点：该 08-25 文档把 `COORDINATOR_EXECUTABLE / EXACT_PAID_SQL_SOURCE / RUNTIME_ROLE_IDENTITIES / MIGRATION_SOURCE_APPROVAL` 标为 `UNASSIGNED`，并称候选闭合「不创建 command / migration」；但代码里已经有 coordinator 可执行文件、`internal/finalityauthoritysql/schema56_*.sql`+`schema57_*.sql`（约 40 个 SQL 单元）、候选迁移 55-57 及其编译 SHA 绑定、`provision-finality-authority.sh` / `provision-finality-exact-paid-logins.sh` compose 服务。也就是说，该文档快照之后，团队已把「生产设施」造好但保持门禁关闭。属于**代码超前于该篇文档**，且生产 nonactivation 不变量仍完整。

---

## 主线 2：v28 exact-only Matcher

### 文档声称
只处理单笔足额（exact-only）、READ COMMITTED、锁后重验、写 CONFIRMED Allocation + DETECTED/CONFIRMING/PAID 三段 history/outbox；不处理少付/多付/分次。

### 代码证据
- **头注声明 exact-only 范围**：`migrations/000028_finalized_payment_matcher.up.sql:1-16`「Finalized-only TRON USDT exact matcher … one full-event CONFIRMED Allocation → DETECTED → CONFIRMING → PAID with History and Outbox … does not perform provisional, partial, overpayment, split-payment, late, cancelled, superseded-attempt, sender-bound, or manual matching」。
- **主函数 + 隔离级别守卫**：`:875` `payments.process_finalized_tron_exact_matches_v1(p_limit)`；`:913-921` 要求 `w2cpay_matcher` 角色；`:923-930` 若 `transaction_isolation <> 'read committed'` 抛 `ERRCODE='25001'`。
- **足额匹配 + head-of-line 安全**：`:1137-1138` `invoice.expected_amount_atomic = transaction_state.amount_atomic`（精确等额）；`:1106-1107` 注释「orphan, partial, overpaid, split, late, cancelled and superseded events never consume the bounded batch」；时间窗 `:1139-1142`；唯一未释放预留 `:1114-1123`。
- **锁后重验**：`:1211` `FOR UPDATE OF transaction_state SKIP LOCKED`；进入循环后 `:1215-1217` 重新 `SELECT … INTO STRICT`，`:1223-1244` 取 `pg_advisory_xact_lock`（按 asset:address:amount）+ 冲突共享锁，`:1246-1263` 对 asset/policy/decision 以 `FOR SHARE` 复核，`:1603-1605` 提交前再核 `match_status='UNMATCHED'`、`confirmation_status='CONFIRMED'`。
- **CONFIRMED Allocation + 三段迁移**：`:1632-1654` `INSERT INTO payments.payment_allocations (… status …) … 'CONFIRMED'`；`:1670-1725` 依次 `DETECTED`→`CONFIRMING`→`PAID`，每段调用 `payments.record_v28_exact_transition_facts_v1`。
- **history + outbox 落库**：`:697-875` `record_v28_exact_transition_facts_v1` 内 `:831` `INSERT INTO payments.invoice_status_history …`、`:857` `INSERT INTO infra.outbox_events …`，事件类型 `payment.detected/confirming/paid`（`:750-752`）。
- **唯一足额预留约束**：`:318-319` `CREATE UNIQUE INDEX uq_v28_exact_reservation_allocation ON payment_allocations(reservation_id)`。
- **Go 边界仅聚合计数**：`internal/paymentmatcher/types.go`（包注释「Transaction identity … never supplied by this package」，只返回聚合计数）；`internal/paymentmatcherpg/postgres.go:26-31` 调 `chain.process_pending_finality_for_matcher_v1` 与 `payments.process_finalized_tron_exact_matches_v1`。
- **部署**：`docker-compose.yml:1143-1154` matcher 为真实服务，但挂 `profiles: ["legacy-schema54"]` 且钉死 `W2CPAY_PAYMENT_RUNTIME_SCHEMA_VERSION="54"`；该门禁由 `internal/platform/process/payment_runtime_schema_gate.go:26-35` 在 `matcher.go:52` / `reconciler.go:51` 启动时强制。

### 一致性判定
**一致。** 代码逐条对上文档，且以 SQL 层守卫（隔离级别、advisory 锁、唯一约束、head-of-line 排除）硬性排除少付/多付/分次/迟到。补充说明：compose 现把 v28 matcher 标为 `legacy-schema54`（现役 money path），与主线 1 那套被门禁的 finality-authority 后继形成「现役 vs. 未接线继任者」的关系；这一命名/编排细节在该 08-25 文档里未体现（见下节差异）。

---

## 主线 3：v30 Webhook dispatcher

### 文档声称
HMAC raw-body；SSRF 防护（DNS/IP pin、safe dialer）；`0/1m/5m/15m/1h/6h/24h` 重试调度；Outbox at-least-once + DLQ。

### 代码证据
- **HMAC raw-body**：`internal/webhooktransport/sender.go:318-322` `hmac.New(sha256.New, delivery.Secret)`，签名内容 = `timestamp + "." + delivery.Payload`（原始字节），请求 body 用 `bytes.NewReader(delivery.Payload)`（`:312`），头 `X-W2CPay-Signature = "v1=" + hex`（`:329`）；版本常量 `internal/webhookprotocol/contract.go:8` `HMACSHA256VersionV1="v1"`。DB 侧 raw body 不可变：`migrations/000030_webhook_dispatcher.up.sql:122-125` `payload_bytes = convert_to(payload_json::text,'UTF8')`。
- **SSRF 防护**：`internal/webhooktransport/sender.go:2` 包注释「owns URL validation, DNS pinning」；`:139` 默认 dialer 关 KeepAlive；`:415-471` `restrictedDialContext`：仅 `tcp*` + 仅 HTTPS 端口（`:425`）、`validDNSName` 且拒绝字面量 IP（`:429`）、`LookupNetIP` 且限制解析条数（`:432-434`）、逐个校验 `publicWebhookIP`（`:441`）、`connectionMatchesAddress` 把连接 pin 到解析出的确切 IP（`:463`）；`:634-635` `publicWebhookIP` 拒绝非 global-unicast / private / loopback / link-local / 带 Zone。
- **重试调度**：`internal/webhookdispatcher/runner.go:17-25` `defaultRetryDelays = {0, time.Minute, 5m, 15m, 1h, 6h, 24h}`，即 `0/1m/5m/15m/1h/6h/24h`；`:328` `maxAttempts = len(RetryDelays)+1`。
- **Outbox at-least-once + DLQ**：`migrations/000030_webhook_dispatcher.up.sql:269` `webhook.materialize_outbox_events_v1`（从 `infra.outbox` 的 `PENDING/FAILED` 物化，`:317`）；`:378` `webhook.claim_deliveries_v1` 基于租约（`lease_owner`/`lease_generation`、`attempt_count+1`，`:459-461`）—— at-least-once；投递状态枚举含 `DEAD_LETTER`（`:157-160`）；`:687` `webhook.requeue_dead_delivery_v1`（DLQ 回收）；`:532` `complete_delivery_v1`、`:592` `fail_delivery_v1` 组成 fenced 完成。
- **接入生产进程**：`internal/platform/process/worker.go:163-166` `webhookdispatcher.NewRunner(...)`；worker 是 compose 真实服务（`docker-compose.yml:498-502`）。

### 一致性判定
**一致。** 四项声称均有对应实现，且 SSRF 采用「先解析、公网 IP 校验、连接 pin 到已验证 IP」的强防护，HMAC 覆盖 `timestamp.rawbody` 抗重放，DLQ 与租约式 at-least-once 均落在 DB 边界内。

---

## 主线 4：A2 八个受控写

### 文档声称
`README.md:443-472`：A2 已接通 6 个只读 + 8 个受控写：Merchant create/PUT/activate、Store create/PUT/activate、API Key create-once、API Key CAS revoke；均要求同源 CSRF + 一次性 Step-up + `Idempotency-Key`；create 只产生初始 `DISABLED`，PUT 只全量替换 `DISABLED` 核心配置，activate 只做受控 `DISABLED→ACTIVE`；create-once Secret、CAS revoke。`README.md:554/683` 称「八个受控写端点的真实 HTTP E2E 已通过」。

### 代码证据
- **路由恰好 8 写 + 6 读**：`cmd/api/admin_tenant_routes.go:77-186` 注册：
  1. `POST /merchants` → `CreateMerchant`（`:82`）
  2. `PUT /merchants/:merchant_no` → `UpdateMerchant`（`:92`）
  3. `POST /merchants/:merchant_no/actions/activate` → `ActivateMerchant`（`:100`）
  4. `POST /merchants/:merchant_no/stores` → `CreateStore`（`:113`）
  5. `PUT /…/stores/:store_no` → `UpdateStore`（`:130`）
  6. `POST /…/stores/:store_no/actions/activate` → `ActivateStore`（`:139`）
  7. `POST /…/stores/:store_no/api-keys` → `CreateAPIKey`（`:157`）
  8. `POST /…/api-keys/:key_id/actions/revoke` → `RevokeAPIKey`（`:176`）
  读：`ListMerchants/GetMerchant/ListStores/GetStore/ListAPIKeys/GetAPIKey`（6 个 GET）。写路由统一走 `adaptAdminTenantWriteHTTPHandler`（`:202-233`，注入 client IP、供 Step-up/幂等使用）。注册前 `:58-75` 对全部 14 个 handler 做非空校验，缺一即 `ErrInvalidAdminTenantRoutes`。
- **Handler/服务层**：`internal/tenant/admin_write.go`、`admin_write_http.go`、`admin_api_key_write.go`、`admin_api_key_write_http.go`、`postgres_admin_api_key_write.go`、`service.go`；Step-up 路由/动作常量在 `cmd/api/admin_step_up_actions.go:27-61`（`merchant.activate`/`store.activate`/`api_key.revoke` 等）。
- **DB 函数（迁移 18-20）**：
  - `000018`：`merchant.create_admin_merchant`（`:1078`）、`create_admin_store`（`:1547`）、`auth.authorize_admin_tenant_command`（`:881`）、`validate_admin_tenant_replay_grant`（`:1000`）。
  - `000019`：`create_admin_merchant_v2`/`create_admin_store_v2`、`update_admin_merchant_configuration`（`:2022`）、`activate_admin_merchant`（`:2090`）、`update_admin_store_configuration`（`:2154`）、`activate_admin_store`（`:2236`）、统一入口 `execute_admin_tenant_configuration_command`（`:1162`）、不可变响应快照 `capture_admin_command_response_snapshot`（`:642`）。
  - `000020`：`create_admin_api_key`（`:862`）、`revoke_admin_api_key`（`:985`）、统一入口 `execute_admin_api_key_command`（`:1427`）。
- **create-once**：`000020:396-425` 强制唯一约束 `uq_api_keys_issuance_id`、`uq_api_keys_secret_hash`、`UNIQUE(secret_key_version, secret_nonce)`（若已存在且定义不符则 `55000` fail-closed）；Secret 仅首次响应披露（README:466，服务层不再返回密文）。
- **CAS revoke**：`000020:985-995` `revoke_admin_api_key(... p_expected_version bigint ...)`——以期望版本做 compare-and-swap；委托 `execute_admin_api_key_command`（`:1029`）在同一事务内完成 Step-up 消费、幂等、审计、版本 CAS 与不可变响应快照。
- **E2E/测试支撑**：`internal/tenant/postgres_integration_test.go`（真实 PostgreSQL、要求 `w2cpay_api_login` 与干净 schema v19）、`admin_write_http_test.go`、`admin_api_key_write_http_test.go`、`admin_mutation_http_test.go`；SQL 安全测试 `tests/sql/015_…`~`018_admin_api_key_lifecycle_security.sql`。README:554/683 的「HTTP E2E 已通过」由这些 Go 集成测试 + Gin/真实 PG/Redis 支撑（本报告未运行）。

### 一致性判定
**一致。** 8 个受控写 + 6 个只读路由齐备且强校验；对应 DB 函数、create-once 唯一约束、CAS revoke（期望版本）均在迁移 000018-000020 落地。E2E 声称有充分测试代码支撑（未由本报告执行验证）。

---

## 发现的差异 / 风险

### 1.（重点）主线 1：看起来生产就绪、实际被多重门禁的 finality-exact-paid 整套设施
finality-exact-paid 的「生产件」已全部成形却保持关闭：
- coordinator 可执行文件 `cmd/finality-exact-paid-coordinator` + 生产装配 `internal/platform/process/finality_exact_paid_coordinator.go`（注释自称 "sole production assembly"）；
- SQL 源 `internal/finalityauthoritysql/schema56_*.sql`、`schema57_*.sql`（约 40 个单元）；
- 候选迁移 55/56/57 及编译期 SHA 绑定 `internal/platform/migration/candidate_source.go:30-45`；
- compose `finality-exact-paid-cutover` profile 下的 migrate-55/56/57、provisioning、coordinator 服务。

门禁点（任一未满足即无法激活）：`ReleaseSchemaMax=54` 常量与 CLI/Runner 校验、`W2CPAY_ALLOW_SCHEMA5x_*_MIGRATION` 默认 false、`W2CPAY_APPROVED_CANDIDATE_MIGRATION_TARGET` 精确匹配、compose profile 未启用、schema56/57 preflight 的 `55000` 守卫、运行时 `W2CPAY_PAYMENT_RUNTIME_SCHEMA_VERSION=54` tripwire。
**风险/易误读**：`docs/security/h1-…-20260825.md` 的状态块把 coordinator/SQL/角色/迁移源审批全标 `UNASSIGNED`，会让只读文档的人误以为「代码里还没有这些东西」；实际上产物已存在，仅靠部署编排与环境变量默认值维持关闭。若审计只看该文档、不看 compose profile 与环境变量默认值，可能低估「一步之遥即可越过 54 天花板」的操作面。**属于代码超前于该篇文档。**

### 2. 主线 2：v28 matcher 已被重定位为 "legacy-schema54"，该 08-25 文档未反映
`docker-compose.yml:1145` 把 v28 exact matcher 归入 `profiles: ["legacy-schema54"]`，并在 `:1152-1153` 注释称其为「legacy V1 money call chain」、其后继（Schema56）「remains stopped-safe and unwired」。也就是说文档主线 1 描述的 finality-authority 链是意在**取代** v28 matcher 的下一代 money path。这个「现役 legacy vs. 未接线继任者」的关系，以及运行时 `payment_runtime_schema_gate.go` 这道与迁移天花板**解耦**的独立 tripwire（`:6-9` 注释：抬高迁移天花板绝不能隐式激活 legacy money writers），在被核对的 08-25 文档里没有交代。属于**代码/编排信息比文档更丰富**，需要读者结合 compose 与 process 层才能拼出完整现役拓扑。

### 3. 主线 4：租户管理面已超出「8 个受控写」的 A2 描述
除 A2 的 8 个写之外，代码已实现更多管理面受控写（README 亦将其归为后续阶段，但「A2=8 写」的表述容易被当成管理面写操作总量）：
- Webhook endpoint 管理写 5 个：`cmd/api/admin_step_up_actions.go:69-73` + `admin_webhook_endpoint_routes.go:11-15`（create / request-verification / activate / rotate-secret / disable）。
- Witness 凭据轮换管理路由：`cmd/api/admin_witness_credential_routes.go`（`cmd/api` 唯一引用的 finality 相关包）。
提示：谈「受控写总数」时应说明 A2 的 8 写是**租户/API Key 子集**，Webhook/Witness 管理写属于其后阶段，避免把 8 当作管理面写操作的上限。

### 4. 主线 4：E2E「已通过」为静态证据，未经本报告执行
README:554/683 的 HTTP E2E 结论由 `internal/tenant/postgres_integration_test.go` 等集成测试与 `tests/sql/015-018` 支撑；这些是需要真实 PostgreSQL/Redis 的集成测试，而独立的黑盒 `tests/e2e/` 目录当前只含 WooCommerce 场景。本报告仅确认测试代码存在与断言方向，未实际运行，故「已通过」为**基于测试代码的推断**而非本轮实测结果。

### 5. 术语易误读：候选迁移文件已「存在」不等于生产「已应用」
迁移目录中 `000055`–`000057` 物理存在，容易被误读为「已在生产 schema」。实际生产 schema 上限由默认 `migrate up-to 54`（`docker-compose.yml:208`）与 `ReleaseSchemaMax=54` 决定；55-57 仅在候选路径下、满足全部门禁后才可应用。核对时应以「谁调用 UpTo/UpToCandidate + compose 默认 profile/env」为准，而非以「文件是否存在」为准。
