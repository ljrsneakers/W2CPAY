# 后端 Admin 只读端点对抗式安全复审

> 复审对象：W2CPAY（USDT-TRC20 非托管加密支付网关，Go 后端）新交付的 4 组 Admin 只读端点
> （Invoice / Webhook GET / Wallet / Audit）及其共享只读平面。
> 复审性质：**只读安全审查**，仅新建本报告，不改任何源码/测试/迁移。
> 复审日期：2026-09-02。

---

## 一页式结论

**总体可放行（有条件）。未发现任何"阻断"或"高"级安全缺陷。**

4 组端点在最关键的安全维度上都做对了：

- **权限范围强制到位**：范围只从主体授权快照 `authorization.EffectivePermissions()` 经
  `permissionScope(a, "<perm>")` 提取，并作为 `($1::boolean OR id = ANY($2::uuid[]))`
  嵌进**每一条** SQL；查询参数与路径参数**从不**作为授权维度，仅作过滤/分页。
- **字段白名单双重把关成立**：传输结构体本身即白名单（不含内部 UUID/密钥/密文/密钥版本/
  地址派生材料/前后镜像/PII/哈希链材料/metadata 快照），且 SQL 投影从不 SELECT 这些列；
  jsonb 投影链额外用 `DisallowUnknownFields` 严格解码做第三重键集校验。
- **反枚举 404 统一**：越权/不存在一律 404；Wallet 详情"命中 0 或 ≥2 行一律 404"的
  fail-closed 真实成立；父行存在性用 `LEFT JOIN bounded` 信号区分，不泄露跨租户存在性。
- **SQL 注入面为零**：全部参数化占位符，SQL 仅由常量片段拼接，游标先解码为受校验的
  强类型值再绑定。
- **传输/超时/头/fail-closed 齐备**：GET-only（405+Allow）、拒空 body、严格 query 白名单、
  no-store 全分支、超时上下限 100ms–15s 且毫秒对齐、nil 依赖→503。
- **红线合规**：4 组均为只读 `SELECT`，无 `INSERT/UPDATE/DELETE/DDL`，复用 000005 RBAC
  种子中已播种的权限，**未新增任何迁移**，未触资金主线/finality/schema。

**最该先看的问题（均非阻断；F-1/F-2 已于 2026-09-02 落地处置并经 Docker 复验通过，F-3 已文档化——详见各项「处置」块）：**

1. **[中] Audit 游标以可逆 base64url 回传内部审计主键 UUID**，与代码中明文声称的
   "内部 id 绝不以裸 UUID 形态出现在响应中（含不透明游标内）"这一不变量相矛盾；且现有测试
   只校验"裸字符串不出现"，被 base64 编码轻易绕过，给出**虚假保证**。实际可利用性低
   （无任何以 audit id 寻址的端点、UUID 非凭证），故不阻断，但建议按下文二选一处置。
2. **[低] Wallet 列表分页仅以链上 `address` 为排他游标**，当同一 merchant 在不同
   `chain_asset` 下持有**同一地址**且分页边界恰好切分二者时，第二个钱包会被静默跳过
   （完整性缺陷，非泄露/越权）。
3. **[提示] 同地址钱包在详情端点永远不可取（LIMIT 2→count≥2→404 fail-closed）**：这是有意的
   fail-closed 取舍，但会造成"列表可见、详情 404"的运维困惑，建议文档化告知运维方。

第 1 条已采纳方案 A（诚实修正声明+测试）、第 2 条已采纳 keyset `(address, id)` 不透明游标处置，均经 Docker `build+vet+test` 复验通过；本批次现可无条件放行。

---

## 复审范围与方法

逐文件通读下列实现，并交叉核对复用的写路径组件、RBAC 种子、迁移目录与测试断言：

- 共享只读平面：`internal/tenant/admin_read_http.go`
- Invoice：`admin_invoice_read.go`、`postgres_admin_invoice.go`、`admin_invoice_read_http.go`；
  `cmd/api/admin_invoice_routes.go`、`admin_invoice_runtime.go`
- Webhook GET：`admin_webhook_endpoint_read_http.go`、`admin_webhook_endpoint_operations.go`；
  `cmd/api/admin_webhook_endpoint_routes.go`、`admin_webhook_endpoint_runtime.go`；
  复用 `postgres_admin_webhook_endpoint.go`（`ResolveParent`）与
  `internal/webhookendpointpg/postgres.go`（`resolve_endpoint_v2`）
- Wallet：`admin_wallet_read.go`、`postgres_admin_wallet.go`、`admin_wallet_read_http.go`；
  `cmd/api/admin_wallet_routes.go`、`admin_wallet_runtime.go`
- Audit：`admin_audit_read.go`、`postgres_admin_audit.go`、`admin_audit_read_http.go`；
  `cmd/api/admin_audit_routes.go`、`admin_audit_runtime.go`
- 共享工具：`service.go`（`permissionScope`/`normalizeListOptions`/`normalizeRepositoryError`）、
  `postgres.go`（`validateRepositoryCommand`/`validCanonicalUUID`/`copyMerchantIDs`/
  `decodeMetadataJSON`/`postgresReadError`）、`validation.go`、`types.go`、
  `cmd/api/admin_tenant_routes.go`（`adaptAdminTenantHTTPHandler`）

未运行 Docker/构建/测试（按约定避免与并行任务争用）。

---

## 发现清单（按端点组织）

### F-1 [中] Audit：不透明游标可逆回传内部审计主键 UUID，与显式不变量矛盾且测试给出虚假保证

**证据**

- `internal/tenant/admin_audit_read.go:149-152` —
  `encodeAuditCursor` 把 `created_at.UnixMicro() + "." + id`（`id` 为审计行内部 uuid_v7 主键）
  以 `base64.RawURLEncoding` 编码为游标。
- `internal/tenant/postgres_admin_audit.go:139-142` — 每行游标由 `encodeAuditCursor(entry.CreatedAt, id)`
  构造，`id` 取自 `audit_log.id::text`。
- `internal/tenant/admin_audit_read.go:140`（`auditLogPage`）→ `page.NextCursor = rows[limit-1].cursor`，
  随 `Page[AuditLog].NextCursor`（`json:"next_cursor"`）返回客户端。
- 声称的不变量：`admin_audit_read.go:41-46` 与 `:145-152`，以及 `postgres_admin_audit.go:14-19`，
  反复声明内部 `id`"绝不作为响应字段暴露""不以裸 UUID 形态出现在响应中"。
- **虚假保证的测试**：`internal/tenant/admin_audit_read_http_test.go:86-89` 注释写道
  "内部 UUID 也不得以裸值形态出现在响应（包括不透明游标内）"，但断言仅为
  `strings.Contains(body, adminAuditReadTestUUID)` —— 只查**裸字符串**，base64 编码后该子串
  自然不出现，断言恒过；而 `admin_audit_read_http_test.go:92-138`
  `TestAdminAuditReadHTTPListOmitsInternalIdentifiers` 又刻意把该 UUID 塞进游标
  （`encodeAuditCursor(entry.CreatedAt, adminAuditReadTestUUID)`）并断言 `NextCursor` 原样返回。

**问题**：`base64url` 是**编码**而非加密/HMAC，客户端一次解码即可还原内部审计主键 UUID。因此
"内部 id 绝不越出边界"的书面不变量在游标这条路径上不成立，且守护它的测试被编码绕过。

**影响**：**实际可利用性低**。系统中不存在任何以 audit id 寻址的端点，故该 UUID 不构成 IDOR/
枚举向量；uuid_v7 仅泄露创建时间（已由 `created_at` 公开）与随机位，本身非凭证。风险主要是
**声明与实现不一致 + 测试虚假保证**，会误导后续维护者与审计者认为内部 PK 受保护。

**建议修法（二选一，交由三方裁决）**

- 方案 A（保持可逆但纠正声明）：接受"审计 id 以 UUID 形态经游标可逆暴露"这一事实，改写
  `admin_audit_read.go` / `postgres_admin_audit.go` 中"绝不暴露内部 id"的注释为"游标含内部
  keyset id、不作为独立字段但可解码"，并把测试断言改为验证**语义契约**（游标可 round-trip、
  拒绝篡改），而非"裸字符串不出现"。
- 方案 B（真正不可逆）：把游标改为服务端 HMAC/AEAD 封装（对 `created_at||id` 做带密钥的
  MAC 或加密），使客户端无法还原内部 id；或以 `(created_at, 一个非 UUID 的单调 tiebreak)`
  为 keyset，彻底不外带 UUID。这样才与既有不变量真正自洽。

**处置（2026-09-02）——采纳方案 A（诚实修正声明+测试）**

- 判定依据：本端点确无任何以 audit id 寻址的接口，`created_at` 本已公开，uuid_v7 非凭证；
  在 keyset 游标内内嵌 `(created_at, id)` 属标准分页实践。据此选择「纠正声明」而非引入
  HMAC/AEAD——不为一个可利用性低的问题增加密钥管理面。
- 已改 `admin_audit_read.go`：`encodeAuditCursor` 上方注释重写为"游标是可逆 base64url
  keyset 令牌、内嵌内部 keyset id、客户端须当作不透明串、不引入新的可寻址性/身份暴露面"；
  `AuditLog` 与 `List` 的相关注释同步纠正（不再声称 id"绝不出现在游标内"，而是"绝不作为
  独立响应字段暴露"——此为真实成立的不变量）。函数体逻辑未改。
- 已改 `admin_audit_read_http_test.go`：删除被 base64 轻易绕过、恒过的"裸 UUID 子串不出现于
  整个响应体"这一虚假保证断言；改为验证**真实语义契约**——(a) 仅在响应 `data.items` 内断言
  不含任何内部 id 字段；(b) `next_cursor` base64url 解码后精确等于
  `strconv.FormatInt(created_at.UnixMicro)+"."+id` 且 `decodeAuditCursor` round-trip 成立；
  (c) 删除与事实矛盾的"令牌不含 UUID"断言。
- 复验：Docker（golang:1.26.5，`build+vet+test`）两次全绿（run-id 85d9221…、9fe3995…）。

---

### F-2 [低] Wallet：列表分页以链上 `address` 为唯一排他游标，同地址多 chain_asset 场景下可静默跳过钱包

**证据**

- `internal/tenant/postgres_admin_wallet.go:55-74`（`listWalletsSQL`）：`bounded` CTE
  `WHERE ($4::text = '' OR w.address > $4::text) ORDER BY w.address LIMIT $5`。
- `internal/tenant/admin_wallet_read.go:196`（`walletPage`）：`page.NextCursor = 最后一条.Address`。
- 代码自述（`admin_wallet_read.go:27-31`、`postgres_admin_wallet.go:76-80`）：钱包唯一约束为
  `(chain_asset_id, address_canonical)`，同一 merchant **理论上可在两个不同 chain_asset 下持有
  同一地址**。

**问题**：游标为 `w.address` 且用严格 `>` 比较。若某 merchant 存在两条 `address` 相同、
`chain_asset` 不同的钱包，且分页 `limit` 边界恰落在这对之间（第一条入本页，NextCursor=该地址），
下一页 `w.address > '<该地址>'` 会把**第二条同地址钱包整体跳过**，使其不出现在任何页。

**影响**：读取完整性缺陷，**非泄露、非越权**（属"少显示"而非"多显示"，方向上是 fail-safe）。
触发需要"同 merchant 同地址跨 chain_asset"这一退化数据条件，概率低。

**建议修法**：把 keyset 游标扩展为在 SQL 层稳定唯一的组合（例如
`(w.address, w.assignment_sequence)` 或 `(w.address, w.chain_asset_id)`），
`ORDER BY` 与行值比较同步扩展，保证同地址多行不被 `>` 跳过。传输层仍可只暴露 `address`，
或改用不可逆游标承载复合位置。

**处置（2026-09-02）——采纳 keyset `(address, id)` 不透明游标**

- tiebreak 选择：本报告原建议的 `(address, assignment_sequence)` 经核实**不成立**——
  `assignment_sequence`（`migrations/000002_core_schema.up.sql:425`，`bigint DEFAULT 0`，
  **无唯一约束**）不能构成确定性全序，同值仍会漏项；`chain_asset_id` 为内部 UUID，外带即
  违反白名单。最终选用 `wallet.wallets` 主键 `id`（uuid_v7，全局唯一，`:401`）作 tiebreak，
  构成真正的确定性全序。
- 白名单保持：`id` **仅**编入不透明 base64url 游标，**绝不**进入 `Wallet` 结构体或
  `walletReadObject`（jsonb 投影一字未改）——镜像审计端点 `(created_at, id)` 范式。
- 已改 `postgres_admin_wallet.go`：`listWalletsSQL` 改为行值比较
  `(w.address, w.id) > ($5::text, $6::uuid)` + `ORDER BY w.address, w.id`；`bounded` 额外取
  `w.address`、`w.id::text` 为独立列供排序与逐行游标编码（外层按 `cursor_address, cursor_id`
  NULLS LAST 排序保持确定性）；保留 `authorized_merchant LEFT JOIN bounded` 的 404-vs-空列表
  语义；`ListWallets` 返回 `[]walletRow`（投影+游标配对），首页 noCursor 短路 + 合法 nil-uuid
  哨兵保证 `::uuid` 转换不报错。
- 已改 `admin_wallet_read.go`：新增 `walletCursor`/`walletRow` 与
  `encodeWalletCursor`/`decodeWalletCursor`/`validWalletCursor`（严格解码，畸形→
  `ErrInvalidRequest`/400，不 panic，复用 `validCanonicalUUID`）；`List` 改用 `validWalletCursor`
  校验并 `decodeWalletCursorOptional` 解码游标；`walletPage` 取 `rows[limit-1].cursor` 为
  `NextCursor`。
- 已改 `admin_wallet_read_http_test.go`：列表测试 `NextCursor` 改真实编码令牌并断言回显；新增
  `TestAdminWalletCursorRoundTrip`、`TestAdminWalletCursorRejectsMalformed`（含大写 UUID/缺段/
  非 base64 等畸形用例）。
- 前端：`web/admin`（`api/wallets.ts`、`views/wallets/WalletListView.vue`）仅注释同步——cursor
  一贯不透明透传、逻辑零改；`vue-tsc --noEmit` 通过。
- 复验：Docker `build+vet+test` 全绿（run-id 9fe3995…）。

---

### F-3 [提示] Wallet：同地址钱包在详情端点永久不可取（fail-closed 404），建议文档化

**证据**

- `internal/tenant/postgres_admin_wallet.go:81-89`（`getWalletSQL`）`LIMIT 2` +
  `:216-238` `if count != 1 { return ErrNotFound }`。

**问题**：与 F-2 同一退化条件下，同地址两条钱包在**列表**可见，但**详情** `(merchant_no, address)`
命中 2 行→歧义→404。即"列表能看到、详情点不开"。

**影响**：无安全影响（fail-closed 是正确取舍，避免歧义地返回错误的钱包）。仅为运维可用性/直觉困扰。

**建议**：在运维手册/接口文档中注明该 fail-closed 语义；若需可取，未来可引入公开的
per-wallet 引用键（如 `wallet_no`）作为详情寻址维度（属产品演进，非本次安全项）。

**处置（2026-09-02）——有意 fail-closed，文档化保留**

- 该 fail-closed（同地址歧义→404）是正确的安全取舍，予以保留。`getWalletSQL` 注释
  （`postgres_admin_wallet.go`）已明确"命中 0 或 ≥2 行均按 404 处理"的语义。运维手册层面的
  告知另行排期（非本次安全项）。
- 注：F-2 修复后**列表**分页不再漏项；但同地址两条钱包在**详情**端点仍按址歧义返回 404
  （列表可见、详情点不开），与本条语义一致——这是 fail-closed 而非回归。

---

## 逐项审查清单核对（证据留痕）

### 1. 字段白名单泄漏 —— 通过

- **Invoice**：传输模型 `Invoice` / `InvoiceStatusHistoryEntry`（`admin_invoice_read.go:27-69`）
  不含 `id/merchant_id/store_id/wallet_id/chain_asset_id/payment_intent_id/
  exchange_rate_quote_id/supersedes_invoice_id/checkout_token_*/payment_address_canonical/
  client_ip/metadata_snapshot`；SQL 投影 `invoiceReadColumns`（`postgres_admin_invoice.go:19-46`）
  逐列白名单，`payment_id` 取自 `intent.payment_id`（公共引用，非内部 UUID）。状态历史刻意排除
  `cause_id/actor_user_id/snapshot`（`admin_invoice_read.go:57-59`，SQL `:78-87` 仅 build 白名单键）。
- **Wallet**：`Wallet`（`admin_wallet_read.go:32-59`）不含 `id/merchant_id/chain_asset_id/
  address_canonical/quarantine_reason`；`walletReadObject`（`postgres_admin_wallet.go:22-49`）
  同一份键集，`merchant_no` 取自 `merchant.merchants` 公共引用。
- **Audit**：`AuditLog`（`admin_audit_read.go:31-37`）仅
  `action/resource_type/actor_type/reason/created_at`；SQL（`postgres_admin_audit.go:26-41`）
  排除 `id/user_id/merchant_id/store_id/resource_id/mfa_step_up_id/old_data/new_data/
  ip_address/user_agent/request_id/prev_hash/entry_hash`；`actor_type` 仅由
  `(user_id IS NOT NULL)` 派生，不回传用户身份。（唯一例外见 F-1：`id` 经游标可逆外带。）
- **Webhook GET**：`projectAdminWebhookEndpointRead`（`admin_webhook_endpoint_read_http.go:92-110`）
  为**显式结构体字面量**，仅
  `endpoint_no/url/description/status/is_default/secret_version/version`，剔除
  `id/merchant_id/store_id/created_at/updated_at`；`webhookendpoint.Endpoint`
  （`internal/webhookendpoint/types.go:35-42`）根本不含明文密钥（密钥只活在独立的
  `SecretResult.Secret`），且投影与写路径 `writeAdminWebhookEndpointResult`
  （`admin_webhook_endpoint_http.go:248-262`）逐字一致。
- **双重把关**：jsonb 投影链（Wallet/Invoice 状态历史/Store/APIKey）经
  `decodeMetadataJSON` + `DisallowUnknownFields` + 单值断言（`postgres.go:664-680`）做第三重键集校验；
  Invoice/Audit 用位置化 `Scan` 严格对齐显式列表，列数不符即 scan 报错→503。

### 2. 权限范围强制 —— 通过

- `permissionScope`（`service.go:305-340`）只遍历 `authorization.EffectivePermissions()`，按精确
  `permission` 聚合 `Platform`/`Merchant` 授予，去重排序；无任何授予→`ErrForbidden`。
- `AuthorizationScope`（`types.go:83-91`）带**未导出** `trusted` 标记，包外无法伪造平台级能力；
  `validateRepositoryCommand`（`postgres.go:602-625`）复核 `trusted` 且逐个 `validCanonicalUUID`
  校验 merchant UUID，空范围 fail-closed→`ErrForbidden`。
- 范围嵌进每条 SQL（`($1::boolean OR id = ANY(($2::text[])::uuid[]))`）：见
  `postgres_admin_invoice.go:53/64/75`、`postgres_admin_wallet.go:60/88`、
  `postgres_admin_audit.go:35`、`postgres_admin_webhook_endpoint.go:30`。
- 路径参数（`merchant_no/store_no/address/invoice_no/endpoint_no`）仅作 `$3/$4` 过滤谓词，
  查询参数仅 `limit/cursor`——**均非授权维度**。越权路径参数在 `authorized_*` CTE 内被范围裁掉→
  0 行→404（下条）。

### 3. 反枚举 404 —— 通过

- 服务层无匹配统一 `ErrNotFound`→404（`writeAdminReadServiceError`，`admin_read_http.go:418-424`）。
- 子资源存在性用父行信号避免枚举：`listInvoiceStatusHistorySQL`/`listWalletsSQL`/`listStoresSQL`/
  `listAPIKeysSQL` 以 `authorized_* LEFT JOIN bounded`，`!foundParent → ErrNotFound`
  （`postgres_admin_invoice.go:241-267`、`postgres_admin_wallet.go:150-178`）。
- **Wallet 详情 fail-closed 成立**：`getWalletSQL LIMIT 2` + `count != 1 → ErrNotFound`
  （`postgres_admin_wallet.go:212-238`），命中 0 或 ≥2 行皆 404。
- **Audit 无详情端点的取舍合理**：`admin_audit_read_http.go:11-18` 说明——审计表无非 UUID 公开
  引用列，提供"按引用取单条"会被迫把内部 UUID 主键作路径参数暴露，故只做列表；游标范围在 SQL 内
  约束，不构成枚举向量。取舍正确。
- 403 仅反映**调用方自身**缺该权限（`permissionScope→ErrForbidden`），与任何资源身份无关，
  不构成"存在但无权 vs 不存在"的区分信道。

### 4. 传输/超时/头/fail-closed —— 通过

- GET-only：`validateAdminReadTransport`（`admin_read_http.go:350-376`）非 GET→405 且设 `Allow: GET`。
- 拒非空 body：`emptyAdminReadHTTPRequestBody`（`:378-387`）1 字节探针，非 EOF 空→400（fail-closed）。
- 严格 query：`validateAdminReadListRequest`（`:289-334`）只允许单值 `limit`(1..100，规范正十进制)
  与 `cursor`(非空、≤128、已 trim)，多余/重复/多值一律 400；详情端点 `RawQuery != "" → 400`。
- 头齐全：`setAdminReadHTTPHeaders`（`:512-518`）`Cache-Control: no-store`、`Pragma: no-cache`、
  `X-Content-Type-Options: nosniff`、JSON content-type；校验器入口与所有 `write*Success/Error`
  分支均调用，**全分支覆盖**。
- 超时上下限：构造期与运行期双查 `100ms ≤ t ≤ 15s` 且 `t % 1ms == 0`
  （`admin_read_http.go:96-99/520-533`，各专用 handler 同构）。
- fail-closed 构造：nil service/principals/handler、已取消 context 均→503
  （`New*` 与 `usable*` 系列）。

### 5. SQL 注入面 —— 通过

- 全部占位符参数化；SQL 常量仅由**其它常量**片段拼接（如 `invoiceReadColumns`、`walletReadObject`），
  无任何用户输入进入 SQL 文本。
- 游标/limit 严格解析后再绑定：Audit base64url 令牌
  （`decodeAuditCursor`，`admin_audit_read.go:164-193`：≤128、base64 解码、首个 `.` 切分、微秒正整数
  无前导零、`ParseInt` 溢出即拒、`validCanonicalUUID` 小写 hex）；Invoice 状态历史游标为规范正整数
  `invoice_version`（`:317-330`，19 位 + `ParseInt` 兜底溢出）；`validCanonicalUUID`
  （`postgres.go:627-645`）强制 36 位小写规范形；merchant/store/address 引用形态校验
  （`validation.go`、`admin_wallet_read.go:205-215`）。
- 哨兵值 `auditCursorSentinelID` 为合法 UUID 常量，仅在 noCursor 短路时占位，不参与比较。

### 6. 红线合规 —— 通过

- 4 组文件均只含只读 `SELECT`（`grep` 未发现 `INSERT/UPDATE/DELETE/DDL/FOR UPDATE`）。
- 权限已在 `migrations/000005_rbac_seed.up.sql` 播种（`invoice.read:19`、`wallet.read:22`、
  `webhook.read:24`、`audit.read:29` 及角色映射），**本批次无新增迁移**。
- 复用既有表/函数：Webhook 读复用已 GRANT 的 `webhook.resolve_endpoint_v2`
  （`internal/webhookendpointpg/postgres.go:29/111-116`）与写路径 `ResolveParent`
  （`postgres_admin_webhook_endpoint.go:22-35`），未新增 SQL/迁移。
- 未触资金主线/finality/cumulative funding/schema：迁移目录现存至 `000057`，但 `55–57`
  （outbox/finality authority/exact-paid cutover）及 `52–54`（cumulative funding/v3 evidence）
  均属**其它并行工作流**，与本 4 组只读端点无关；本批次对 schema 版本零贡献。

### 7. 一致性（自实现 serveAuthorized vs 共享平面）—— 等价，无偏离

- Invoice/Wallet/Audit 各自的 `serveAuthorized`
  （`admin_invoice_read_http.go:107-136`、`admin_wallet_read_http.go:91-120`、
  `admin_audit_read_http.go:66-95`）与共享
  `AdminReadHTTPHandler.serveAuthorized`（`admin_read_http.go:238-287`）**控制流逐分支等价**：
  `writer==nil` 早退 → `!usable||op==nil`→503 → 主体解析失败→503（不区分原因） →
  受限 context → `operation` 错误经 `writeAdminReadServiceError` 统一映射 →
  运行后 `ctx.Err()||r.Context().Err()`→503 → 成功 `writeAdminReadHTTPSuccess`。
- **无遗漏 no-store 头**：所有出口都走 `writeAdminReadHTTPError/Success`（内部 `setAdminReadHTTPHeaders`），
  且校验器入口已先行设头。**无遗漏错误映射分支**：四类 `ErrInvalidRequest/ErrForbidden/
  ErrNotFound/其它→503` 全覆盖。
- Webhook 读为内联版（`admin_webhook_endpoint_read_http.go:41-75`），流程同构，额外
  `endpoint.EndpointNo != endpointNo → 503` 为纵深防御（服务层已保证一致，见
  `admin_webhook_endpoint_operations.go:217-219`）。
- Webhook 读错误经 `translateAdminWebhookEndpointReadError`
  （`admin_webhook_endpoint_operations.go:228-237`）把领域层 `ErrConflict`（no-rows）归一为
  `ErrNotFound`（404），既符合直觉又反枚举；`ResolveParent` 越权/不存在经 `postgresReadError`→
  `ErrNotFound`→404。只读语义刻意不施加写路径的 `ACTIVE` 状态闸门（`:208-212`），允许查询
  `DISABLED/PENDING_VERIFY` 端点，属合理设计。

---

## 附：未发现的问题（对抗式否证记录）

- 未发现任何"查询/路径参数被当作授权范围"的路径。
- 未发现任何字符串拼接进 SQL / 未参数化输入。
- 未发现密钥/密文/密钥版本(secret ciphertext/nonce/hash)/地址派生材料/哈希链/前后镜像/
  client_ip/user_agent 经任一端点越出边界（Webhook `secret_version` 仅为版本号 int32，非密钥）。
- 未发现 403/404 时序或信道差异可用于跨租户枚举。
- 未发现 no-store 头或错误映射在任一错误分支缺失。
- 未发现构造/运行期 nil 依赖导致的非 fail-closed 行为。

---

## 结论

**未发现阻断级或高危问题。** 三项发现均已于 2026-09-02 处置：

- **F-1（中）** 已采纳方案 A——纠正"内部 id 绝不越界"的失准声明，并以真实语义契约测试
  （items 无内部 id + 游标 round-trip）取代被 base64 绕过的虚假保证；游标可逆外带 keyset id
  属标准实践，无以 id 寻址的接口、uuid_v7 非凭证，故不引入 HMAC/AEAD。
- **F-2（低）** 已采纳 keyset `(address, id)` 不透明游标，彻底消除同地址跨 chain_asset 漏项；
  tiebreak 选 uuid_v7 主键 `id`（仅存于游标、绝不进响应），原建议的 `assignment_sequence`
  经核实无唯一约束、不能构成全序，已否决。
- **F-3（提示）** 为有意 fail-closed，已文档化保留。

三项处置仅动既有读端点的 3 个后端文件（`admin_wallet_read.go`、`postgres_admin_wallet.go`、
`admin_wallet_read_http_test.go`）+ 审计端点 2 文件的注释/测试 + 前端 2 文件注释，**未新增任何
迁移、未触资金主线/finality/matcher/coordinator/cumulative funding/schema、未新增 RBAC**，
经 Docker `build+vet+test` 两次全绿、前端 `vue-tsc --noEmit` 通过复验。**本 4 组只读端点现可
无条件放行。**
