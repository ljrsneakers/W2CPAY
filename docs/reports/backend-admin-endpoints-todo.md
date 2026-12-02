# 后端缺失 Admin HTTP 端点清单（A3 / A5 / A6）

> 目的：解除 Admin 前端在 A3（Currency/Rate/Wallet/Invoice）与 A5（Blockchain
> Transaction / Watcher / Matcher / Finality）以及 A6（Webhook 读）领域的对接阻塞。
> 本文件**只做调研 + 任务清单**，不改任何后端代码、不新增路由。
>
> 证据口径：以 `cmd/api/main.go` 实际 `Register*` 调用为准判断"是否挂载"；以
> `internal/**` 的 Go service/repo（非 `_test.go`）与 `migrations/**` SQL 判断
> "是否有底层能力"。证据不足处标注"待确认"。
>
> 关联文档：`docs/reports/admin-web-implementation-plan.md`（前端任务分解与已挂载
> 端点基线）、`docs/architecture/04-api-and-state-machine.md` §5.1/§5.2/§5.3（后端
> 目标 HTTP 契约的权威命名与状态）。

---

## 进度快照（2026-09-02 更新）

> 本次为**增量核对与状态收敛**，未改任何源码/迁移、未跑构建。判定口径：
> `cmd/api/main.go` 有对应 `Register...Routes(...)` 调用即视为"已接线"。

- **已完成 4 组只读端点（共 7 条 GET），均"已接线 + Docker 验证"**：Invoice
  （`invoice.read`）、Wallet（`wallet.read`）、Webhook 单条（`webhook.read`）、
  Audit（`audit.read`）。逐条端点与路由文件佐证见下方 §1「已挂载端点基线」及
  §2.3 / §2.4 / §4；剩余端点的二分类见新增的 §9。
- **免迁移剩余只读面：已基本覆盖完毕。** 四把已种子读权限
  （`invoice.read`/`wallet.read`/`webhook.read`/`audit.read`）对应的只读面已全部
  落地。仅剩 **A3-I4（`/payment-intents`）** 与 **A5-M1（`/invoices/{no}/allocations`）**
  两项可复用 `invoice.read` 免迁移推进（相关表 `w2cpay_api` 的 SELECT 授权均已具备）。
  详见 §9.1。
- **红线待授权（需迁移 / 新增权限或 GRANT，未经用户显式授权不得动迁移）**：
  Blockchain 只读（缺 `blockchain.*` 权限）、Currency 只读（缺 `currency.*`）、Rate 只读
  （缺 `rate.*` 且 registry 未 wiring）、Webhook 事件/投递/列表（缺 `w2cpay_api` 直读
  GRANT + 需新 DB 函数）、以及全部写/操作端点。详见 §9.2 与 §7。

---

## 0. 关键结论（先读）

1. **后端 Admin 面现已挂载 9 个路由组**（`cmd/api/main.go:196-226`）：Auth、
   Protected(`/me`)、Step-up、Tenant(Merchant/Store/API-Key)、Webhook-Endpoint（写
   生命周期 + 单条读）、**Invoice 只读**、**Wallet 只读**、**Audit 只读**。
   > 更新（2026-09-02）：原文"只挂载 5 组、A3/A5/A6 读端点几乎全部未挂载"已过时。
   > 现 Invoice/Wallet/Audit 三组只读端点与 Webhook 单条读均已接线并 Docker 验证
   > （`main.go:217/220/223/226`）；A3/A5/A6 仍缺的读端点见 §9.1（免迁移剩余）与
   > §9.2（红线待授权）。
   > 更新（2026-09-13）：只读面进一步扩至 payment-intents/invoice-allocations/
   > manual-review-cases（复用 `invoice.read`）与 **Currency/Chain-asset 注册表
   > （复用 `setting.read` + 平台范围断言，A3-C1/C2）**，均零迁移、走 `readonlyPool`、
   > `RegisterAdmin{Currency,ChainAsset}Routes` 已接线并 Docker 全绿。

2. **一个重要的成本修正**：不能把 A3/A5 简单理解为"后端逻辑都已实现，只差挂路由"。
   经代码核对，后端在这两个领域大量实现的是**后台 worker / 结算引擎 / 领域库**
   （watcher、matcher、reconciler、rate-ingestor、invoice-expiry、finality 结算），
   它们对相关表主要是**写入 / 领域计算**路径。**面向 Admin 的"只读查询函数"在
   多数情况下并不存在**，需要新增 `SELECT` 查询 + repo + service + handler + 路由。
   因此工作量分层如下（本文每条任务给出所属类别）：
   - **【已就绪-仅缺挂载】** service/handler/DB 函数都在，只差 HTTP 路由 → 小工作量。
     全清单中**只有极少数**属于此类（最典型：Webhook Endpoint 单条读 `Resolve`）。
   - **【仅有表-需建服务】** 只有 DB 表 + worker 写入路径，**无 admin 只读查询** →
     需先补 repo/service 层，再挂 handler → 中/大工作量。A3/A5 的多数只读端点属此类。
   - **【受管控-需安全评审】** 触及资金主线 / finality 授权链的写操作 → 单独安全
     评审，**不在本清单直接实现范围内**。

3. **RBAC 种子已预留读权限**（`migrations/000005_rbac_seed.up.sql`）：已存在
   `invoice.read`、`wallet.read`、`wallet.write`、`webhook.read`、`audit.read`、
   `invoice.manual_confirm`、`setting.read` 等权限字符串；但**没有** `currency.*` /
   `rate.*` / `blockchain.*` / `chain.*` 权限。即 Invoice/Wallet/Webhook 读端点可直接
   复用已种子的权限。
   > 更新（2026-09-13）：Currency/Chain-asset 读（A3-C1/C2）**已上线**，改为复用
   > `setting.read`（platform-only 权限，`000005:106` 将 `setting.%` 排除出
   > MERCHANT_ADMIN，合法持有者恒为平台范围）+ 服务层平台范围断言，**零迁移、
   > 不新增 `currency.*`**。Rate/Blockchain 读端点仍需新增权限定义（红线）。

4. **两个"定义了但没跑起来"的授权入口**（现有基线的既有 gap，非本次新增）：
   - `RegisterAdminWitnessCredentialRoutes`（`cmd/api/admin_witness_credential_routes.go:27`）
     已实现并有测试，但 **`main.go` 从未调用**，运行时不存在
     `POST /api/admin/v1/platform/witness-credentials/actions/rotate`。属平台
     finality 运维，**受管控**。
   - `invoice.resolve_no_valid_payment`（详见 §3 A5-W5）：Step-up registry 条目
     （`cmd/api/admin_step_up_actions.go:17/21`）+ 完整 HTTP handler + service
     （`internal/manualreviewresolution/*`）都已实现，但该包**自我声明为"故意不
     注册的候选边界"**，`cmd/` 无任何引用，且**没有 postgres 仓储实现**（DB 授权
     被刻意收窄）。属受管控。

---

## 1. 已挂载端点基线（简表）

> 全部在 `/api/admin/v1/` 前缀下；路径参数以 `{...}` 表示。以 `cmd/api/main.go`
> 实际注册为准。

**认证 / 会话 / Step-up（8）** — `admin_auth_routes.go` / `admin_protected_routes.go` / `admin_step_up_routes.go`

| Method | Path |
|---|---|
| GET | `/auth/csrf` |
| POST | `/auth/login` |
| POST | `/auth/mfa/verify` |
| POST | `/auth/refresh` |
| POST | `/auth/logout` |
| GET | `/me` |
| POST | `/auth/step-up-challenges` |
| POST | `/auth/step-up-challenges/verify` |

**Merchant / Store / API-Key（14）** — `admin_tenant_routes.go`

| Method | Path | 权限 |
|---|---|---|
| GET / POST | `/merchants` | `merchant.read` / `merchant.write`(Step-up) |
| GET / PUT | `/merchants/{merchant_no}` | `merchant.read` / `merchant.write`(Step-up+CAS) |
| POST | `/merchants/{merchant_no}/actions/activate` | `merchant.write` Platform(Step-up+CAS) |
| GET / POST | `/merchants/{merchant_no}/stores` | `store.read` / `store.write`(Step-up) |
| GET / PUT | `/merchants/{merchant_no}/stores/{store_no}` | `store.read` / `store.write`(Step-up+CAS) |
| POST | `/merchants/{merchant_no}/stores/{store_no}/actions/activate` | `store.write`(Step-up+CAS) |
| GET / POST | `.../stores/{store_no}/api-keys` | `api_key.read` / `api_key.create`(Step-up) |
| GET | `.../api-keys/{key_id}` | `api_key.read` |
| POST | `.../api-keys/{key_id}/actions/revoke` | `api_key.revoke`(Step-up+CAS) |

**Webhook Endpoint 写生命周期（5）+ 单条读（1 GET，`webhook.read`）** — `admin_webhook_endpoint_routes.go`

| Method | Path |
|---|---|
| **GET** | **`.../stores/{store_no}/webhook-endpoints/{endpoint_no}`（`admin_webhook_endpoint_routes.go:42`，✅ 已完成）** |
| POST | `.../stores/{store_no}/webhook-endpoints`（create） |
| POST | `.../webhook-endpoints/{endpoint_no}/actions/request-verification` |
| POST | `.../webhook-endpoints/{endpoint_no}/actions/activate` |
| POST | `.../webhook-endpoints/{endpoint_no}/actions/rotate-secret` |
| POST | `.../webhook-endpoints/{endpoint_no}/actions/disable` |

**Invoice 只读（3 GET，`invoice.read`，✅ 已完成：已接线 + Docker 验证）** — `admin_invoice_routes.go` + `admin_invoice_runtime.go`（`main.go:220`；repo/service `internal/tenant`：`NewPostgresInvoiceRepository`/`NewAdminInvoiceService`/`NewAdminInvoiceReadHTTPHandler`，runtime 自述"不引入任何新的数据依赖、不新增迁移"）

| Method | Path |
|---|---|
| GET | `/api/admin/v1/invoices` |
| GET | `/api/admin/v1/invoices/{invoice_no}` |
| GET | `/api/admin/v1/invoices/{invoice_no}/status-history` |

**Wallet 只读（2 GET，`wallet.read`，✅ 已完成：已接线 + Docker 验证）** — `admin_wallet_routes.go` + `admin_wallet_runtime.go`（`main.go:223`；钱包为 merchant 归属资源，以链上 `address` 作公开引用）

| Method | Path |
|---|---|
| GET | `/api/admin/v1/merchants/{merchant_no}/wallets` |
| GET | `/api/admin/v1/merchants/{merchant_no}/wallets/{address}` |

**Audit 只读（1 GET，`audit.read`，✅ 已完成：已接线 + Docker 验证）** — `admin_audit_routes.go` + `admin_audit_runtime.go`（`main.go:226`）

| Method | Path |
|---|---|
| GET | `/api/admin/v1/audit-logs` |

**运维健康（非 `/api/admin` 前缀，公共）** — `internal/health/health.go:48-52`：
`GET /health`、`/health/live`、`/health/ready`、`/health/database`、`/health/redis`。

**基线合计：34 个 admin 端点**（8 + 14 + 6 + 3 + 2 + 1，其中 Webhook 6 = 5 写 + 1 读；
新增 Invoice 读 3 / Wallet 读 2 / Audit 读 1）+ 5 个 health。
> 原文为"27 个（8 + 14 + 5）"，本轮新增 4 组只读端点（7 条 GET）后更新为 34。

**定义了但未挂载**：`RegisterAdminWitnessCredentialRoutes`（见 §0.4）。

---

## 2. A3 缺失端点清单（Currency / Rate / Wallet / Invoice）

> 就绪度图例：🟢【已就绪-仅缺挂载】 / 🟡【仅有表-需建服务】 / 🔴【受管控-需安全评审】。
> 工作量：小 / 中 / 大。除特别说明外均为只读（GET），复用游标分页与统一 404。

### 2.1 Currency（计价币种）

| # | 建议 Method + Path | 读/写 | 用途 | 底层能力证据 | Step-up/CAS | 就绪度 | 工作量 | 解除的前端阻塞 |
|---|---|---|---|---|---|---|---|---|
| A3-C1 | GET `/api/admin/v1/currencies` | 读 | 计价币种列表（code/kind/status/decimals） | ✅ **已实现**（复用 `setting.read`，零迁移）：`internal/tenant/admin_currency_read.go`（+`_http`/`postgres_admin_currency.go`）+ `cmd/api/admin_currency_{routes,runtime}.go`，走 `readonlyPool`（`pricing.currencies` 全表 SELECT `000004:112`）。币种为全局平台引用数据（无 merchant 维度）→ 服务层在 `permissionScope(setting.read)` 上追加 **平台范围断言**（仅 merchant 范围 fail-closed ErrForbidden）；白名单投影不含内部 UUID/metadata | 否 | ✅ | — | ADM-101 |
| A3-C2 | GET `/api/admin/v1/chain-assets` | 读 | 受信链上资产（network/asset/token_standard） | ✅ **已实现**（复用 `setting.read`，零迁移）：`internal/tenant/admin_chain_asset_read.go`（+`_http`/`postgres_admin_chain_asset.go`）+ `cmd/api/admin_chain_asset_{routes,runtime}.go`，走 `readonlyPool`（`chain.chain_assets` 全表 SELECT `000004:117`；INNER JOIN `pricing.currencies` 暴露公共 `currency_code`）。同为全局平台引用 → 同款平台范围断言。keyset 游标以内部 id 构造不透明令牌（复合自然键 chain_id 可超 128 字符 cursor 上限，故不入游标）；投影排除 id/currency_id/contract_address_canonical | 否 | ✅ | — | ADM-101 |
| A3-C3 | POST `/currencies` + `/currencies/{code}/actions/{enable\|disable}` | 写 | 币种注册与启停 | 仅有表，无 create/update service | 需 Step-up | 🔴/🟡 | 中 | ADM-101 |

注：Currency/Chain-asset **读**已上线并 Docker 全绿——**复用已种子的 `setting.read`（零迁移、零新 RBAC 权限）**，以"平台范围断言"取代原计划的 `currency.*` 新权限种子（后者需迁移=红线）。写端点（A3-C3）仍需新 DB 函数 + Step-up，属红线。

### 2.2 Rate（汇率 / 报价源 / rate pair）

| # | 建议 Method + Path | 读/写 | 用途 | 底层能力证据 | Step-up/CAS | 就绪度 | 工作量 | 解除的前端阻塞 |
|---|---|---|---|---|---|---|---|---|
| A3-R1（配置部分）✅ | GET `/api/admin/v1/rate-sources` | 读 | 报价源静态配置（名称/kind/受信域/状态/配置版本） | **✅ 已上线（零迁移）**：净新增 Go 只读端点读 `pricing.rate_providers`。复用 `setting.read`（platform-only）+ 服务层平台范围断言（rate_providers 无 merchant_id，属平台级受信来源配置）。走 readonlyPool（`000024:2185-2198` 持 rate_providers **列级** SELECT，**不含任何密钥列**——凭证引用/指纹/TLS SPKI 在 `rate_provider_endpoints` 上且被其授权排除）。投影白名单：`provider_code`（明文 keyset 游标，公共唯一码）/`display_name`/`trust_domain`/`provider_type`/`status`/`status_reason_code`（COALESCE 空）/`config_version`/`created_at`/`updated_at`/`status_changed_at`；排除 id（内部 UUID）与 `public_metadata`（自由 jsonb）。文件 `internal/tenant/{admin_rate_source_read,postgres_admin_rate_source,admin_rate_source_read_http}.go` + `cmd/api/admin_rate_source_{routes,runtime}.go` + 2 测试；main.go 已建 runtime + 注册路由。**残留**：live 健康快照（`Registry.Health()`，`internal/rates/registry.go`）属运行时态、需先把 registry 接入 API 进程（§8.6）——非 DB 读、非迁移/权限门，属另一实现议题。**per-provider endpoint 配置 `rate_provider_endpoints`（1:N）刻意不并入**本 provider 注册表列表（属 endpoint 维度子资源，另议） | 否 | ✅（配置已上线；健康快照仍需 wiring） | 中 | ADM-101 |
| ~~A3-R2~~ ✅ | GET `/api/admin/v1/rate-pairs` | 读 | Platform 绝对 min/max、来源数/偏差、markup 上限、配置版本 | **✅ 已上线（零迁移）**：净新增 Go 只读端点读 `pricing.exchange_rate_pairs`（该表全字段覆盖本行描述：`min_rate`/`max_rate`、`min_source_count`/`max_source_deviation_bps`、`max_total_markup_bps`、`config_version`）。复用 `setting.read`（platform-only）+ 服务层平台范围断言（汇率对是平台定价/风控**配置**，与币种/链上资产同属平台引用/配置表一类）。走 readonlyPool（`000004:112` 持 exchange_rate_pairs/currencies 全表 SELECT、`:117` chain_assets），双 INNER JOIN 暴露 `pricing_currency_code` 与支付资产 `network`/`chain_id`/`asset_code`；内部 id 走不透明游标。文件 `internal/tenant/{admin_rate_pair_read,postgres_admin_rate_pair,admin_rate_pair_read_http}.go` + `cmd/api/admin_rate_pair_{routes,runtime}.go` + 2 测试；main.go 已建 runtime + 注册路由。**per-provider 加价映射 `pricing.rate_provider_pair_configs`（1:N）刻意不并入**——属 provider 维度、随 A3-R1 provider 注册表交付（该表亦已 `000024:2221` readonly 授权） | 否 | ✅ | 中 | ADM-101 |
| A3-R3 | GET `/api/admin/v1/rate-quotes` | 读 | 行情与 Invoice 报价快照 | ✅ **已上线（2026-09-13）**：读表 `pricing.exchange_rate_quotes`，走 `w2cpay_readonly`（列级 SELECT `000004:136-143`，**排除 `source_rates` jsonb 原始载荷**；`currencies`/`chain_assets` 全表 SELECT）。授权复用平台范围 `setting.read`+平台断言（报价台账无 `merchant_id`），**零迁移零新权限**。双 INNER JOIN 暴露 `pricing_currency_code`+支付资产 `payment_network/chain_id/asset_code`；金额/汇率 `::text` 保精度；`consumed_at` 可空（`*time.Time`+omitempty）；keyset 不透明游标以内部 id **降序**（uuid_v7 → 最新优先）。投影排除全部内部 UUID。主线 Docker `./internal/tenant/`+`./cmd/api/` build+vet+test 全绿、gofmt 净。注：**发票维度**报价已由既有 `admin_quote_read`（invoice.read，按 invoice_no 1:1）覆盖，本行是**全局报价注册表**列表、与之不同 | 否 | ✅ | 中 | ADM-101 |
| （已存在但非 admin） | — | 读 | 支付意图锁定报价 | `internal/paymentintentquote/postgres.go`（`Provider.Quote`→`prepare_payment_intent_quote_candidate_v1`），仅在**商户侧** `POST /api/v1/payment-intents` 创建流程内触达（`cmd/api/payment_intent_runtime.go:49`） | — | — | — | — |

注（**订正 2026-09-13**）：原判"Rate 读缺权限定义 = 红线"已**部分溶解**——Rate 的**引用/配置表**（`exchange_rate_pairs`、`rate_providers`、`rate_provider_endpoints`、`rate_provider_pair_configs`、`exchange_rate_quotes`）均已对 `w2cpay_readonly` 授 SELECT（`000004:112/136` + `000024:2185/2200/2221`），故其**读授权可复用平台范围的 `setting.read`**（汇率配置属平台设置），无需新增 `rate.*` 种子、零迁移。**A3-R2 + A3-R1（静态 provider 配置）+ A3-R3（全局报价台账）已据此上线**（残留仅 A3-R1 的 live 健康快照需 registry wiring）。至此 Rate 域**免迁移只读面已饱和**（引用/配置/报价台账全覆盖）。Rate-source/pair **写**（配置管理）仍属平台级、影响资金计价 → 🔴 受管控，本清单不展开。

### 2.3 Wallet（收款钱包 / 授权 / 容量 / 健康）

> **重大发现**：钱包域**没有任何 admin service**。`wallet.wallets` 等表功能非常完整
> （status/health/ownership/compliance/limit/capacity，见 `migrations/000002:400`），
> 但 Go 侧唯一读这些表的代码是 **finality 结算引擎**
> （`internal/finalityanchorwitnessconsumptionassemblyv2/exact_paid_commerce_pg.go`，
> `FOR UPDATE`/`FOR SHARE` 行锁读），且有守卫测试**明确禁止**生产 Go 直接 DML
> `wallet.store_wallets`。CRUD/list/assignment/verification/counter 全为空白。

| # | 建议 Method + Path | 读/写 | 用途 | 底层能力证据 | Step-up/CAS | 就绪度 | 工作量 | 解除的前端阻塞 |
|---|---|---|---|---|---|---|---|---|
| A3-W1 | GET `/merchants/{merchant_no}/wallets` | 读 | 钱包列表（地址/状态/健康/合规/限额/容量） | ✅ **已完成（已接线 + Docker 验证）**：`admin_wallet_routes.go` + `admin_wallet_runtime.go`（`main.go:223`）。实际挂载路径嵌套于 merchant 之下（钱包为 merchant 归属资源），非原提案的 `/wallets` | 否 | ✅ | — | ADM-102 |
| A3-W2 | GET `/merchants/{merchant_no}/wallets/{address}` | 读 | 钱包详情 + Store 授权（`wallet.store_wallets`） | ✅ **已完成（已接线 + Docker 验证）**：同上路由文件。以链上 `address` 作公开引用（无 `wallet_no` 业务键） | 否 | ✅ | — | ADM-102 |
| A3-W3 | POST `/wallets/{wallet_no}/verification-challenges` | 写 | 域隔离一次性控制权 challenge | 表 `wallet.wallet_verification_challenges`（`migrations/000002:494`）；**Go 仅在迁移 preflight 引用，无任何业务逻辑** | 需 Step-up | 🔴 | 大 | ADM-102 |
| A3-W4 | POST `/wallets/{wallet_no}/actions/{recheck-compliance\|enable\|quarantine\|disable}` | 写 | Tether blacklist 复查、启停、隔离 | 表 `wallet.wallet_compliance_checks`（`migrations/000002:470`）；**无命令服务** | 需 Step-up | 🔴 | 大 | ADM-102 |

注：Wallet 读可复用已种子的 `wallet.read`；写复用 `wallet.write`。写操作直接决定资金收款地址/合规 → 🔴 受管控。

### 2.4 Invoice（发票 / 账单）

> Invoice 创建 + 读回投影已在**商户侧** `POST /api/v1/payment-intents` 实现
> （`internal/paymentintent/http.go`、`internal/paymentintentpg/repository.go` 的
> `Complete`/`Claim`），auto-expiry 由 worker 实现（`internal/invoiceexpirypg/postgres.go`
> 的 `ExpireEligible`）。但**面向 admin 的列表/详情/状态历史只读查询不存在**。

| # | 建议 Method + Path | 读/写 | 用途 | 底层能力证据 | Step-up/CAS | 就绪度 | 工作量 | 解除的前端阻塞 |
|---|---|---|---|---|---|---|---|---|
| A3-I1 | GET `/invoices` | 读 | Admin 账单列表 + 筛选（十态、金额维度） | ✅ **已完成（已接线 + Docker 验证）**：`admin_invoice_routes.go` + `admin_invoice_runtime.go`（`main.go:220`）。新增 `internal/tenant` 只读 repo/service（无新迁移） | 否 | ✅ | — | ADM-103 |
| A3-I2 | GET `/invoices/{invoice_no}` | 读 | 账单详情：计价金额 vs 实际 USDT、少付/多付差额 | ✅ **已完成（已接线 + Docker 验证）**：同上路由文件 | 否 | ✅ | — | ADM-103/104 |
| A3-I3 | GET `/invoices/{invoice_no}/status-history` | 读 | 十态状态时间线 | ✅ **已完成（已接线 + Docker 验证）**：同上路由文件 | 否 | ✅ | — | ADM-104 |
| A3-I4 | GET `/payment-intents` | 读 | 订单查询与导出 | ✅ **已完成（已接线 + Docker 验证）**：`admin_payment_intent_routes.go` + `admin_payment_intent_runtime.go`（`main.go`，走 **`readonlyPool`**）+ `internal/tenant` 只读 repo/service/http（无新迁移）。**前提更正**：`000022` 已从 `w2cpay_api` 撤销 `payments.payment_intents` 的 SELECT（app 池直连必 42501），故走只读池——`w2cpay_readonly` 仍持全表 SELECT（`000004:114`）。投影口径已与 invoices 对齐（§8.9）：enriched，经 `LEFT JOIN payments.invoices ON id = current_invoice_id` 暴露当前发票 `status`/`funding_outcome`/各金额（均在 readonly 列级授权 `000004:120-131` 白名单内） | 否 | ✅ | — | ADM-103 |

注：Invoice 读复用已种子的 `invoice.read`。Invoice **写**（高风险命令）见 §3 A5-W。

---

## 3. A5 缺失端点清单（Blockchain / Watcher / Matcher / Finality / Manual Review）

> **重大发现**：A5 领域后端全是 **worker-plane**——watcher（`internal/chainscanner`）、
> matcher（`internal/paymentmatcherpg`）、reconciler（`internal/paymentreconcilerpg`）
> 都只暴露 `Claim/Commit/Fail/ProcessMatches/ProcessFinality/Reconcile` 等**工作者
> 方法**。`chain.blockchain_transactions`、`payments.payment_allocations`、
> `payments.manual_review_cases` 在 Go 中**仅被 finality 结算引擎与迁移审计代码读取**，
> **不存在任何 admin 只读查询服务**。因此 A5 只读端点全部属 🟡【仅有表-需建服务】。

### 3.1 只读观测端点（安全，建议优先）

| # | 建议 Method + Path | 读/写 | 用途 | 底层能力证据 | Step-up/CAS | 就绪度 | 工作量 | 解除的前端阻塞 |
|---|---|---|---|---|---|---|---|---|
| A5-B1 | GET `/blockchain-transactions` | 读 | 链交易列表（txid / event index / block / 确认） | 🔴 **红线（见 §9.2）**：`w2cpay_api` 已授 `chain.blockchain_transactions` SELECT（`000004:48`），但 **RBAC 无 `blockchain.*`/`chain.*` 权限** → 需迁移新增权限种子。写入路径 watcher `internal/chainscanner/postgres.go`（`Commit`）；**无 admin 读查询** | 否 | 🔴 | 中 | ADM-201 |
| A5-B2 | GET `/blockchain-transactions/{txid}` | 读 | 单笔链交易 + 原始证据摘要 | 同上（缺 `blockchain.*` 权限 → 红线） | 否 | 🔴 | 中 | ADM-201 |
| A5-M1 | GET `/invoices/{invoice_no}/allocations` | 读 | Invoice 分配与确认（matcher 结果） | 🟡 **免迁移候选，但仅限走 ② 只读池（见 §9.1）**：⚠️ **更正（2026-09-02，真库探针 `tests/deploy/016` 实证）**——`payments.payment_allocations` 的 `w2cpay_api` SELECT **已被 `000022` 撤销**（api 池实测 DENIED），原"`已授 payments.payment_allocations（000003:9/000004:59）` → 仅需新 Go join 查询"表述**已过期**：在 api 池直连 join 会 **42501**。`chain.blockchain_transactions` 的 api SELECT 仍在（实测 OK）。**做法**：复用 invoice/wallet reader 的 `readonlyPool`（`w2cpay_readonly` 仍持 `payment_allocations` SELECT，实测 OK）即可免迁移实现。仍须净新增查询，勿复用收银台 `checkoutviewpg` 或结算引擎的 `FOR UPDATE` 锁读（§8.8） | 否 | 🟡 | 中 | ADM-202 |
| A5-R1 | GET `/manual-review-cases` | 读 | 少付/多付/未匹配/歧义案件列表 | 🟡 **权限待定（见 §9.1 参考行）**：`w2cpay_api` 已授 `payments.manual_review_cases` SELECT（`000004:61`），但**无专用权限**；若接受以 `invoice.read` 为范围即免迁移，否则需新增 `review.*`（→ 转 §9.2）。**无 admin 读服务** | 否 | 🟡 | 中 | ADM-203 |
| A5-R2 | GET `/manual-review-cases/{case_no}` | 读 | 案件详情 | 同上（权限待定） | 否 | 🟡 | 中 | ADM-203 |
| A5-H1 | GET `/health/components`（或 `/watcher/status`） | 读 | Watcher/provider/cursor lag/finality quorum 明细健康 | cursor 表 `chain.chain_scan_cursors`（`migrations/000026_tron_shadow_discovery.up.sql:15`）；watcher 通过 `chainscanner.PostgresV3Repository.Claim/ListTargets` 推进 cursor，**无独立 cursor-lag/健康只读查询**；架构文档 §5.2 将 `/health/components` 列为"目标" | 否 | 🟡 | 中 | ADM-205/307 |

### 3.2 高风险写命令（🔴 受管控，不在本清单实现范围）

> 全部触及资金主线/十态状态机，架构文档 §5.3 明确要求 `X-W2CPay-Step-Up` proof +
> `expected_invoice_version` + reason + 服务端独立重算链证据。**须单独安全评审**。

| # | 建议 Method + Path | 读/写 | 底层能力证据 | Step-up/CAS | 就绪度 | 前端 |
|---|---|---|---|---|---|---|
| A5-W1 | POST `/invoices/{invoice_no}/actions/bind-transaction` | 写 | 架构文档 §5.3；**无 handler/service** | 需 | 🔴 | ADM-204 |
| A5-W2 | POST `/invoices/{invoice_no}/actions/accept-overpayment` | 写 | 同上，未实现 | 需 | 🔴 | ADM-204 |
| A5-W3 | POST `/invoices/{invoice_no}/actions/continue-partial` | 写 | 同上，未实现 | 需 | 🔴 | ADM-204 |
| A5-W4 | POST `/invoices/{invoice_no}/actions/record-refund` | 写 | 同上，未实现 | 需 | 🔴 | ADM-204 |
| A5-W5 | POST `/invoices/{invoice_no}/actions/resolve-no-valid-payment` | 写 | **HTTP handler + service + Step-up registry 均已实现但故意未接线**：`internal/manualreviewresolution/http.go:66/90`（`NewHTTPHandler`/`ResolveNoValidPayment`）、`service.go:30`、Step-up registry `cmd/api/admin_step_up_actions.go:17/21/625`（`resolveInvoiceAction` 读 `payments.invoices` 做授权）。但该包 `types.go:1-7` 自述为"deliberately unregistered candidate boundary"，`Repository` 为"future repository"（`types.go:102-107`），**无 postgres 实现**，`cmd/` 无引用，DB 授权被刻意收窄 | 需 + `expected_invoice_version` | 🔴 | ADM-204 |

> A5-W5 特别说明：这是最接近"可接通"的高风险命令（前端 Step-up 编排 + 后端 handler
> 都在），但**缺 DB 原子函数与授权 grant**，且被设计为需安全评审后才接线。**不要
> 因为"handler 已存在"就直接挂载**。

---

## 4. A6 缺失端点清单（Webhook 读 + 投递重试）

| # | 建议 Method + Path | 读/写 | 用途 | 底层能力证据 | Step-up/CAS | 就绪度 | 工作量 | 解除的前端阻塞 |
|---|---|---|---|---|---|---|---|---|
| A6-E1 | GET `.../stores/{store_no}/webhook-endpoints/{endpoint_no}` | 读 | 单个 Webhook Endpoint 详情 + 验证状态 | ✅ **已完成（已接线 + Docker 验证）**：`admin_webhook_endpoint_routes.go:42`（GET 用只读适配器）+ `admin_webhook_endpoint_runtime.go`（`main.go:217`）。底层链路 repo `Resolve`（`internal/webhookendpointpg`）→ DB 函数 `webhook.resolve_endpoint_v2`（已 `GRANT` 给 `w2cpay_api`，`000033:238`）→ service `internal/webhookendpoint/service.go`（校验 `whep_` 引用） | 否 | ✅ | — | ADM-006 |
| A6-E2 | GET `.../stores/{store_no}/webhook-endpoints` | 读 | Store 下 Webhook Endpoint 列表 | 🔴 **需迁移（见 §9.2）**：`webhook.read` 已种子，但 endpoint 读被锁在单行 `webhook.resolve_endpoint_v2`；**无 list-by-store 函数** → 需新增 DB 函数 + 快照校验器（迁移）+ repo | 否 | 🔴 | 中 | ADM-006 |
| A6-V1 | GET `.../webhook-endpoints/{endpoint_no}` 内含验证明细 | 读 | 暴露 `verified_at`/`verification_evidence_digest`/`verification_remote_ip` | 表 `webhook.endpoints` 有这些列（`migrations/000031_webhook_endpoint_lifecycle.up.sql:9-11`），但读投影 `resolve_endpoint_v2` 与快照校验器 `infra.is_valid_admin_tenant_response_snapshot`（`000033:40-51`）**只允许 12 个字段**，验证明细不在其中 → 扩投影需改 DB 函数 + 校验器 | 否 | 🟡 | 中 | ADM-006 |
| A6-EV1 | GET `/webhook-events`、`/webhook-events/{event_no}` | 读 | 不可变事件查看 | 🔴 **需迁移（见 §9.2）**：`webhook.read` 虽已种子，但 `w2cpay_api` **无 `webhook.events` 直接 SELECT**（仅 `w2cpay_backup`：`000030:728`；worker 经 `claim_deliveries_v1`），且事件表按不可变边界设计 → 需 GRANT + 新只读 DB 函数 | 否 | 🔴 | 中 | ADM-301/302 |
| A6-D1 | GET `/webhook-deliveries`、`/webhook-deliveries/{delivery_id}`（含 attempts） | 读 | Delivery 与 Attempt 查看（截断请求/响应） | 🔴 **需迁移（见 §9.2）**：同上，`w2cpay_api` 无 `webhook.deliveries`/`delivery_attempts` 直接 SELECT；Go 仅 worker 侧 `internal/webhookdispatcherpg/postgres.go` → 需 GRANT + 新读服务 | 否 | 🔴 | 中 | ADM-301/302 |
| A6-RT1 | POST `/webhook-deliveries/{delivery_id}/actions/retry` | 写 | 人工重投死信 delivery | DB 函数 `webhook.requeue_dead_delivery_v1`（`000030:687`）**已实现重投逻辑**（DEAD_LETTER→RETRYING），但**未 grant 任何运行时角色、无 Go wrapper、无路由**（安全测试断言 worker 不得执行）→ 需 grant + repo + service + route | 需（建议）+ 审计 | 🟡/🔴 | 中 | ADM-303 |

> 说明：自动退避重试（`webhook.fail_delivery_v1`，`000030:592`，`Complete` 内触达）
> 已完整实现，但属 worker-plane，非 admin 端点。A6-E1 是全清单**唯一**接近"仅缺挂载"
> 的读端点，应最优先。

---

## 5. 缺失端点统计

| 领域 | 只读端点（前端阻塞主力） | ✅ 已完成 | 🟡 免迁移剩余 | 🔴 红线待授权（读） | 写/操作端点 |
|---|---|---|---|---|---|
| A3 Currency | 2（C1/C2） | **2**（C1/C2）| 0 | 0（`currency.*` 已溶解为 `setting.read`）| 1（C3🔴） |
| A3 Rate | 3（R1/R2/R3） | **1**（R2）| 2（R1 静态配置 / R3 全局报价）| 0（`rate.*` 读已溶解为 `setting.read`；R1 健康快照需 registry wiring，非读红线）| 配置写🔴 |
| A3 Wallet | 2（W1/W2） | **2** | 0 | 0 | 2（W3/W4🔴） |
| A3 Invoice | 4（I1/I2/I3/I4） | **3** | 1（I4） | 0 | 见 A5-W |
| A5 Blockchain/Matcher/Review/Watcher | 6（B1/B2/M1/R1/R2/H1） | 0 | 1（M1）+待定（R1/R2/H1） | 2（B1/B2） | 5（W1–W5🔴） |
| A6 Webhook | 5（E1/E2/V1/EV1/D1） | **1**（E1） | 0 | 4（E2/V1/EV1/D1） | 1（RT1🔴） |
| Audit（新增，原表未计） | 1（audit-logs） | **1** | 0 | 0 | — |
| **合计** | **23 只读** | **7 已完成** | **2 免迁移剩余 + 3 待定** | **10 红线** | **9+ 写/操作** |

> 更新（2026-09-02）：**已完成 7 条只读 GET**（Invoice 3 + Wallet 2 + Webhook 1 + Audit 1）。
> 免迁移只读面已基本覆盖完毕，仅剩 A3-I4 / A5-M1（复用 `invoice.read`）。其余读端点
> 因**缺 RBAC 权限**（Currency/Rate/Blockchain）或**缺 api 直读 GRANT + 需新 DB 函数**
> （Webhook 事件/投递/列表）而转入红线，须显式授权后走迁移。R1/R2/H1 权限口径待定。
> 计数口径为"建议的 method+path 任务"粒度，部分可合并/拆分。

> **订正（2026-09-13）**：本 §5 汇总表的 2026-09-02 快照已过时——此后又完成
> A3-I4 / A5-M1（`invoice.read`）、**A3-C1/C2**（`setting.read`，币种/链上资产）、
> **A3-R2**（`setting.read`，汇率对配置）等多条只读 GET，且 `currency.*` / `rate.*`
> **读**红线已溶解为复用 platform-only 的 `setting.read`（见 §2.1 / §2.2 / §9.2
> 逐行）。**逐行状态以 §2.x 表为权威**；本汇总的"合计"行未逐一重算，勿据其做规划。

---

## 6. 优先级排序（低成本高收益优先）

> 排序依据：后端底层就绪度 × 前端阻塞面积 × 安全风险（只读优先）。
> **2026-09-02 更新：原 Top 5 已全部收敛**——A6-E1 / A3-I1..I3 / A3-W1..W2 均**已完成**
> （见 §1），A5-B1/B2、A6-EV1/D1 因缺权限/缺 GRANT **转入红线**（§9.2）。以下为重排后的
> 剩余优先级。

**已完成（本轮基线，不再排队）**：A6-E1（Webhook 单条读）、A3-I1/I2/I3（Invoice 读）、
A3-W1/W2（Wallet 读）、Audit（audit-logs 读）。

**免迁移可立即推进（唯二剩余，Top 优先）：**

1. **A3-I4 GET `/payment-intents`** —— 🟡 复用 `invoice.read`（已种子）、`w2cpay_api` 已授
   `payments.payment_intents` SELECT，仅需新 Go 只读查询 + 挂路由。解除 ADM-103 订单查询/导出。
   前置：与 invoices 投影口径对齐（§8.9）。**性价比最高。**

2. **A5-M1 GET `/invoices/{invoice_no}/allocations`** —— 🟡 宜复用 `invoice.read`，`w2cpay_api`
   已授 `payment_allocations`+`blockchain_transactions` SELECT，纯读安全，解除 ADM-202。
   须净新增 join 查询（勿复用收银台/结算锁读，§8.8）。

**待定（权限口径未决，定策后可能落入免迁移或红线）**：A5-R1/R2（manual-review-cases，
若采 `invoice.read` 即免迁移）、A5-H1（watcher/cursor 健康，取数口径与权限待定，§8.9）。

**红线（需显式授权 + 迁移，详见 §9.2 / §7）**：A5-B1/B2（缺 `blockchain.*`）、
~~A3-C1/C2（缺 `currency.*`）~~ ✅ **已出红线并上线**——改以复用 `setting.read` + 平台范围断言实现，
零迁移（不再需 `currency.*` 种子）、~~A3-R1/R2/R3（缺 `rate.*`）~~ ✅ **读已出红线**——
同溶解为复用 `setting.read`（Rate 引用/配置表已对 readonly 授 SELECT，`000004:112/136`+`000024:2185/2200/2221`）：**A3-R2 + A3-R1（静态 provider 配置）+ A3-R3（全局报价台账）已上线**（Rate 域免迁移只读面饱和；A3-R1 的 live 健康快照经 2026-09-13 亲验属 **owner 门**——`rates.Registry` 是进程内状态机、仅在 rate ingestor 进程驱动且无 DB/Redis 持久化，暴露 live 健康须改架构或建跨进程持久化，非清洁实现任务）、A6-E2/V1/EV1/D1
（缺 api 直读 GRANT + 需新 DB 函数）、以及全部写/操作端点（A3-C3、W3/W4、A5-W1..W5、
A6-RT1、Witness rotate）。

---

## 7. 受管控 / 需单独安全评审的端点（不在本清单直接实现范围）

以下端点触及**资金主线 / finality 授权链 / 收款地址与合规**，即使底层部分已实现，也
**必须单独安全评审后**才能接线，本清单仅登记不主张直接实现：

- **A5-W1..W5**：Invoice 高风险命令（bind-transaction / accept-overpayment /
  continue-partial / record-refund / resolve-no-valid-payment）。其中 **W5 已有 handler
  + service + Step-up registry，但被设计为"故意未注册的候选边界"且无 DB 实现**——不得
  仅因 handler 存在而挂载。
- **A3-W3/W4**：钱包控制权 challenge、合规复查、启停、隔离（直接决定资金收款地址与
  黑名单裁决）。
- **A3-C3 / A3 Rate 配置写**：币种启停、rate-source/rate-pair 配置（影响全站计价）。
- **Witness credential rotate**（`RegisterAdminWitnessCredentialRoutes`，未挂载）：平台
  finality 运维，非常规 Admin 页面范围。
- **A6-RT1** 死信重投：`requeue_dead_delivery_v1` 未 grant 任何角色，重投会重新对外发送
  回调 → 需 grant + 审计 + 评审。

> **只读状态端点通常安全**，可作为前端解除阻塞的主力；**写/操作类一律谨慎**。
> 但注意：即便是只读，若**缺 RBAC 权限**（Currency/Rate/Blockchain）或**缺 api 直读
> GRANT + 需新 DB 函数**（Webhook 事件/投递/列表），也必须走迁移 → 归入 §9.2 红线。

---

## 8. 调研中的意外发现

1. **"后端已实现只差挂路由"是不准确的乐观判断。** A3/A5 已实现的大多是 worker /
   结算引擎 / 领域库的**写入与计算路径**；面向 admin 的**只读查询函数普遍不存在**，
   需要新增 `SELECT` + repo + service。真正"仅缺挂载"的只有 **A6-E1（Webhook Endpoint
   单条读）**。这直接影响工作量估算与排期。

2. **`resolve-no-valid-payment` 比预期更完整、也更受控。** 与既有计划文档"仅 Step-up
   registry 有条目、无 handler"的描述不同——`internal/manualreviewresolution/` 里
   **HTTP handler、service、输入/输出类型全部实现且有大量测试**。但它自我声明为
   "deliberately unregistered candidate boundary"，`Repository` 是"future repository"
   （**无 postgres 实现**），`cmd/` 无引用，DB 授权被刻意收窄。结论仍是"未挂载"，但
   原因是**设计上刻意管控**，而非"没写"。

3. **Webhook Endpoint 单条读端到端就绪但从未暴露。** `Resolve`（repo+service+DB 函数
   `resolve_endpoint_v2`）已 `GRANT` 给 `w2cpay_api`，tenant 域接口内部已在调用它，
   仅差一个 handler+route。这是全清单最高性价比项。

4. **Webhook 读投影被硬性锁死为 12 字段。** 校验器 `infra.is_valid_admin_tenant_response_snapshot`
   （`000033:40-51`）拒绝任何额外键——所以想在详情里展示 `verified_at` 等验证明细，
   **必须改 DB 投影函数 + 校验器**，不是加个字段那么简单（A6-V1）。

5. **钱包域完全没有 admin service，且有守卫测试禁止直接写。** `wallet.*` 表功能很全，
   但 Go 侧只有 finality 结算引擎按 id 行锁读；`exact_paid_store_wallet_writer_surface_pg_candidate_a17_test.go`
   等**明确断言生产 Go 不得直接 DML `wallet.store_wallets`**。钱包 CRUD 属真正的从零
   建服务，成本高于计划文档的隐含预期。

6. **进程内 rate registry（含 `Health()`）根本没被 wiring。** `internal/rates/registry.go`
   的 `NewRegistry` 只在自身测试里被引用，`cmd/*` 与 `internal/platform/process` 均未
   使用——所以连"rate 健康只读"也不是"挂 handler"就能通，需先把 registry 接入 API 进程。

7. **RBAC 权限已部分预留、部分缺失。** `invoice.read`/`wallet.read`/`wallet.write`/
   `webhook.read`/`audit.read`/`invoice.manual_confirm`/`setting.read` 已在种子里；
   `blockchain.*` / `chain.*` **仍无对应权限**，相关读端点需新增权限定义（红线）。
   ~~`currency.*`~~ **已不再需要**：Currency/Chain-asset 读改为复用 `setting.read`
   （platform-only 权限）+ 服务层平台范围断言实现（A3-C1/C2 已上线，见 §2.1），零迁移。
   ~~`rate.*`~~ **读亦不再需要**（订正 2026-09-13）：Rate 的引用/配置表均已对
   `w2cpay_readonly` 授 SELECT（`000004:112/136`+`000024:2185/2200/2221`），故 Rate **读**
   同样复用 platform-only 的 `setting.read`（汇率配置属平台设置）——A3-R2 已上线（见 §2.2）。
   Rate/配置**写**仍红线。

8. **A5 唯一现成的链交易/分配 join 读在公开收银台，不是 admin。**
   `internal/checkoutviewpg/repository.go`（`FindByTokenHash` + `transactionSQL`）确有
   一条 `payment_allocations JOIN blockchain_transactions` 的只读查询，但它挂在**公开
   收银台** `GET /checkout/{token}`、按 `checkout_token_hash` 隔离、仅回单发票的
   txid+amount。finality 引擎内的链交易/分配/finality-decision 读则一律是写事务里的
   `FOR UPDATE`/`FOR SHARE` 锁读（授权链专用）。**这些都不能被复用为 admin 观测读**，
   admin 链交易/分配/finality-status 浏览需净新增查询。

9. **待确认项**（证据不足，未臆断）：
   - ~~Currency 只读端点应新增专用权限还是复用 `setting.read`~~ **已定并落地**：复用
     `setting.read`（platform-only）+ 平台范围断言，A3-C1/C2 已上线（零迁移）。
     Blockchain（A5-B1/B2）只读端点仍待定专用权限（`blockchain.*`/`chain.*`），属红线。
   - A5-H1 的 cursor-lag / provider-health / finality-quorum 具体读取应基于哪些表/视图
     组织——现有 worker 代码推进 cursor，但无现成健康聚合查询，取数口径待定。
   - `payments.invoices` 与 `payments.payment_intents`（`migrations/000022`）在 admin
     读端点里的字段合并口径（是否同一投影）——需在实现前对齐数据模型。

---

## 9. 剩余端点二分类（2026-09-02 收敛）

> 本节把**剩余未做**端点按"是否需要迁移 / 新增权限"二分。判定三要素：
> ① RBAC 种子权限（`migrations/000005_rbac_seed.up.sql:15-31`——仅
> `merchant/store/invoice/wallet/webhook/api_key/audit/setting` 系列，**无
> `currency`/`rate`/`blockchain`/`chain`**）；② 运行时 GRANT
> （`migrations/000003_invoice_security.up.sql:9`、`000004_runtime_grants.up.sql:44-95`）；
> ③ 是否已存在 Go admin 只读查询。
>
> **重要结论：DB 层 GRANT 通常不是瓶颈**——`w2cpay_api` 早已被授予
> `pricing.currencies`、`chain.chain_assets`、`chain.blockchain_transactions`、
> `pricing.exchange_rate_pairs/quotes`、`payments.manual_review_cases`、
> `infra.system_settings` 等 SELECT。真正的红线在于**缺 RBAC 权限种子**
> （Currency/Rate/Blockchain）或**缺 api 直读 GRANT + 需新 DB 函数**（Webhook 事件/投递/列表）。

### 9.1 可免迁移推进（权限已种子 + DB 已授 SELECT，只需新 Go 只读查询 + 挂路由）

> **结论：免迁移只读面已覆盖完毕。** `invoice.read` / `wallet.read` / `webhook.read` /
> `audit.read` 四把读权限对应的只读面已全部落地（见 §1）。下表两项（A3-I4、A5-M1）均
> 复用 `invoice.read`、走 `w2cpay_readonly` 只读池、无任何迁移，**现已实现并接线**；仅
> 参考项 A5-R1/R2 因权限待定未做：

| 优先级 | # | 端点 | 复用权限 | DB GRANT 佐证 | 简短理由 / 备注 |
|---|---|---|---|---|---|
| 1 | A3-I4 | GET `/payment-intents` | `invoice.read` | ⚠️ **更正**：`payments.payment_intents` 的 `w2cpay_api` SELECT **已被 `000022` 撤销**（api 池直连必 42501，真库探针 `tests/deploy/016` 实证 api DENIED）；`w2cpay_readonly` 仍持全表 SELECT（`000004:114`） | ✅ **已完成**：净新增 Go 只读查询，**走 ② 只读池**（api 池直连会 42501）；enriched 投影经 `LEFT JOIN` 当前发票暴露 `status`/`funding_outcome`/各金额（§8.9 已对齐） |
| 2 | A5-M1 | GET `/invoices/{invoice_no}/allocations` | `invoice.read`（发票域内读） | ⚠️ **更正**：`payments.payment_allocations` 的 `w2cpay_api` SELECT **已被 `000022` 撤销**（真库探针 `tests/deploy/016` 实证 api DENIED）；`chain.blockchain_transactions` SELECT 仍在 | ✅ **已完成（已接线 + Docker 验证）**：`admin_allocation_routes.go` + `admin_allocation_runtime.go`（`main.go`，走 **`readonlyPool`**）+ `internal/tenant` 只读 repo/service/http。发票→分配→链交易 join，纯读；净新增普通读查询（未复用收银台/结算锁读，§8.8）；父存在但零分配→空列表 200，未知/越权 invoice_no→404（`LEFT JOIN` foundParent 判别） |
| 参考 | A5-R1/R2 | GET `/manual-review-cases[/{case_no}]` | 无专用权限 | 已 SELECT `payments.manual_review_cases`（`000004:61`） | **权限待定**：若接受以 `invoice.read` 为范围即免迁移；否则需新增 `review.*` → 归 §9.2 |

> 旁注：`setting.read` 已种子且 `infra.system_settings` 已授 SELECT（`000004:66`），但尚无
> 对应端点，且不属 A3/A5/A6 阻塞面，未列入本轮免迁移清单。

### 9.2 需迁移 / 加权限才能做（🔴 红线，非经用户显式授权不得动迁移）

| # | 端点 | 缺口性质 | 需要的迁移动作 |
|---|---|---|---|
| A5-B1/B2 | GET `/blockchain-transactions[/{txid}]` | **缺 RBAC 权限**（DB SELECT 已具备：`chain.blockchain_transactions`，`000004:48`） | 新增 `blockchain.read`（或 `chain.read`）权限种子 |
| ~~A3-C1/C2~~ ✅ | GET `/api/admin/v1/currencies`、`/api/admin/v1/chain-assets` | ~~缺 RBAC 权限~~ **已解**：无需新权限——复用 `setting.read`（platform-only），配合服务层平台范围断言 | **✅ 已出红线并上线（零迁移）**：不新增 `currency.*` 种子；见 §2.1 已实现行。readonlyPool 持 `pricing.currencies`/`chain.chain_assets` 全表 SELECT（`000004:112/117`） |
| ~~A3-R2~~ ✅ | GET `/api/admin/v1/rate-pairs` | ~~缺 RBAC 权限~~ **已解**：无需 `rate.*`——复用 `setting.read`（platform-only）+ 平台范围断言 | **✅ 已出红线并上线（零迁移）**：读 `pricing.exchange_rate_pairs`，readonlyPool 持全表 SELECT（`000004:112`）；见 §2.2 已实现行 |
| ~~A3-R1（配置）~~ ✅ / ~~A3-R3~~ ✅ | GET `/api/admin/v1/rate-sources`、`/api/admin/v1/rate-quotes` | **读已非红线**（订正 2026-09-13）：配置/报价表已对 readonly 授 SELECT（`000024:2185/2200/2221`、`000004:136`）→ 读复用 `setting.read` 免迁移 | **A3-R1 静态配置 + A3-R3 全局报价台账均已上线**（分别读 `rate_providers` 明文游标 / `exchange_rate_quotes` 不透明 id 降序游标）；**A3-R1 的 live 健康快照**经 2026-09-13 亲验属 **owner 门**（非清洁实现任务）：`rates.Registry` 是进程内熔断/健康状态机，仅在 rate ingestor 进程构造并驱动（`internal/platform/process/rate_ingestor.go:159`），且**无 DB/Redis 持久化**（`rate_ingestor.go:397` 明确无 Redis 依赖）→ API 进程无处读到有意义健康；须么 API 自发对外汇率源调用（架构变更/爆炸半径）、么新建跨进程健康持久化（DB 表=迁移>54 红线 / 新 Redis 契约），二者皆 owner 决策，§8.6 |
| A6-E2 | GET `.../webhook-endpoints`（list） | 权限有（`webhook.read`），但 endpoint 读被锁在单行 `resolve_endpoint_v2` | 新增 list-by-store DB 函数 + 快照校验器（迁移） |
| A6-V1 | webhook endpoint 详情内含验证明细 | 权限有，但 12 字段投影校验器拒绝额外键（§8.4） | 扩投影：改 DB 函数 + `is_valid_admin_tenant_response_snapshot` 校验器（迁移） |
| A6-EV1/D1 | GET `/webhook-events`、`/webhook-deliveries` | 权限有（`webhook.read`），但 `w2cpay_api` **无 `webhook.events`/`deliveries` 直接 SELECT**（仅 worker/backup，`000030:728`） | GRANT + 新只读 DB 函数（迁移） |
| A6-RT1 | POST `/webhook-deliveries/{id}/actions/retry` | 写命令；`requeue_dead_delivery_v1` 未 grant 任何运行时角色 | GRANT + 审计 + 安全评审 |
| A3-C3 / Rate 配置写 / A3-W3/W4 / A5-W1..W5 / Witness rotate | 各类写/操作 | 触及资金主线 / 合规 / finality 授权链 | 维持 §7 受管控，须单独安全评审 |

> **红线纪律**：以上每一项都涉及**新增迁移**（权限种子 / GRANT / DB 函数）或触及资金主线。
> 本轮**只做只读收敛，不碰源码/迁移、不跑 Docker/构建**；如需推进任一红线项，须先取得
> 用户**显式授权**并走安全评审，方可动迁移。
