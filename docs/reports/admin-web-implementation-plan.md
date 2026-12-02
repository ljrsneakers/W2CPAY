# Admin Web 前端实现任务清单

> 面向 W2CPAY Go 加密支付网关的管理后台前端（Vue 3 + TS + Vite + Pinia + Vue
> Router + Element Plus + Axios + ECharts）实现分解。
>
> 骨架来源：`docs/architecture/06-phase-one-plan-and-risks.md` 中的 `ADM-*`
> 路线图任务（A2 `ADM-001..008`、A3 `ADM-101..105`、A5 `ADM-201..205`、A6
> `ADM-301..307`）。
>
> 后端对接依据：`cmd/api` 实际注册的路由（`main.go`）、`internal/*` 相关模块、
> `docs/architecture/04-api-and-state-machine.md`、`08-api-key-lifecycle.md`、
> `09-merchant-api-authentication.md`、`docs/openapi/payment-intents-v1.yaml`。

---

## 0. 概述

### 0.1 当前前端状态

`web/admin/` 目前只有一个静态占位 `index.html`（深色页，文案“管理后台前端尚未
安装”），没有任何构建工具链、路由、状态或 API 客户端。`web/checkout/` 已有一套
独立的 esbuild + 原生 JS 托管收银台（与 Admin 无关，不复用）。**整个 Admin 前端
需要从零搭建。**

部署约束（来自路线图与安全 review）：Admin 前端与 Admin API **必须同源**部署在
同一主机的 `/admin/` 与 `/api/admin/v1/` 下；当前后端不支持 credentialed 跨域
CORS（`AUTH-005` 未完成项）。因此 Vite 产物应作为静态资源挂到 `/admin/`，开发
期用 Vite proxy 把 `/api/admin/v1` 反代到本地 API。

### 0.2 技术栈与工程约定

| 层 | 选型 | 说明 |
|---|---|---|
| 构建 | Vite + TypeScript | 输出到 `/admin/` 的静态资源；`base: '/admin/'` |
| 框架 | Vue 3（`<script setup>`） | 组合式 API |
| 状态 | Pinia | `authStore`（会话/RBAC 快照）、各资源 store |
| 路由 | Vue Router（history 模式，base `/admin/`） | 权限守卫见 §1.3 |
| UI | Element Plus | 表格、表单、Dialog、Drawer、Message、Notification |
| HTTP | Axios（单例 + 拦截器） | 见 §1.2，承载 token/CSRF/Step-up/幂等 |
| 图表 | ECharts | 封装为 `<ChartPanel>`，见 §1.5 |

工程 DoD 建议：TS strict、ESLint + Prettier、组件/store 单测（Vitest）、
关键流程 E2E（Playwright，覆盖登录+Step-up+CAS 冲突）、`npm run build` 纳入 CI
（对应 `FND-008` 的 frontend check）。

### 0.3 与后端的认证 / CSRF / Step-up 对接约定（全站公共基础设施）

以下约定是所有页面的公共前提，来自 `04-api-and-state-machine.md §5.1`、
`08-api-key-lifecycle.md`、`09-merchant-api-authentication.md`：

**1) 认证 — Bearer access token + 实时 Session/RBAC**
- 登录成功后拿到短生命周期 access token（TTL ≤ 15 分钟），放在
  `Authorization: Bearer <token>`。
- refresh carrier 是服务端 `__Host-` cookie（hash-only、HttpOnly），**前端拿不到
  也不需要保存 refresh token**；刷新通过 `POST /api/admin/v1/auth/refresh`（带
  cookie + CSRF）换新 access token。Session TTL ≤ 31 天。
- 每个受保护请求后端都实时复核 Session/MFA/账号/`credential_version`/RBAC；账号、
  会话、角色、绑定或 grant 被撤销会在**下一请求**立即生效（前端必须能优雅处理
  突然 401/403）。
- **access token 只存内存**（Pinia，不落 localStorage），刷新页面靠 refresh
  cookie + `/auth/refresh` 重建会话。

**2) 同源 CSRF — `__Host-` cookie + Origin + 双提交**
- 先 `GET /api/admin/v1/auth/csrf` 引导（该接口要求 `Sec-Fetch-Site:
  same-origin`），拿到双提交 CSRF token 与其 `__Host-` cookie。
- 所有状态变更 POST/PUT 必须携带：精确后台 `Origin`、双提交 CSRF token（header
  + cookie 一致）、对应 carrier cookie。浏览器自动带 `Origin`/`Sec-Fetch-*`；
  CSRF token 由前端从内存显式回填到请求头。

**3) Step-up challenge/verify（高风险写操作必需）**
后端把高风险 mutation 的授权分为三步（token 只在内存流转，禁止落存储/日志）：
1. `POST /api/admin/v1/auth/step-up-challenges`，body：
   `{ "action", "resource_type", "resource_ref", "request_body_sha256" }`。
   `request_body_sha256` 是**最终高风险请求原始 body 的 SHA-256（64 位小写十六进
   制）**——前端必须先构造好最终 body、算好哈希再发起 challenge。成功返回一次性
   `challenge_token` 与权威 `expires_at`，并下发独立 `__Host-w2cpay_step_up_binding`
   cookie（challenge ≤ 5 分钟、TOTP ≤ 5 次尝试）。
2. `POST /api/admin/v1/auth/step-up-challenges/verify`，body：
   `{ "challenge_token", "code" }`（6 位 TOTP）。成功返回一次性 proof carrier（≤ 2
   分钟一次性 grant）。
3. 用该 proof 发起真正的写请求，携带 `X-W2CPay-Step-Up: <proof>` header +
   `Idempotency-Key` + body 中的 `expected_version`。**proof 与目标变更在同一
   PostgreSQL 事务内一次性消费**——challenge 创建时的 RBAC 不能代替消费时授权，
   所以「请求体在 challenge 之后不能再变」是硬约束。
   错误响应故意不区分未知/过期/错配/错误 TOTP/已消费——前端只能提示“验证失败，
   请重试”。

当前后端 action registry 精确接受的高风险 action（`cmd/api/admin_step_up_actions.go`
为权威）：`merchant.create`、`store.create`、`merchant.update_configuration`、
`merchant.activate`、`store.update_configuration`、`store.activate`、
`api_key.create`、`api_key.revoke`、`webhook.endpoint.{create,verify,activate,
rotate_secret,disable}`；另有 `invoice.resolve_no_valid_payment` 和
`witness.credential.rotate` 已在 registry 但**对应 HTTP 路由未挂载**（见 §2 gap）。

**4) `expected_version` CAS**
配置 PUT、activate、revoke 等必须带 `expected_version`（bigint CAS）。版本/状态/
幂等冲突返回可区分的 `409`（稳定 error code）。前端每次编辑前从最新 detail 拿
`version`，冲突时提示“资源已被他人修改，请刷新后重试”并重新拉取（见 §1.2 / §3）。

**5) 哈希 Idempotency-Key**
创建/写命令带单值 `Idempotency-Key`（16–128 可见 ASCII）。相同 key + 相同原始
body 的重放返回 `200` 且带 `X-W2CPay-Idempotent-Replayed: true`；不同 fingerprint
返回 `409`。前端为每次“提交动作”生成一个 key，并在 Step-up 重试/网络重试时**沿用
同一 key**（否则会被判为不同请求）。

**6) API Key 首次一次性披露**
创建 API Key 首次 `201` 返回 `data.api_secret` 且 `secret_disclosed: true`——这是
唯一一次能看到明文的机会。重放返回 `secret_disclosed: false` +
`recovery_action: create_new_key_then_revoke_old`。前端**绝不能**把 `api_secret`
写入 localStorage / 日志 / 遥测 / 错误上报；响应头带 `Cache-Control: no-store`。

---

## 1. 公共基础设施任务

> 这一节是所有页面的地基，必须先于业务页面完成。对应路线图 `ADM-001` /
> `ADM-002`，并支撑其余全部 ADM 任务。

### INFRA-1 项目脚手架与部署形态
- 初始化 Vite + Vue3 + TS 工程于 `web/admin/`（保留现 `index.html` 作为回退，
  或由构建产物替换）；`base: '/admin/'`；配置 dev proxy `/api/admin/v1` →
  本地 API。
- 引入 Element Plus（按需）、Pinia、Vue Router、Axios、ECharts。
- 约定目录：`src/api/`、`src/stores/`、`src/router/`、`src/layouts/`、
  `src/views/<module>/`、`src/components/`。
- **不引入任何第三方外链资源**（与 checkout 的 CSP 原则一致，Admin 也应 no-store
  敏感响应、no-referrer）。

### INFRA-2 登录 / TOTP / 会话（`ADM-001`）
消费端点（均已就绪）：`GET /auth/csrf`、`POST /auth/login`、
`POST /auth/mfa/verify`、`POST /auth/refresh`、`POST /auth/logout`、`GET /me`。
- 登录流程：`csrf` bootstrap → `login`（账号密码，pre-auth carrier cookie 由后端
  下发）→ `mfa/verify`（TOTP，成功 time-step 一次性）→ 拿 access token。
- 会话恢复：应用启动/刷新时调用 `/auth/refresh`（带 refresh cookie）→ 成功则
  `/me` 拉取当前身份与 RBAC 快照；失败跳登录。
- 登出：`/auth/logout`（幂等）。
- 特殊：所有 MFA 操作后端默认 10 秒 deadline；错误信息不泄漏账号是否存在/carrier
  状态，前端提示统一化。**常规管理员的 enrollment / 恢复码 / 离线重置后端尚未实现**
  （`AUTH-003` 未完成项）——首个 Super Admin 只能用本地 TTY CLI 激活 TOTP，前端
  登录页无需做注册/找回入口，只留“请联系平台管理员”。

### INFRA-3 Axios 拦截器（token 刷新 / CSRF / Step-up / 幂等）
统一在一个 Axios 实例上实现（这是全站最关键的基础设施）：
- **请求拦截**：注入 `Authorization: Bearer`；对写方法注入双提交 CSRF header；
  为“提交动作”注入 `Idempotency-Key`（由调用方生成并可复用）。
- **401 刷新**：捕获 access 过期 → 单飞（single-flight）调用 `/auth/refresh` →
  重放原请求；refresh 失败 → 清会话跳登录。避免并发风暴（一个刷新 Promise 复用）。
- **Step-up 编排**：提供 `withStepUp(action, resourceRef, buildRequest)` helper：
  先算最终 body 的 SHA-256 → challenge → 弹出 TOTP 输入 Dialog（§1.4）→ verify →
  拿 proof → 用 `X-W2CPay-Step-Up` 头 + 同一 body + 同一 `Idempotency-Key` 发写
  请求。全过程 token 只在内存。
- **409 CAS/幂等冲突**：识别稳定 error code，向上抛出结构化错误供页面提示与刷新。
- **幂等重放识别**：读取 `X-W2CPay-Idempotent-Replayed`，用于 UI 提示“该操作此前
  已提交”。
- **脱敏**：拦截器/日志绝不打印 `api_secret`、Step-up proof、CSRF token、
  Authorization。

### INFRA-4 Step-up TOTP 弹窗组件（`<StepUpDialog>`）
- 统一的 Dialog：展示动作描述、收 6 位 TOTP、显示 challenge 剩余时间（倒计时到
  `expires_at`）、错误统一提示、最多 5 次。被 §1.3 的 `withStepUp` 调用。
- 供所有高风险写复用（Merchant/Store/API Key/Webhook 各 mutation）。

### INFRA-5 权限路由守卫与 RBAC（`ADM-002` / `AUTH-006`）
- `authStore` 保存 `/me` 的实时 RBAC 快照：Platform/Merchant scope + permission
  列表（如 `merchant.read/write`、`store.read/write`、`api_key.create/revoke`、
  `webhook.endpoint.*`）。
- 路由 `meta.permissions` + 全局 `beforeEach` 守卫：无权限重定向到 403 页；未登录
  去登录页。
- **Merchant scope 由后端从授权快照解析，前端不得用 query 参数伪造 scope**；前端
  只按快照决定“能否看到入口/按钮”，真正隔离仍靠后端 SQL scope + 统一 404。
- 处理“运行时撤权下一请求生效”：任何 403 都应刷新 `/me` 并按最新快照收起入口。

### INFRA-6 布局 / 错误 / 空状态 / 加载态（`ADM-002`）
- 主布局：侧边导航（按权限过滤）、顶栏（当前用户、scope、登出）、面包屑。
- 统一：全局错误边界、401/403/404/500 页、列表空状态、骨架屏/loading、
  Element `Message`/`Notification` 封装。
- 统一分页组件：适配后端游标分页（cursor-based，见各 GET 列表）。

### INFRA-7 ECharts 封装（`<ChartPanel>`）
- 封装 ECharts 初始化/销毁/resize/theme、loading、空数据态。
- 供 Dashboard（`ADM-105/305/306/307`）复用。**注意：当前无任何指标端点**，此组件
  先以 mock/静态数据接入，等后端 Dashboard API（gap）落地再对接真实数据。

---

## 2. 后端已暴露的 Admin 端点清单（对接依据）

> 以 `cmd/api/main.go` 实际 `Register*` 调用为准（不是“定义了就等于挂载了”）。
> 全部在 `/api/admin/v1/` 前缀下，路径参数用 `:name`（这里以 `{name}` 表示）。

**已挂载并可对接的 Admin 端点（27 个）：**

认证 / 会话 / Step-up（`admin_auth_routes.go` / `admin_protected_routes.go` /
`admin_step_up_routes.go`）：
| Method | Path |
|---|---|
| GET | `/api/admin/v1/auth/csrf` |
| POST | `/api/admin/v1/auth/login` |
| POST | `/api/admin/v1/auth/mfa/verify` |
| POST | `/api/admin/v1/auth/refresh` |
| POST | `/api/admin/v1/auth/logout` |
| GET | `/api/admin/v1/me` |
| POST | `/api/admin/v1/auth/step-up-challenges` |
| POST | `/api/admin/v1/auth/step-up-challenges/verify` |

Merchant / Store / API Key（`admin_tenant_routes.go`，14 个）：
| Method | Path | Permission |
|---|---|---|
| GET | `/api/admin/v1/merchants` | `merchant.read` |
| POST | `/api/admin/v1/merchants` | `merchant.write`（Step-up） |
| GET | `/api/admin/v1/merchants/{merchant_no}` | `merchant.read` |
| PUT | `/api/admin/v1/merchants/{merchant_no}` | `merchant.write`（Step-up + CAS） |
| POST | `/api/admin/v1/merchants/{merchant_no}/actions/activate` | `merchant.write` Platform-only（Step-up + CAS） |
| GET | `/api/admin/v1/merchants/{merchant_no}/stores` | `store.read` |
| POST | `/api/admin/v1/merchants/{merchant_no}/stores` | `store.write`（Step-up） |
| GET | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}` | `store.read` |
| PUT | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}` | `store.write`（Step-up + CAS） |
| POST | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/actions/activate` | `store.write`（父 Merchant 须 ACTIVE，Step-up + CAS） |
| GET | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys` | `api_key.read` |
| POST | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys` | `api_key.create`（Step-up，一次性披露 secret） |
| GET | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}` | `api_key.read` |
| POST | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/api-keys/{key_id}/actions/revoke` | `api_key.revoke`（Step-up + CAS） |

Webhook Endpoint 生命周期（`admin_webhook_endpoint_routes.go`，5 个，**全部 POST，
无读端点**）：
| Method | Path |
|---|---|
| POST | `/api/admin/v1/merchants/{merchant_no}/stores/{store_no}/webhook-endpoints`（create） |
| POST | `.../webhook-endpoints/{endpoint_no}/actions/request-verification` |
| POST | `.../webhook-endpoints/{endpoint_no}/actions/activate` |
| POST | `.../webhook-endpoints/{endpoint_no}/actions/rotate-secret`（一次性披露 secret） |
| POST | `.../webhook-endpoints/{endpoint_no}/actions/disable` |

运维健康（`internal/health`，公共，非 `/api/admin` 前缀，可用于 `ADM-307` 基础
状态）：`GET /health`、`/health/live`、`/health/ready`、`/health/database`、
`/health/redis`。

**定义了但当前未挂载（前端暂不可用）：**
- `POST /api/admin/v1/platform/witness-credentials/actions/rotate`：
  `RegisterAdminWitnessCredentialRoutes` 已实现且有测试，但 **main.go 未调用**，
  运行时不存在此路由（且属于平台 finality 运维，不在常规 ADM 页面范围）。
- `POST /api/admin/v1/invoices/{invoice_no}/actions/resolve-no-valid-payment`：
  仅作为 Step-up action registry 的静态条目存在，**无对应 HTTP 路由/业务 handler**
  （旧 `payments.resolve_manual_review_no_valid_payment` 的 EXECUTE 已撤销）。

**非 Admin（商户/收银台，Admin 前端不直接消费，仅背景）：**
`POST /api/v1/auth/probe`、`POST /api/v1/payment-intents`、
`POST /api/v1/.../fulfillment-acks`、`GET /checkout/{token}`。

**覆盖结论：** 后端 Admin 面目前只闭环了 **A2 的 Merchant/Store/API Key** 与
**Webhook Endpoint 的写生命周期**，外加认证/会话/Step-up 基础设施。A3/A5/A6 的
读端点（currency/rate/wallet/invoice/chain-tx/allocation/webhook-event/dashboard/
user/role/audit）以及绝大多数 Invoice/Wallet 高风险命令**均未实现**（`04 §5.2/5.3`
的能力表明确标注“只有六个 GET + 八个受控写 + Webhook Endpoint 已接通”）。

---

## 3. 按模块的页面任务分解

> 状态图例：✅ 后端就绪，可直接对接；🟡 部分就绪（读或写有一半缺口）；⛔ 后端
> 缺口，前端页面阻塞（可先做静态/mock 骨架）。

### A2 — 商户 / Store / API Key / 后台基础

#### `ADM-001` 登录 / TOTP / 会话 — ✅
见 INFRA-2 / INFRA-3。消费 `auth/*` + `/me`。UX：TOTP 输入、会话过期自动刷新、
统一失败提示。权限：无（公共入口 + 认证）。

#### `ADM-002` Layout / 权限路由 / 错误与空状态 — ✅
见 INFRA-5 / INFRA-6。数据源 `/me` 的 RBAC 快照。权限：认证即可。

#### `ADM-003` Merchant 管理 — ✅
- **用途**：Merchant 列表（游标分页）、详情、创建、配置编辑、激活。
- **端点**：`GET /merchants`、`GET /merchants/{merchant_no}`、
  `POST /merchants`、`PUT /merchants/{merchant_no}`、
  `POST /merchants/{merchant_no}/actions/activate`。
- **权限**：读 `merchant.read`；写 `merchant.write`；**activate 仅 Platform
  scope**。
- **特殊 UX**：
  - 创建/更新/激活均走 Step-up（action 分别 `merchant.create` /
    `merchant.update_configuration` / `merchant.activate`；resource_ref 为固定
    collection 或 `merchant_no`）。
  - 配置 PUT **仅在 `DISABLED` 状态可改**（name/timezone/default pricing
    currency/markup），页面需按状态禁用表单并提示。
  - `expected_version` CAS 冲突 → 409 提示刷新重试。
  - 创建初始固定 `DISABLED`；`ACTIVE` 只是行政激活，**不等于 payment-ready**，
    UI 文案要避免误导。
  - suspend/delete 等状态 mutation **后端未实现**（`TEN-001` 未完成项），暂不做。

#### `ADM-004` Store / 域名 / IP / 品牌 — 🟡
- **用途**：Merchant 下 Store 列表、详情、创建、配置、激活。
- **端点**：`GET/POST /merchants/{merchant_no}/stores`、
  `GET/PUT /.../stores/{store_no}`、`POST /.../stores/{store_no}/actions/activate`。
- **权限**：读 `store.read`；写 `store.write`（scoped）。
- **特殊 UX**：Step-up + CAS + DISABLED-only 编辑（同 Merchant）；Store activate
  要求父 Merchant 已 `ACTIVE`（前端预校验 + 后端强校验）。
- **后端缺口**：`store.update_configuration` 当前仅覆盖 name/domain/pricing/
  matching mode/TTL/late-window/markup。**callback / allowed origins / IP 规则 /
  branding(Logo) / security configuration 尚未实现**（`TEN-002/003` 未完成项，
  `04 §5` 明确请求体禁止携带 status/URL/Logo/Origin/IP）。因此“域名”可做，
  **“IP 与品牌”相关字段属于后端缺口**，页面先只做已支持字段，其余留占位。

#### `ADM-005` API Key 创建一次显示 / 下载安全提示 — ✅
- **用途**：Store 下 API Key 列表、详情、创建（一次性看 secret）、撤销。
- **端点**：`GET /.../api-keys`、`GET /.../api-keys/{key_id}`、
  `POST /.../api-keys`、`POST /.../api-keys/{key_id}/actions/revoke`。
- **权限**：读 `api_key.read`；创建 `api_key.create`（父 Merchant+Store 须
  ACTIVE）；撤销 `api_key.revoke`（不依赖父状态）。
- **特殊 UX（重点）**：
  - 创建走 Step-up。首次 `201` 的 `data.api_secret` 只显示这一次：用醒目 Dialog
    展示，提供“复制”，明确警示“关闭后无法再次查看”，**禁止**自动下载/写存储/上报。
  - 幂等重放返回 `secret_disclosed:false` + `recovery_action`，UI 提示“secret 已
    在首次创建时披露，无法找回，请新建并撤销旧 Key”。
  - 列表/详情响应不含 UUID/密文/nonce/hash/KEK version（后端已脱敏）；只展示
    `key_id`、`secret_fingerprint`、permissions、allowed_ips、status、version、
    时间。
  - 撤销走 Step-up + `expected_version` CAS；`reason` 会进 Audit，后端会拒绝
    含疑似凭据的 reason，前端做同样的前置校验与提示。

#### `ADM-006` Webhook Endpoint 列表和验证状态 — 🟡
- **用途**：Store 下 Webhook Endpoint 的注册、验证、启用、Secret 轮换、禁用，及
  列表/验证状态展示。
- **端点（写，均已就绪，POST）**：create、`actions/request-verification`、
  `actions/activate`、`actions/rotate-secret`、`actions/disable`。
- **权限**：`store.write`（scoped，走 Step-up；action `webhook.endpoint.*`）。
- **特殊 UX**：所有操作走 Step-up；`rotate-secret` 首次一次性披露新 secret（同
  API Key 一次显示 UX）；endpoint 引用为 `whep_...`。
- **后端缺口（阻塞“列表和验证状态”读）**：**没有任何 GET 列表/详情端点**。因此
  ADM-006 的核心“列表 + 验证状态展示”暂时无法对接（`TEN-004/WH-005` 读侧未实现）。
  可先做“创建/操作”写流程，读侧待后端补 `GET .../webhook-endpoints`。

#### `ADM-007` 用户 / 角色基础页面 — ⛔
- **用途**：管理员用户、角色、权限绑定的查看/管理。
- **后端缺口**：`AUTH-001` 只落了 users/roles/permissions/bindings 的 migration，
  **无任何 `/api/admin/v1/users` `/roles` 读写端点**。整页阻塞。可先做占位 + 权限
  入口预留。

#### `ADM-008` Audit 基础查询 — ⛔
- **用途**：只读审计日志查询。
- **后端缺口**：无 `/audit-logs` 端点（`04 §5.2` 列为后续目标）。整页阻塞。

---

### A3 — 多货币 / 报价 / 钱包 / Invoice

> 整个 A3 前端目前**几乎全部阻塞**：`04 §5.2` 的能力表明确说明只有六个 GET + 八个
> 受控写 + Webhook Endpoint 已接通，`/currencies` `/rate-*` `/wallets`
> `/payment-intents` `/invoices` 全是后续目标。领域后端逻辑（RATE/WAL/INV）已大量
> 实现，但**没有 Admin HTTP 读写端点暴露**。

#### `ADM-101` Currency / Rate source / Quote 页面 — ⛔
- **用途**：计价币种注册/启停、rate source（固定价/主备/优先级/健康）、rate
  pair（绝对 min/max、来源数/偏差、markup、config version）、行情与报价快照。
- **后端缺口**：无 `/currencies` `/chain-assets` `/rate-sources` `/rate-pairs`
  `/rate-quotes` 端点。领域侧 `RATE-001..012` 多已实现，但管理写 API、rate
  pair 告警/metrics/运维 UI 明确未做（`RATE-005/014` 未完成）。整页阻塞。

#### `ADM-102` Wallet / 授权 / 容量 / 健康 — ⛔
- **用途**：钱包地址、Store 授权、控制权 challenge、Tether blacklist、隔离、限额、
  容量、健康。
- **后端缺口**：无 `/wallets` 端点及 `verification-challenges` /
  `recheck-compliance` / `enable` / `quarantine` / `disable` 命令（`04 §5.3` 全为
  后续目标；`WAL-001` 管理 CRUD 未实现）。整页阻塞。

#### `ADM-103` Payment Intent / Invoice 列表 / 筛选 / 详情 — ⛔
- **用途**：Admin 侧订单/账单列表、筛选、详情。
- **后端缺口**：无 Admin `/payment-intents` `/invoices` 读端点（`INV-009` 商户
  查询 API 亦未完成；只有商户侧 `POST /api/v1/payment-intents` 创建）。整页阻塞。

#### `ADM-104` Status history / 金额维度 / 差额展示 — ⛔
- **用途**：账单十态状态历史、计价金额 vs 实际 USDT 金额、少付/多付差额。
- **后端缺口**：同上，无 Invoice 读端点。整页阻塞。

#### `ADM-105` Dashboard 静态指标骨架 — 🟡（仅骨架）
- **用途**：指标摘要/趋势的**静态骨架**（本任务定义即“静态”）。
- **可做**：用 INFRA-7 的 `<ChartPanel>` 搭 KPI 卡 + 图表**布局与 mock**。
- **后端缺口**：`/dashboard` 指标端点未实现，真实数据等 `ADM-305`。

---

### A5 — 链交易 / 匹配 / Watcher 健康

> 领域侧 Watcher/Matcher（`TRON-*`/`PAY-*`）已实现严格子集，但**无任何 Admin HTTP
> 端点**暴露链事实、allocation 或健康。整个 A5 前端阻塞。

#### `ADM-201` 链交易列表（txid / event index / block） — ⛔
后端缺口：无 `/blockchain-transactions` 端点。阻塞。

#### `ADM-202` Invoice allocations 和 confirmation — ⛔
后端缺口：无 Invoice/allocation 读端点。阻塞。

#### `ADM-203` Partial / Overpaid / Unmatched / Ambiguous — ⛔
后端缺口：无 manual-review-cases / invoice 读端点。阻塞。

#### `ADM-204` Manual Review command UI — ⛔
- **用途**：人工复核命令（bind-transaction、accept-overpayment、continue-partial、
  record-refund、resolve-no-valid-payment）。
- **后端缺口**：这些命令在 `04 §5.3` 全为“后续目标”；`resolve-no-valid-payment`
  虽在 Step-up registry 有条目，但**HTTP 路由与业务 handler 未挂载**，旧 resolver
  EXECUTE 已撤销。整页阻塞（Step-up 编排基础设施已就绪，等 handler 落地即可接）。

#### `ADM-205` Watcher / provider / cursor 健康 — 🟡（仅基础 live/ready）
- **可做**：接 `/health` `/health/live` `/health/ready` `/health/database`
  `/health/redis` 显示 API 层基础健康。
- **后端缺口**：无 watcher/provider group/cursor lag/finality quorum 明细健康端点
  （`/health/components` 为后续目标）。核心 Watcher 可视化阻塞。

---

### A6 — Webhook / Telegram / Dashboard

#### `ADM-301` Webhook Event / Delivery / Attempt 查看 — ⛔
后端缺口：无 `/webhook-events` `/webhook-deliveries` 读端点（WH 发送侧多已实现，
但无 Admin 读 API）。阻塞。

#### `ADM-302` 安全的截断请求 / 响应展示 — ⛔
依赖 ADM-301 读端点。阻塞。

#### `ADM-303` 手动 retry / endpoint disable — 🟡
- **可做**：`endpoint disable` 已就绪
  （`POST .../webhook-endpoints/{endpoint_no}/actions/disable`，Step-up）。
- **后端缺口**：`POST /webhook-deliveries/{delivery_id}/actions/retry`（`WH-011`）
  **未实现**。retry 阻塞，disable 可做。

#### `ADM-304` Telegram 管理 — ⛔
后端缺口：`NTF-001..005` 全未实现，无 `/notifications/telegram` 端点。阻塞。

#### `ADM-305` Dashboard 真数据（订单/成功/金额/异常/钱包） — ⛔
后端缺口：无 `/dashboard` 指标端点。阻塞（骨架见 ADM-105）。

#### `ADM-306` 日趋势（按 Merchant 时区 / 计价币种分组） — ⛔
后端缺口：无趋势聚合端点。阻塞。

#### `ADM-307` 系统健康和队列积压 — 🟡
- **可做**：`/health/*` 基础健康面板。
- **后端缺口**：队列积压 / Outbox / DLQ / cursor lag 指标端点未暴露。仅基础健康
  可做。

---

## 4. 实现优先级建议

### 阶段 P0 — 公共基础设施（先做，解锁一切）
1. INFRA-1 脚手架/部署形态。
2. INFRA-3 Axios 拦截器（token 刷新 / CSRF / Step-up 编排 / 幂等 / 脱敏）——**全站
   最高杠杆项**，A2 的写页面全部依赖它。
3. INFRA-2 登录/TOTP/会话（`ADM-001`）。
4. INFRA-5 权限守卫 + INFRA-6 布局/错误/空状态（`ADM-002`）。
5. INFRA-4 Step-up 弹窗、INFRA-7 ECharts 封装。

### 阶段 P1 — A2 业务页面（后端已就绪，立即可交付）
可**直接对接现有后端、无阻塞**的页面：
- `ADM-003` Merchant 管理（✅ 完整）
- `ADM-005` API Key（✅ 完整，含一次性披露 UX）
- `ADM-004` Store（🟡 做已支持字段：name/domain/pricing/matching/TTL/markup；
  IP/品牌/回调/安全配置留占位待后端）
- `ADM-006` 的**写流程**（create/verify/activate/rotate/disable，✅）；列表/状态
  展示待后端 GET（🟡）

这一批能让“两个 Merchant/Store/API Key 完全隔离 + 一次显示 + CAS 冲突”这条 A2
Exit Gate 的前端侧闭环。

### 阶段 P2 — 骨架先行、等后端补齐即可对接
- `ADM-105` Dashboard 静态骨架（🟡 mock）
- `ADM-205` / `ADM-307` 基础健康面板（🟡 `/health/*`）
- `ADM-303` 的 endpoint disable（🟡）

### 阶段 P3 — 因后端 API 未完成而暂时阻塞（前端排队，等端点）
按依赖顺序，等后端补齐读/写端点后再实现：
- **A2 收尾**：`ADM-007` 用户/角色、`ADM-008` Audit、`ADM-006` Webhook Endpoint
  列表读、`ADM-004` 的 IP/品牌/回调/安全配置。
- **A3**：`ADM-101` Currency/Rate、`ADM-102` Wallet、`ADM-103/104` Invoice 读与
  详情。
- **A5**：`ADM-201` 链交易、`ADM-202` allocations、`ADM-203` 异常分类、`ADM-204`
  Manual Review 命令、`ADM-205` Watcher/provider/cursor 明细健康。
- **A6**：`ADM-301/302` Webhook 事件/投递查看、`ADM-303` delivery retry、`ADM-304`
  Telegram、`ADM-305/306` Dashboard 真数据与趋势、`ADM-307` 队列积压指标。

### 阻塞根因一览（等待的后端任务）
| 前端任务 | 阻塞在 | 缺口性质 |
|---|---|---|
| ADM-006 读 | `TEN-004`/`WH-005` | 无 `GET webhook-endpoints` |
| ADM-004 IP/品牌 | `TEN-002/003` | store 配置字段未扩展 |
| ADM-007 | 无 users/roles 端点 | 只有 DB migration |
| ADM-008 | 无 `/audit-logs` | — |
| ADM-101 | RATE 管理写/UI（`RATE-005/014`） | 无 `/currencies` `/rate-*` |
| ADM-102 | `WAL-001` 及 wallet 命令 | 无 `/wallets` |
| ADM-103/104 | `INV-009` | 无 Admin `/invoices` `/payment-intents` |
| ADM-201/202/203 | `PAY-*` 读端点 | 无链交易/allocation 端点 |
| ADM-204 | Invoice 高风险命令 handler | 路由未挂载（仅 Step-up registry 条目） |
| ADM-205 | `/health/components` 等 | 仅基础 `/health/*` |
| ADM-301/302 | Webhook 读端点 | — |
| ADM-303 retry | `WH-011` | 无 delivery retry 端点 |
| ADM-304 | `NTF-*` | 全未实现 |
| ADM-305/306/307 | `/dashboard` 指标端点 | — |

---

## 5. 落地提示（跨页面复用）

- **游标分页**：所有 GET 列表按后端游标分页设计（不要假设 offset/total）。
- **统一 404**：跨租户访问后端一律返回 404 隐藏存在性；前端 404 文案不要暗示
  “无权限 vs 不存在”。
- **`ACTIVE` ≠ payment-ready**：Merchant/Store/API Key 的 `ACTIVE` 只是行政激活，
  UI 必须避免“已激活即可收款”的误导（钱包/汇率/链/回调尚未就绪）。
- **一次性 secret**：API Key create 与 Webhook rotate-secret 共用同一“一次显示”
  组件与安全文案。
- **Step-up 请求体不可变**：`request_body_sha256` 在 challenge 时已绑定，verify 后
  发写请求必须用**完全相同的原始 body 与同一 Idempotency-Key**，任何字段变化都会
  导致后端拒绝。
- **同源限制**：短期内不做跨域；开发用 Vite proxy，生产同源挂 `/admin/`。
