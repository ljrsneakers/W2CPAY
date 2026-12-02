# Rate Ingestor 受信任汇率运行契约

状态：v24 数据库、provider primitives 和可执行 `cmd/rate-ingestor` 已落地。
本文可用于受控开发/测试环境，但生产 Source 尚未注册/审批，也没有真实外部网络
联调或 shadow 运行证据，因此不是生产就绪声明。

## 1. 当前能力与缺口

当前已实现：

- `internal/rates`：`numeric(38,18)` 等价 Decimal、DIRECT/INVERSE 规范化、
  Source/Trust Domain/Pair Scope、同 Source Backend 优先级 failover primitive、
  timeout/circuit/half-open、独立 Source 并发 collection、新鲜度、canonical
  evidence SHA-256、v2 Provider-event identity duplicate/conflict；
- `internal/ratehttp`：compile-time trusted host、DNS 后 IP 校验、禁止环境代理与
  redirect、TLS 和有界超时；
- `internal/rateproviders`：`COINBASE_EXCHANGE`、`KRAKEN_SPOT`、
  `MANUAL_FIXED` adapter 的离线测试。HTTP adapter 固定官方 host/path、限制响应
  体、拒绝重复 JSON key/尾随内容，只接受 string Decimal，并生成稳定的
  provider-specific identity/price/time 或摘要 evidence，不把 raw body 存入
  evidence；Manual Fixed 不发网络请求；
- `000024`：Provider/Endpoint/Pair Config、租约/退避/熔断状态、不可变
  REGISTERED_PROVIDER provenance，以及 Rate Ingestor 专用数据库 principal；
- `internal/rateingestor`：只调用三条窄数据库函数的 repository、并发有界
  scheduler、只领取能够立即处理的 claim wave、lease/config fencing、失败
  分类与进程内健康 snapshot；
- `cmd/rate-ingestor`：独立最小权限 DSN、固定外连 host allowlist、无 Redis
  依赖，完整 claim → adapter → ingest → complete 流程；只有首次成功 cycle 后，
  且 PostgreSQL Ping 与 scheduler freshness 同时健康时才刷新本地 heartbeat；
- 配置、Dockerfile/Compose service、并发运行的 scheduler/heartbeat 与有界
  graceful shutdown。

仍未实现：

- credential-secret resolver 和凭据轮换；
- Provider/Endpoint/Pair 的受控管理/审批；
- 同一 Source ordered Endpoint 集合的持久化及 composition 映射；
- HTTP/Prometheus 健康与明细 metrics endpoint；
- 生产 Source seed、真实外部网络联调、故障注入和长期 shadow 运行。

因此当前镜像/Compose 可以运行受控采集进程，但不能被视为已配置、已验证的生产
行情服务。没有经审批且仍新鲜的数据库 evidence 时，非 identity 报价必须
fail closed。

当前 runtime 只接受以下 provider code：

| Provider code | 当前 trust boundary | 网络/认证 |
|---|---|---|
| `COINBASE_EXCHANGE` | `trust_domain=coinbase.com` | 固定 `api.exchange.coinbase.com/products/{product}/ticker`；`ExternalEventID=trade_id`，price/timestamp 进入内容证据；`auth_scheme=NONE` |
| `KRAKEN_SPOT` | `trust_domain=kraken.com` | 固定 `api.kraken.com/0/public/Trades`；取 `count=1&assetVersion=1` 的最后成交；`ExternalEventID=trade_id`，price/timestamp 进入内容证据；`auth_scheme=NONE` |
| `MANUAL_FIXED` | 平台审批的独立固定价策略身份 | 不发 HTTP；事件 ID 由 Pair Scope config version 与 collector timestamp 组成；`auth_scheme=NONE` |

所有三种当前实现都要求空 `credential_secret_ref` 和空 credential fingerprint。
Schema 中的 Secret reference 只为后续认证型 Provider 预留，当前非空配置
fail closed。`tls_spki_sha256` 同样仅为 schema 预留；runtime 尚未执行 SPKI
校验，V1 列值必须为 `NULL`，非 `NULL` 配置 fail closed。

Kraken 的 `last` cursor 必须是合法正整数，但它只是响应/分页契约校验，不是成交
身份，也不进入 canonical evidence。这样 cursor 漂移不会把同一成交伪装成新
事件；相反，同一 `observed_at` 的不同 `trade_id` 会保持为两个不同事件。

## 2. 信任模型

`Source` 是一个独立经济来源及其平台注册 `trust_domain`，不是一个 URL。
Provider response、Merchant 输入和 Endpoint metadata 都不能声明受信身份。

- 同一 Source 的多个 Backend/Endpoint 只做传输故障切换，合计一票；
- 只有不同 `trust_domain` 才能满足 Pair `min_source_count`；
- 同上游 reseller、镜像域名、多个 API key 或同一集群不能伪装成多来源；
- `MARKET` 和 `MANUAL_FIXED` 不得在同一次 collection 中混算；
- Rate trust domain 与 TRON finality trust domain 是两套独立 registry/quorum。

v24 Pair Config 目前为每个 `provider_id + rate_pair_id` 持久化一个 selected
Endpoint，当前 composition 每次 claim 只注册并调用该 Endpoint。Go Registry 已
支持同 Source 多 Backend，但 ordered Endpoint 集合的数据库映射仍是上线前
缺口；Registry 也会在每次 collection 重建，因此其内存 backend circuit 不跨
claim 保留。当前跨轮次持久退避/熔断由数据库 runtime state 提供。禁止复制
Provider 行绕过。

## 3. 采集与租约

专用 principal 只能执行：

```text
pricing.claim_due_rate_provider_pairs_v1(uuid, integer, integer)
pricing.complete_rate_provider_poll_v1(uuid, integer, uuid, bigint, varchar, varchar, integer, integer)
pricing.ingest_exchange_rate_observation_v1(uuid, integer, uuid, integer, uuid, integer, uuid, bigint, varchar, numeric, timestamptz, timestamptz, jsonb)
```

当前循环：

1. 数据库 claim 函数允许 `1..100`，进程把配置 batch 分成不大于并发度的 wave，
   只领取可立即处理的到期 Pair；默认 batch 为 `32`、进程内并发度为 `8`，lease
   为 `5..300` 秒；
2. 保存返回的 owner、generation 和 Provider/Endpoint/Pair Config versions；
3. 构造 claim 选定的单一 Endpoint adapter，并设置 context timeout；当前不会
   自动切换到第二个 Endpoint；
4. 解析 Provider `ExternalEventID`、规范 Decimal、`observed_at`、
   `valid_until` 和 bounded evidence；
5. 用同一 lease fence 调用 ingest；
6. 用同一 fence complete，报告安全错误分类、HTTP 状态和 latency；
7. 每轮结束更新进程内 snapshot；只有至少一个 cycle 成功完成，且 PostgreSQL
   Ping 与 scheduler freshness 健康时刷新本地 heartbeat。无到期 claim 的成功
   cycle 也可证明调度器/数据库契约健康；即使本轮所有 Provider 都失败，只要
   每个失败已成功 complete 且没有 repository error，当前 Runner 仍把该轮记为
   scheduler success。Heartbeat 因此不证明成功 ingest 或存在新鲜市场 evidence，
   必须另外监控数据库 observation freshness 与 provider failure count。

claim 使用 `FOR UPDATE SKIP LOCKED`。租约过期、被接管或配置变化后，旧 owner 的
ingest/complete 必须失败；禁止在客户端把 stale-lease 当作普通重试成功。
complete outcome 只能是 `SUCCESS/TRANSIENT_FAILURE/PERMANENT_FAILURE`；
NULL/未知值必须返回 `INVALID_ARGUMENT`。数据库对 failure count、指数项和最大
backoff 做有界计算，不能由长期故障触发整数溢出。

新 Endpoint 默认使用 2000 ms connect timeout、3000 ms request timeout、
65536-byte response ceiling 和零 redirect，与默认 4 秒进程 run timeout 和
65536-byte 进程 ceiling 对齐。数据库允许的更宽范围只用于受审配置，不能绕过
进程 ceiling。

## 4. 行情接纳规则

数据库是最终接纳边界：

- Pair、Source、Trust Domain、kind 和配置版本由已登记数据派生；
- `rate` 必须是严格正的 `numeric(38,18)` 等价字符串，禁止 float；
- `observed_at` 不得超过配置的 future skew，也不能老于最大 observation age；
- `valid_until > observed_at`，且不能超过最大 validity；
- 有效期必须覆盖 Pair quote commit margin；
- V1 payment asset 仍固定 TRON Mainnet 官方 USDT-TRC20、6 decimals；
- evidence 必须是小型 JSON object，递归禁止 Secret/token/auth/password 等 key；
- Provider adapter 必须给出稳定 `ExternalEventID`。应用层 v2 observation key
  绑定 Pair Scope opaque key/config version、payment/pricing Pair、Source 与
  该 Provider event ID；数据库再保存该 key 的 SHA-256，并以
  `provider_pair_config_id + external_observation_id_sha256` 唯一；
- rate、`observed_at`、`valid_until`、trust/kind 和 canonical evidence digest
  属于内容 fingerprint，不属于事件身份。相同事件键与相同 fingerprint 只有在
  原行仍 ACTIVE 时返回 `REPLAYED`；原行已 REVOKED 时返回 `INELIGIBLE`，
  不得复活；相同事件键不同 fingerprint 是 `CONFLICT`，保留原证据并告警；
- `observed_at` 不再是唯一键。同一 Provider/Pair Config 在同一时间戳返回不同
  trade ID 时，两条 observation 可以并存，不能因时间精度碰撞误判为冲突。

`000024` up 会移除旧的
`rate_pair_id + pair_config_version + source_name + observed_at` 唯一约束，
改用上述 Provider-event identity。其 down 仅在不存在任何 v24
Provider/Endpoint/Pair Config/runtime/REGISTERED_PROVIDER evidence 且旧
LEGACY marker 未漂移时才允许恢复旧约束；它不是生产证据回滚机制。

Provider、Endpoint 或 Pair Config 更新必须精确 `config_version + 1`；Rate
Pair 的 status/version/安全字段变化也受监控。更新会清 lease、把 runtime 标为
`STALE_CONFIG` 并撤销依赖旧版本的 ACTIVE observations；circuit open 同样
撤销当前 ACTIVE evidence。API 只能消费仍 ACTIVE、新鲜并满足独立来源/偏差/
绝对边界的 observation/candidate。

## 5. Secret reference

Endpoint 只保存 opaque `credential_secret_ref` 和 32-byte fingerprint，绝不
保存 API key、Bearer token、HMAC secret 或 Authorization header。

当前 runtime 在 claim validation 阶段要求 `auth_scheme=NONE`、空 Secret
reference 和空 fingerprint；没有任何 resolver 调用，也不会静默忽略凭据配置。

上线前 resolver 必须满足：

- 仅专用 Rate Ingestor composition boundary 可调用；
- 对 ref 做 scheme/namespace allowlist，Merchant 无权提供 ref；
- 返回短生命周期 `[]byte`，不转为长生命周期 string；
- 不进入 evidence、metadata、日志、trace、panic、metric 或 Redis；
- timeout、撤销、轮换和 Secret Store 故障均 fail closed；
- 日志只记录稳定错误分类，不记录 ref、fingerprint 或认证头。

现有 Coinbase/Kraken public adapters 不使用凭据。任何新增需认证 adapter 必须
在 resolver、轮换和泄漏测试完成后才可注册。

## 6. 故障语义

| 事件 | 必须行为 |
|---|---|
| 当前 selected Endpoint timeout/429/5xx | 记录稳定失败分类并 complete，按 DB 策略退避/熔断；不得合成 observation |
| 未来同 Source ordered Endpoint failover | 只有持久映射与 composition 完成后才可切换；无论尝试多少 Endpoint 仍只算一票 |
| circuit open | 数据库撤销该配置的 ACTIVE evidence |
| 所有独立 Source 不足或过期 | PaymentIntent quote unavailable；禁止默认 1:1 |
| stale lease/config version | 拒绝 ingest/complete；重新 claim |
| Provider event identity replay/conflict | ACTIVE 同内容=`REPLAYED`；REVOKED 同内容=`INELIGIBLE`；同事件键不同内容=`CONFLICT`，禁止覆盖；同 timestamp 不同 event ID 保持独立 |
| Secret resolver 失败 | 仅该 Endpoint 失败；不得回退未认证 URL |
| PostgreSQL 不可用 | 不在内存积累可消费行情；停止 heartbeat |
| 进程崩溃 | 租约到期后由新 generation 接管 |

## 7. 监控与放行

当前可观测证据：

- 结构化日志与进程内 snapshot：last attempt/success、consecutive failure、
  claimed/ingested/replayed/provider failure/conflict/stale；
- 数据库 runtime state：lease generation、source/circuit state、next poll、
  最近成功/失败、受限错误码、HTTP status 与 latency；
- 本地 heartbeat marker：组合检查通过时刷新，不能替代 observation freshness。

仍需补齐的生产监控包括每 Source/Endpoint attempt 明细、lease takeover/
stale-owner reject、每 Pair 独立 fresh trust-domain 数、quote-unavailable age、
HTTP/Prometheus endpoint，以及未来 Secret resolver 的低基数错误分类。指标不得
把 Secret ref、fingerprint、完整 URL 或响应体放入 label。
顶层 `cmd/rate-ingestor` 失败日志只附加安全的 Go error `failure_type`，不输出
raw error、配置值或 Secret；详细诊断仍应使用前序结构化低基数事件。

生产放行前必须同时满足：

- 可运行 command、repository/scheduler、本地 heartbeat 和 graceful shutdown
  已具备并通过 Go race/vet 测试；`SQL022@v24` 已覆盖数据库最小 ACL 与租约契约；
- Restore/promotion 必须先通过 `SQL023` capability 全面审计：直接 ACL 只能是
  当前数据库 `CONNECT`、`pricing` `USAGE` 和三条窄函数 `EXECUTE`；应用
  relation/column/sequence/type/large-object/default ACL 必须为零，不得拥有
  数据库对象，且除扩展 routine 外不得对其他应用 routine 有有效 `EXECUTE`；
- 当前 Restore/Promotion 门禁还要求 exact
  `schema_migrations=25:clean`、真实 Rate Ingestor login
  的 transaction-rolled-back claim、ingest/complete `INVALID_ARGUMENT`，以及
  API login claim denial；同时必须通过只读 `SQL025` 的 TRON finality
  capability/schema/quorum 审计；
- Coinbase/Kraken 录制 fixture、sandbox/真实只读联调和 schema-drift 告警；
- 同 Source ordered Endpoint 持久映射/failover 只计一票、跨 Source quorum、
  stale lease、
  config-change revoke、`REPLAYED/INELIGIBLE/CONFLICT` 和 restart tests；
- Secret resolver/rotation/redaction tests（如启用认证 Endpoint）；
- 无生产默认价格；所有 Source/Endpoint/Pair 经审批、审计和 owner 归属确认；
- 连续 shadow 运行与人工对账完成。
