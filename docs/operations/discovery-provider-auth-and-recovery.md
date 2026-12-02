# Discovery Provider Auth 与 BLOCKED Recovery（V52）

## Provider API Key 部署不变量

V40 Collector 只支持固定的 `API_KEY_HEADER`，请求 Header 固定为
`TRON-PRO-API-KEY`。API Key 明文不得进入环境变量、命令行、Compose 配置、数据库、
日志、镜像层或健康输出。生产配置只允许：

```text
W2CPAY_DISCOVERY_PROVIDER_AUTH_SCHEME=API_KEY_HEADER
W2CPAY_DISCOVERY_PROVIDER_CREDENTIAL_REF=secret://discovery/trongrid-a-v1
W2CPAY_DISCOVERY_PROVIDER_API_KEY_FILE=/run/w2cpay-secrets/provider_api_key
```

Credential Ref 是非秘密标识，必须与数据库 Claim 完全一致。A/B 必须使用不同 Ref、
不同 API Key、不同 SHA-256 fingerprint、不同 Provider Group/Operator/Trust Root、
不同数据库 LOGIN/DSN 和不同出口策略。不得通过复制同一 Key 到两个不同文件来满足
路径隔离。

API Key 使用宿主机预置的单文件只读 bind，不使用可能退化为 `root:root 0444` 的
Compose file-secret。生产 Linux 上文件必须：

- 是普通文件且路径本身及解析结果都不是符号链接；
- owner UID 为 Collector UID `10001`；
- mode 为 `0400` 或 `0600`；
- 生产预检要求长度为 32–512 bytes，只含无空白的 printable ASCII；
- A/B 文件路径和内容 SHA-256 均不相同。

`.dockerignore` 和 `.gitignore` 排除 `deploy/secrets/*`。不得为了构建方便把真实 Key
复制到仓库或镜像 Build Context。

## Fingerprint 注册与轮换

部署预检计算 Key 文件 SHA-256，并要求它等于对应独立性 Manifest 的
`credential_fingerprint`。数据库 Endpoint 还必须由受控注册流程保存同一
`credential_secret_ref` 和 fingerprint；运行时从 Claim 取得二者，精确比较 Ref，
并 constant-time 比较 Key SHA-256。预检脚本不具备数据库 owner 权限，不能代替
Endpoint 注册审批。

轮换必须创建新的 Credential Ref 和 fingerprint、推进 Endpoint 配置版本、更新对应
Slot 的 Manifest 和宿主机文件，再重启该 Slot。不得原地替换 Key 却保留旧 fingerprint，
也不得同时把同一轮换 Key 部署到 A/B。轮换期间任何 Ref、fingerprint 或配置版本不匹配
都会 fail closed。

## BLOCKED Recovery 职责分离

V52 Recovery 是四个独立的离线、一次性 Compose profile，不是常驻服务：

- Requester：绑定明确的 BLOCKED promotion、fresh replay aggregation、Activation、
  containment、理由、TTL、证据摘要与幂等摘要并创建请求；
- Security：独立检查 Provider、Activation、链冲突和安全证据后批准；
- Operations：独立检查 containment、付款影响和外部履约 ACK 后批准；
- Executor：在当前 generation 中重新验证全部条件并执行。

四个 DSN 文件分别由 `W2CPAY_DISCOVERY_RECOVERY_{REQUESTER,SECURITY,OPERATIONS,EXECUTOR}_DSN_FILE`
指定。每个文件必须指向唯一 LOGIN，且只拥有同名 capability。Compose profile 仅连接
internal database 网络，无端口、无 Provider credential/公网出口，DSN 以只读 bind
挂载；不得把任何恢复 capability 加到 API、Worker、Collector、Aggregator 或 Promoter。

旧 V1 `BLOCKED → LEASED` 路径已禁用。原 BLOCKED promotion 和证据永久保留，成功执行
只能把原 promotion 标记为 `ABANDONED`；BLOCKED 之后重新采集、审核的 replay 保持
`COMMITTED`，随后重新经过 Promoter、独立 Finality 和 Matcher。执行结果明确报告
`payments_changed=false` 与 `fulfillment_changed=false`。

## 事故操作流程

1. 停止 production discovery，保全数据库、日志、Provider 原始响应、Manifest、
   Activation 与履约证据；不得修改或删除链事实。
2. 在 BLOCKED 之后由独立 A/B Provider 重新采集，完成 containment assessment，记录
   明确 UUID 和证据 SHA-256；禁止使用“最新一条”隐式选择。
3. Requester 先运行 `request-v2` dry-run，复核输出后加 `--execute`。记录返回的 request ID。
4. Security 与 Operations 分别使用各自 profile 运行对应审批命令；两者不得共享人员、
   LOGIN、DSN、证据摘要或幂等摘要。
5. Executor 先运行 `status-v2`，确认 current generation、两项审批和未过期，再运行
   `execute-v2` dry-run；事故指挥官二次确认后才加 `--execute`。
6. 再次查询 `status-v2`，保存不可变审计与命令 JSON。确认旧 promotion 为
   `ABANDONED`、replay 为 `COMMITTED`，然后按正常门禁恢复 Promoter；不得据此直接发货。

命令统一要求 `--expected-database`，变更命令默认只 dry-run。示例入口：

```sh
docker compose --profile discovery-recovery-requester run --rm --no-deps \
  discovery-recovery-requester request-v2 --expected-database w2cpay [绑定参数...]
docker compose --profile discovery-recovery-security run --rm --no-deps \
  discovery-recovery-security approve-security-v2 --expected-database w2cpay [审批参数...]
docker compose --profile discovery-recovery-operations run --rm --no-deps \
  discovery-recovery-operations approve-operations-v2 --expected-database w2cpay [审批参数...]
docker compose --profile discovery-recovery-executor run --rm --no-deps \
  discovery-recovery-executor execute-v2 --expected-database w2cpay [执行参数...]
```

完整参数以 `/app/discovery-recovery <operation> -h` 为准。不得使用旧 V1 函数、直接 SQL、
`skip`、`latest`、`force-unblock` 或复用旧 generation 的审批/幂等材料。

## Production gate 与测试

`production-discovery` 默认不启动，`W2CPAY_DISCOVERY_PRODUCTION_GATE` 默认
`BLOCKED`。启动前必须同时通过独立性预检和 Provider Auth 预检。至少保留以下负向测试：

- 默认拓扑不包含 Collector/Aggregator/Promoter；
- A/B 共用 Key 路径、Key 内容、Ref 或 DSN 时拒绝；
- Key 为 symlink、错误 owner、group/world-readable、含换行或与 Manifest 指纹不符时拒绝；
- 明文 API Key 环境变量拒绝；Aggregator、Promoter 和 Recovery 无 Provider Key、
  Provider 环境、TRON 出口；
- Requester 自批、复用身份、过期审批、证据漂移、已撤销 principal 和重复执行均拒绝。

容器、文件、LOGIN 和 bridge 只能证明逻辑隔离，不能证明 Provider 在运营方、云账户、
ASN、节点实现或控制平面上真实独立。生产放行仍需要外部材料与双人审核。
