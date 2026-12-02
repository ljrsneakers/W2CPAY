# Production Activation 生命周期（V43）

## 状态与动作

Migration 43 的 `chain.production_activation_health_v1` 由专用、已绑定的
`w2cpay_activation_verifier_login` 调用，状态优先级为：

1. `REVOKED`：已有不可变紧急撤销事实；
2. `EXPIRED`：Attestation 已过期；
3. `INVALIDATED`：Provider Manifest、Binding 或 Group 配置已漂移/撤销；
4. `EXPIRING`：距到期不超过 24 小时；
5. `ACTIVE`。

`monitor-production-activation.sh` 每次都实时查询生产数据库，不把本地 Acceptance
Report 当作当前状态。`ACTIVE` 退出 0；`EXPIRING` 输出机器可读告警并退出 2，但不停止
服务；`EXPIRED`、`REVOKED`、`INVALIDATED` 只停止：

```text
discovery-collector-a
discovery-collector-b
discovery-aggregator
discovery-promoter
```

API、Payment Worker、Webhook Worker、Matcher、Finality Attestor、PostgreSQL、Redis、
Nginx 均不在停止 allowlist。数据库不可达或响应不可验证时输出 `UNKNOWN`、退出 3并告警，
不根据未经认证的状态调用 Docker；Discovery 进程自身的数据库健康和 Claim 门禁仍会
fail closed。终态安全停止退出 4。新的 Activation 不会由监控脚本自动重启服务，操作员
必须重新执行 V41 受控 Launcher。

## 配置安全

监控所用 libpq service file 和 DB Attestation export 必须是 root-owned、普通非软链接
文件。Service file 只允许 `0400/0600`，固定 section `[activation-verifier]` 和用户
`w2cpay_activation_verifier_login`。数据库密码由 libpq 读取，不出现在命令行、环境变量
或日志。Export 只含非秘密 UUID、摘要、版本和有效期。

监控进程需要访问 Docker socket，因此等价于宿主机高权限控制面。脚本把停止目标硬编码
为四个 Discovery 服务；不得把外部输入拼接成 Service 名，也不得给监控 LOGIN 底表
SELECT/写权限。

## Revoker 职责分离

紧急撤销使用独立 `w2cpay_activation_revoker_login` 和
`chain.revoke_production_activation_v1`。数据库拒绝 Requester、Security Reviewer 或
Operations Approver 使用同一 user 充当 Revoker；Revoker Binding 也必须能够单向
`ACTIVE → DISABLED/REVOKED`，不得复活。

`revoke-production-activation.sh` 只接受 root-owned `0400/0600` libpq service/reason
文件和摘要参数，使用 `[activation-revoker]`，不会读取 Verifier 或业务 DSN。建议
Revoker 凭据只放在独立 Break-glass 管理主机，不与生产监控 Service file 共存。撤销
提交后 DB Claim 立即拒绝，周期监控在下一轮停止四个 Discovery 服务。

## systemd 与 cron 示例

仓库提供：

- `deploy/systemd/w2cpay-activation-monitor.service.example`
- `deploy/systemd/w2cpay-activation-monitor.timer.example`
- `deploy/cron/w2cpay-activation-monitor.cron.example`

这些只是示例，安装、复制或启用操作不会由 Compose、安装脚本或更新脚本自动执行。
上线前应在测试主机验证 Docker Compose Project、路径、告警接收、终态停止 allowlist 和
权限。systemd 示例默认每五分钟检查；如果使用 cron，应配置退出 2/3/4 的日志告警。

启用 systemd 示例需要人工执行类似以下步骤，执行前必须审阅实际路径：

```sh
install -o root -g root -m 0644 deploy/systemd/w2cpay-activation-monitor.service.example /etc/systemd/system/w2cpay-activation-monitor.service
install -o root -g root -m 0644 deploy/systemd/w2cpay-activation-monitor.timer.example /etc/systemd/system/w2cpay-activation-monitor.timer
systemctl daemon-reload
systemctl enable --now w2cpay-activation-monitor.timer
```

仓库默认状态不会执行这些命令，也不会自动启用 Timer/Cron。
