# Finality Attestor A/B Compose 运行说明

本说明只覆盖两个已实现 runtime 的容器编排。它不创建 Provider Group，不预配
LOGIN，不验证运营商、节点、云账号、ASN 或控制面的经济独立性，也不表示已经具备
生产付款确认能力。

V37 状态：A/B manifest、独立数据库 LOGIN/DSN、`session_user` 到 Provider Group
的数据库身份门禁，以及不同 Compose Secret/egress 网络槽位已经实现。但独立
Discovery Collector A/B 与无 Provider Secret 的 Aggregator 尚未实现，legacy
combined Watcher 又已在 production 禁用。因此即使正确预配 Finality Attestor，
当前默认生产拓扑仍不能发现链上付款或完成链上收款。

## 1. 默认关闭

`finality-attestor-a` 与 `finality-attestor-b` 都属于显式
`finality-attestors` profile。普通 `docker compose up` 不会创建它们，也不要在
`.env` 或宿主机环境中全局设置 `COMPOSE_PROFILES`。

启用前必须完成：

1. 按[身份预配运行手册](finality-attestor-provisioning.md)审核并登记至少两个
   Provider Group；
2. 为 A/B 分别显式预配 group-bound、purpose-specific
   `w2cpay_finality_*_login`；
3. 创建两个不同的 Secret 文件
   `database_finality_attestor_a_url` 与
   `database_finality_attestor_b_url`，使用不同 LOGIN、密码和 DSN；
4. 确认两个 DSN 都只指向目标 W2C 数据库。运行时仍会校验 URL authority 与 pgx
   实际连接目标，拒绝 query 参数覆盖 user/host/port/database；
5. 完成下面的独立出口策略。

这些 DSN 不由 `make secrets`、通用 runtime-login provision 或通用凭据轮换生成。
A/B 服务也不依赖 `provision-runtime-logins`；身份缺失或错误时进程必须启动失败。

## 2. 网络边界

每个实例只挂两个 Compose 网络：

| 实例 | 数据库路径 | outward-facing 路径 |
|---|---|---|
| A | `database`（internal） | `finality-egress-a` |
| B | `database`（internal） | `finality-egress-b` |

两个实例仍共享 `database` bridge，以便访问同一 PostgreSQL；因此这不是两个容器
之间的完全网络隔离。它们不加入 `cache`、`application`、`api-proxy` 或通用
`egress`，也没有 Redis Secret、监听端口或持久卷。

两个 Docker bridge 只提供分开的 outward-facing 路径，不能单独构成目标域名/IP
allowlist，也不能证明 Provider 独立。TRON transport 明确忽略环境代理并直接拨号，
所以生产必须在 Ubuntu 宿主机的 nftables/UFW/FORWARD 规则或等价基础设施上，按
各自 bridge/interface 强制限制 DNS 与 HTTPS 目的地址。动态 DNS 地址必须由经过
审核的更新流程维护；默认拒绝未允许目的地。若无法实现这层策略，不要启用 profile。

## 3. 配置检查与启动

先检查 profile 展开结果：

```sh
docker compose --env-file .env \
  --profile finality-attestors config --quiet
bash tests/deploy/003_finality_attestor_compose.sh
```

确认 Secret、数据库身份和宿主机出口规则后，显式启动两个实例：

```sh
docker compose --env-file .env \
  --profile finality-attestors \
  up -d --no-deps finality-attestor-a finality-attestor-b
```

`--no-deps` 适用于数据库已迁移并健康的运行环境；首次部署应先完成常规迁移。不要
用这条命令绕过 v25 migration、Provider Group 审核或身份预配。

查看状态：

```sh
docker compose --env-file .env \
  --profile finality-attestors \
  ps finality-attestor-a finality-attestor-b
```

A/B 各自使用容器本地 heartbeat 文件。只有数据库 poll 新鲜，且成功持久化过真实
Provider observation，healthcheck 才能变为 healthy；空 claim 或失败后的空队列
不会置绿。

## 4. 更新和停用

当前通用 `update.sh`、`rollback.sh` 和 runtime DB credential rotation 不管理这个
显式 profile。执行应用更新前应在维护窗口中先停止 A/B；迁移、专用身份复核与出口
规则复核完成后再显式重建：

```sh
docker compose --env-file .env \
  --profile finality-attestors \
  stop finality-attestor-a finality-attestor-b
```

停用某个身份时，先按专用身份预配流程从权威 manifest 移除对应 principal，使其
进入终态 `REVOKED` 并终止数据库会话，再移除容器。仅停止容器不能撤销数据库权限。
