# Go 单测（一次性容器，无需 PostgreSQL fixture）

本机无原生 Go 工具链但有 Docker 时，用一次性 `--rm` 的 `golang` 容器复跑后端
"编译 + 纯内存单测"。两个等价脚本：

- Bash：`tests/docker/go-unit.sh`
- PowerShell：`tests/docker/Invoke-GoUnit.ps1`

二者行为一致：生成随机 32 位 hex run-id，给唯一的一次性容器打三枚所有权标签
（`w2cpay.test=true`、`w2cpay.test.run=<32hex>`、`w2cpay.test.created-at=<Unix 秒>`），
以 `--rm` 挂载仓库到 `/src`、主机 module 缓存到 `/go/pkg/mod`，在容器内顺序执行
`go build` → `go vet` → `go test -count=1`，任一步失败即以非零码退出，末尾始终打印
run-id 与残留核查命令。

## 用法

```bash
# 默认包集合：./internal/tenant/ ./cmd/api/
make test-go-unit

# 覆盖包集合
make test-go-unit PKGS='./internal/tenant/ ./pkg/foo/'

# 直接调脚本（默认集合 / 自定义集合）
bash tests/docker/go-unit.sh
bash tests/docker/go-unit.sh ./internal/tenant/ ./pkg/foo/

# PowerShell 版
pwsh -NoProfile -File tests/docker/Invoke-GoUnit.ps1
pwsh -NoProfile -File tests/docker/Invoke-GoUnit.ps1 -Packages ./internal/tenant/,./pkg/foo/
```

可选环境变量 / 参数：`W2CPAY_GO_IMAGE`（默认 `golang:1.26.5`，匹配 `go.mod` 的
go 1.26.0 / toolchain go1.26.5）、`W2CPAY_GO_MODCACHE`（PowerShell 为 `-ModCache`，
默认 `$HOME/go/pkg/mod`）。

## 联网策略

主机 module 缓存不完整，脚本**不**使用 `GOPROXY=off`：保留默认代理，容器联网
下载缺失模块并顺便回填挂载进来的主机缓存。

## 为什么这里不需要 PostgreSQL fixture / 不受本文下方生命周期契约约束

本文下方 "Docker test lifecycle" 那套所有权与清理契约，针对的是**需要拉起
PostgreSQL fixture 的长驻测试容器**（`docker run -d`、显式网络/数据卷、
trap/finally 清理、按精确标签校验残留）。这两个 Go 单测脚本只做"编译 + 纯内存
单测"：

- 用 `docker run --rm` 一次性容器，进程退出即由 Docker 自动删除；
- 不创建 PostgreSQL，不创建网络、卷或持久镜像；
- 没有任何需要在 finally/trap 中回收的持久资源。

因此它天然不落入 PG-fixture 生命周期约束（`self-test-bash.sh` 甚至把
`docker run --rm` 视为"绕过精确清理"而在 PG runner 中禁止）。脚本仍给唯一的
一次性容器打上三枚所有权标签，以符合契约精神、便于审计与被 stale 清理器识别。
运行后可用以下命令确认零残留（应为空）：

```bash
docker ps -a --filter label=w2cpay.test.run=<本次 run-id>
```

## 两处预先存在、与本脚本无关的全仓 build 失败

全仓 `go build ./...` 有两处预存失败，**与本任务无关**，脚本默认只跑已知可编译
的包集合，绝不去"修"它们：

- `cmd/w2cpayctl`：依赖 Windows 下不可用的 unix 系统调用；
- `internal/finalityanchorworkflow`：`finalityanchorjournal.Next` 未定义（冻结区）。

如需验证其它包，通过 `PKGS=`（Makefile）或脚本参数覆盖默认集合即可。

# Docker test lifecycle

This module gives disposable Docker tests one unique run ID and three labels:

- `w2cpay.test=true`
- `w2cpay.test.run=<32-character run ID>`
- `w2cpay.test.created-at=<Unix timestamp>`

Every container, network, volume, and uniquely built image created by a test must receive all arguments
returned by `Get-W2CPayDockerTestLabelArguments`. Cleanup selects both ownership
and run labels, verifies them again with `docker inspect`, removes containers with
`rm -f -v`, then removes networks, volumes, and images, retries bounded Docker Desktop
delays, and fails if anything remains. It never performs a global prune.

Typical runner structure:

```powershell
Import-Module "$PSScriptRoot/../docker/W2CPayDockerTestLifecycle.psd1" -Force

$run = New-W2CTestRun
try {

  $labels = @(Get-W2CPayDockerTestLabelArguments -Run $run)
  $network = New-W2CPayDockerTestResourceName -Run $run -Component 'net'
  $data = New-W2CPayDockerTestResourceName -Run $run -Component 'data'
  $postgres = New-W2CPayDockerTestResourceName -Run $run -Component 'pg16'

  Invoke-W2CDocker -Arguments (@('network', 'create', '--internal') + $labels + @($network)) -Context 'create test network' | Out-Null
  Invoke-W2CDocker -Arguments (@('volume', 'create') + $labels + @($data)) -Context 'create test volume' | Out-Null
  Invoke-W2CDocker -Arguments (@(
    'run', '-d', '--name', $postgres
  ) + $labels + @(
    '--network', $network,
    '--mount', "type=volume,src=$data,dst=/var/lib/postgresql/data",
    '-e', 'POSTGRES_PASSWORD=PUBLIC_TEST_ONLY',
    'postgres:16-alpine'
  )) -Context 'start test PostgreSQL' | Out-Null

  # Test body. One-shot helper containers must receive the same labels too.
} finally {
  Remove-W2CTestRunResources -Run $run
  Assert-NoW2CTestRunResidue -Run $run
}
```

Bash runners source `w2cpay-docker-test-lifecycle.sh`, call
`w2cpay_test_lifecycle_init` and `w2cpay_test_install_traps`, and pass
`"${W2CPAY_TEST_LABEL_ARGS[@]}"` to every created Docker resource. PostgreSQL
must be mounted on an explicitly created, labelled data volume; relying on the
image's anonymous `/var/lib/postgresql/data` volume leaks storage after normal
test cleanup.

## PostgreSQL migration fixtures

`W2CPayPostgresTestFixture.psd1` builds the minimal test-only migration image
from `Dockerfile.migrate`, starts exact PostgreSQL 16.14 containers on an
unpublished internal network, uses explicit labelled data volumes and SCRAM
host authentication, and verifies three consecutive readiness probes before a
test can use the database. `Invoke-W2CTestMigration` always requires an exact
release-approved target version.

The following upgrade and concurrency runners are self-contained examples;
neither depends on a fixed, long-lived database container:

```powershell
pwsh -NoProfile -File tests/deploy/verify-v45-fence-from-v29.ps1
pwsh -NoProfile -File tests/deploy/verify-activation-impact-concurrency.ps1
```

Both runners normally clean only their own RunId. Pass
`-CleanStaleTestResources` only from an explicit maintenance/CI invocation to
remove timestamped W2CPay test runs older than 24 hours.

Run the Pester-independent syntax/contract check:

```powershell
pwsh -NoProfile -File tests/docker/self-test.ps1
```

Run the Docker-free Bash syntax and lifecycle contract check (it validates the
M55 runners and the PostgreSQL restore-isolation runner without creating
containers):

```bash
bash tests/docker/self-test-bash.sh
```

Preview stale runs older than one day (the default does not remove anything):

```powershell
pwsh -NoProfile -File tests/docker/clear-stale.ps1
```

Apply the exact-label cleanup only after reviewing the preview:

```powershell
pwsh -NoProfile -File tests/docker/clear-stale.ps1 -MinimumAgeMinutes 1440 -Apply -Confirm:$false
```

Undated resources are skipped unless `-IncludeUndated` is also supplied. This
prevents the sweeper from adopting arbitrary resources that merely copied the
owner label.

The stale sweeper also inspects container state and skips an entire run when
any container in that run has `Running=true`. The result is reported as
`SKIPPED` with `reason=active_running_container`. This protection applies even
when the run is old enough and `-Apply` was supplied.

`-IncludeRunningRuns` is an explicit high-risk override. Use it only after
reviewing the run and confirming that its active containers may be stopped and
removed; all normal age, ownership-label, `-Apply`, and confirmation safeguards
still apply:

```powershell
# Preview first; this does not remove anything.
pwsh -NoProfile -File tests/docker/clear-stale.ps1 -MinimumAgeMinutes 1440 -IncludeRunningRuns

# High risk: include eligible runs even when one or more containers are running.
pwsh -NoProfile -File tests/docker/clear-stale.ps1 -MinimumAgeMinutes 1440 -IncludeRunningRuns -Apply -Confirm:$false
```
