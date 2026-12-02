<#
.SYNOPSIS
  一次性 Docker 容器内的 Go "编译 + 纯内存单测" 复跑脚本（go-unit.sh 的 PowerShell 版）。

.DESCRIPTION
  本机无原生 Go 工具链，但有 Docker。此脚本用一个 `--rm` 的一次性 golang 容器，
  对指定的一组 Go 包顺序执行 `go build` -> `go vet` -> `go test -count=1`。
  任一步失败即以非零码退出。末尾始终打印本次 run-id。

  默认包集合是仓库中已知可编译的两个包：./internal/tenant/  ./cmd/api/
  可通过 -Packages 参数覆盖。

  行为与 tests/docker/go-unit.sh 完全一致：生成随机 32 位 hex run-id、给唯一的
  一次性容器打三枚所有权标签、`--rm`、挂载仓库 + module 缓存、跑 build+vet+test、
  任一步失败即非零退出、末尾打印 run-id。

  为什么本脚本【不】走 AGENTS.md 的 PostgreSQL 生命周期契约：
    AGENTS.md / *lifecycle* 的所有权与清理契约，针对的是"需要拉起 PostgreSQL
    fixture 的长驻测试容器"（docker run -d、显式网络/数据卷、trap/finally 清理、
    按精确标签校验残留）。本脚本只做"编译 + 纯内存单测"：用 `docker run --rm`
    一次性容器，进程退出即由 Docker 自动删除；不创建 PostgreSQL / 网络 / 卷 /
    持久镜像；没有任何需要回收的持久资源。因此它天然不落入那套约束。为符合契约
    精神并便于审计/被 stale 清理器识别，仍给容器打三枚所有权标签。

  联网策略：主机 module 缓存不完整，故【不】使用 GOPROXY=off。保留默认代理，
  容器有网，缺失模块会联网下载并顺便回填挂载进来的主机缓存。

.PARAMETER Packages
  要验证的 Go 包列表。省略时使用默认集合 ./internal/tenant/ ./cmd/api/。

.PARAMETER Image
  容器镜像，默认 golang:1.26.5（匹配 go.mod）。

.PARAMETER ModCache
  主机 module 缓存目录，默认 $HOME\go\pkg\mod。

.EXAMPLE
  pwsh -NoProfile -File tests/docker/Invoke-GoUnit.ps1

.EXAMPLE
  pwsh -NoProfile -File tests/docker/Invoke-GoUnit.ps1 -Packages ./internal/tenant/,./pkg/foo/
#>
[CmdletBinding()]
param(
  [string[]]$Packages,
  [string]$Image = 'golang:1.26.5',
  [string]$ModCache
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# --- 定位仓库根（脚本位于 tests/docker/ 下） ---------------------------------
$root = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).Path

if (-not $Packages -or $Packages.Count -eq 0) {
  $Packages = @('./internal/tenant/', './cmd/api/')
}

if ([string]::IsNullOrWhiteSpace($ModCache)) {
  $ModCache = Join-Path $HOME 'go/pkg/mod'
}

# --- 生成随机 32 位 hex run-id（与 PS lifecycle 模块同款算法） ---------------
$runId = [Guid]::NewGuid().ToString('N').ToLowerInvariant()
if ($runId -cnotmatch '^[a-f0-9]{32}$') {
  throw "failed to generate a canonical random 32-hex run id: $runId"
}
$createdAt = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds().ToString()

# --- 主机路径：Docker Desktop 认可带盘符正斜杠的 mixed 路径 ------------------
function ConvertTo-DockerHostPath {
  param([Parameter(Mandatory)][string]$Path)
  # 统一为绝对路径并把反斜杠换成正斜杠，避免转义问题。
  return ((Resolve-Path -LiteralPath $Path).Path -replace '\\', '/')
}

$repoHost = ConvertTo-DockerHostPath $root
# 主机 module 缓存目录若不存在则创建，以便回填下载的模块。
if (-not (Test-Path -LiteralPath $ModCache)) {
  New-Item -ItemType Directory -Force -Path $ModCache | Out-Null
}
$modCacheHost = ConvertTo-DockerHostPath $ModCache

# --- 组装容器内命令（顺序 build -> vet -> test，任一失败即中断） -------------
$pkgsStr  = ($Packages -join ' ')
$innerCmd = "set -e; go build $pkgsStr && go vet $pkgsStr && go test $pkgsStr -count=1"

Write-Host '============================================================'
Write-Host 'W2CPay Go 单测（一次性 --rm Docker 容器）'
Write-Host "  镜像       : $Image"
Write-Host "  仓库(host) : $repoHost -> /src"
Write-Host "  modcache   : $modCacheHost -> /go/pkg/mod"
Write-Host "  包集合     : $pkgsStr"
Write-Host "  run-id     : $runId"
Write-Host "  created-at : $createdAt"
Write-Host '============================================================'

# --- 运行容器 ----------------------------------------------------------------
$dockerArgs = @(
  'run', '--rm',
  '--label', 'w2cpay.test=true',
  '--label', "w2cpay.test.run=$runId",
  '--label', "w2cpay.test.created-at=$createdAt",
  '-v', "${repoHost}:/src",
  '-v', "${modCacheHost}:/go/pkg/mod",
  '-w', '/src',
  $Image,
  'sh', '-c', $innerCmd
)

& docker @dockerArgs
$status = $LASTEXITCODE

Write-Host '------------------------------------------------------------'
if ($status -eq 0) {
  Write-Host 'Invoke-GoUnit: PASS (build + vet + test 全绿)'
} else {
  Write-Host "Invoke-GoUnit: FAIL (退出码 $status)"
}
# 无论成败都打印 run-id，便于审计与残留核查。
Write-Host "Invoke-GoUnit: run-id=$runId"
Write-Host "Invoke-GoUnit: 核查无残留: docker ps -a --filter label=w2cpay.test.run=$runId  (应为空)"

exit $status
