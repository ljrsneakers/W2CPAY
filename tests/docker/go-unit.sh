#!/usr/bin/env bash
#
# go-unit.sh — 一次性 Docker 容器内的 Go "编译 + 纯内存单测" 复跑脚本
# =============================================================================
# 用途
#   本机无原生 Go 工具链，但有 Docker。此脚本用一个 `--rm` 的一次性
#   golang 容器，对指定的一组 Go 包顺序执行 `go build` -> `go vet`
#   -> `go test -count=1`。任一步失败即以非零码退出。末尾始终打印本次 run-id。
#
#   默认包集合是仓库中已知可编译的两个包：
#       ./internal/tenant/  ./cmd/api/
#   可通过命令行参数覆盖，例如：
#       tests/docker/go-unit.sh ./internal/tenant/ ./pkg/foo/
#
# 为什么本脚本【不】走 AGENTS.md 的 PostgreSQL 生命周期契约
#   AGENTS.md / tests/docker/*lifecycle* 的所有权与清理契约，针对的是
#   "需要拉起 PostgreSQL fixture 的长驻测试容器"（`docker run -d`、显式网络/
#   数据卷、trap 清理、按精确标签校验残留等）。本脚本只做"编译 + 纯内存单测"：
#     - 用 `docker run --rm` 一次性容器，进程退出即由 Docker 自动删除；
#     - 不创建 PostgreSQL，不创建网络、卷或持久镜像；
#     - 没有任何需要在 finally/trap 中回收的持久资源。
#   因此它天然不落入那套 PG-fixture 生命周期约束（该契约的 bash 自检
#   self-test-bash.sh 甚至明确把 `docker run --rm` 视为"绕过精确清理"而禁止
#   在 PG runner 中出现）。为符合契约"精神"、便于审计与被 stale 清理器识别，
#   本脚本仍给这唯一的一次性容器打上三枚所有权标签：
#       w2cpay.test=true
#       w2cpay.test.run=<随机 32 位 hex>
#       w2cpay.test.created-at=<Unix 秒>
#
# 联网策略
#   主机 module 缓存不完整，故【不】使用 GOPROXY=off。保留默认代理，容器有网，
#   缺失模块会联网下载并顺便回填挂载进来的主机缓存。
#
# 环境变量（均可选，用于覆盖默认值）
#   W2CPAY_GO_IMAGE     容器镜像，默认 golang:1.26.5（匹配 go.mod）
#   W2CPAY_GO_MODCACHE  主机 module 缓存目录，默认 $HOME/go/pkg/mod
# =============================================================================

set -euo pipefail

# --- 定位仓库根（脚本位于 tests/docker/ 下） ---------------------------------
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

IMAGE="${W2CPAY_GO_IMAGE:-golang:1.26.5}"
MODCACHE_HOST_RAW="${W2CPAY_GO_MODCACHE:-${HOME}/go/pkg/mod}"

# 默认包集合（仓库中已知可编译的包）。命令行参数存在时整体覆盖。
if [[ $# -gt 0 ]]; then
  PKGS=("$@")
else
  PKGS=(./internal/tenant/ ./cmd/api/)
fi

fail() {
  echo "go-unit.sh: $*" >&2
  exit 1
}

# --- 生成随机 32 位 hex run-id（与 lifecycle helper 同款算法） ---------------
new_run_id() {
  local id=''
  if command -v openssl >/dev/null 2>&1; then
    id="$(openssl rand -hex 16)" || return 1
  elif [[ -r /dev/urandom ]] && command -v od >/dev/null 2>&1; then
    id="$(od -An -N16 -tx1 /dev/urandom | tr -d '[:space:]')" || return 1
  else
    echo 'need openssl or /dev/urandom+od to generate a random 32-hex run id' >&2
    return 1
  fi
  [[ "$id" =~ ^[a-f0-9]{32}$ ]] || {
    echo 'failed to generate a canonical random 32-hex run id' >&2
    return 1
  }
  printf '%s\n' "$id"
}

RUN_ID="$(new_run_id)" || fail 'could not generate run id'
CREATED_AT="$(date -u +%s)"
[[ "$CREATED_AT" =~ ^[0-9]+$ ]] || fail 'could not generate created-at timestamp'

# --- 主机路径转换：Windows(Git Bash) 下转为 docker 可识别的 mixed 路径 -------
# cygpath -am 输出带盘符的正斜杠绝对路径（如 C:/Users/.../W2CPAY），
# 既是 Docker Desktop 认可的形式，又避免反斜杠转义问题。
host_path() {
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -am "$1"
  else
    printf '%s\n' "$1"
  fi
}

REPO_HOST="$(host_path "$ROOT")"
# 主机 module 缓存目录若不存在则创建，以便回填下载的模块。
mkdir -p "$MODCACHE_HOST_RAW" 2>/dev/null || true
MODCACHE_HOST="$(host_path "$MODCACHE_HOST_RAW")"

# --- 组装容器内命令（顺序 build -> vet -> test，任一失败即中断） -------------
PKGS_STR="${PKGS[*]}"
INNER_CMD="set -e; go build ${PKGS_STR} && go vet ${PKGS_STR} && go test ${PKGS_STR} -count=1"

echo '============================================================'
echo 'W2CPay Go 单测（一次性 --rm Docker 容器）'
echo "  镜像       : ${IMAGE}"
echo "  仓库(host) : ${REPO_HOST} -> /src"
echo "  modcache   : ${MODCACHE_HOST} -> /go/pkg/mod"
echo "  包集合     : ${PKGS_STR}"
echo "  run-id     : ${RUN_ID}"
echo "  created-at : ${CREATED_AT}"
echo '============================================================'

# --- 运行容器 ----------------------------------------------------------------
# MSYS_NO_PATHCONV / MSYS2_ARG_CONV_EXCL 阻止 Git Bash 把 /src、/go/pkg/mod
# 等容器内路径以及 -w、sh -c 参数误转换成 Windows 路径。
status=0
MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' \
docker run --rm \
  --label 'w2cpay.test=true' \
  --label "w2cpay.test.run=${RUN_ID}" \
  --label "w2cpay.test.created-at=${CREATED_AT}" \
  -v "${REPO_HOST}:/src" \
  -v "${MODCACHE_HOST}:/go/pkg/mod" \
  -w /src \
  "${IMAGE}" \
  sh -c "${INNER_CMD}" || status=$?

echo '------------------------------------------------------------'
if [[ "$status" -eq 0 ]]; then
  echo "go-unit.sh: PASS (build + vet + test 全绿)"
else
  echo "go-unit.sh: FAIL (退出码 ${status})"
fi
# 无论成败都打印 run-id，便于审计与残留核查。
echo "go-unit.sh: run-id=${RUN_ID}"
echo "go-unit.sh: 核查无残留: docker ps -a --filter label=w2cpay.test.run=${RUN_ID}  (应为空)"

exit "$status"
