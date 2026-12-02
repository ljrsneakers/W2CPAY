#!/usr/bin/env bash
# =============================================================================
# tests/ci/amtool-check.sh — validate the Alertmanager config with amtool
# =============================================================================
# 为什么存在 / why
#   deploy/observability/alertmanager.yml 决定 8 条告警如何【路由】(按 severity
#   分流)与【抑制】(inhibit,压掉同一根因派生的下游症状)。路由/抑制的语法错误
#   (matcher 写法、缩进、未知字段)只有在 Alertmanager 加载配置时才会暴露。本脚本
#   用 amtool check-config 在 CI 里静态校验它,把这类错误左移。
#
#   与 tests/ci/promtool-check.sh 同风格:本机通常无原生 amtool,故回退到 pinned
#   prom/alertmanager 镜像(与 run.sh 用 pinned 容器一致)。
#
# 用法 / usage
#   tests/ci/amtool-check.sh
#
# 环境变量 / env
#   W2CPAY_ALERTMANAGER_IMAGE   校验用镜像,默认 prom/alertmanager:v0.27.0
#
# 退出码:配置不合法 → 非零(红)。无 amtool 且无 docker →【CI 内(CI 环境变量已置)
#   fail-closed=FAIL(4),本地 SKIP(0)】,诚实告知——CI 里静默跳过=假绿,绝不允许。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

OBS_DIR="deploy/observability"
CONFIG="$OBS_DIR/alertmanager.yml"
IMAGE="${W2CPAY_ALERTMANAGER_IMAGE:-prom/alertmanager:v0.27.0}"

if [[ ! -f "$CONFIG" ]]; then
  echo "amtool-check: no $CONFIG — nothing to check"
  exit 0
fi

echo "amtool-check: checking $CONFIG"

host_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -am "$1"; else printf '%s\n' "$1"; fi
}

# Fast path: a native amtool (e.g. a CI runner that installed it).
if command -v amtool >/dev/null 2>&1; then
  amtool check-config "$CONFIG"
  echo "amtool-check: check-config PASS (native amtool)"
  exit 0
fi

# Fallback: pinned Alertmanager image. The host (Windows/Git Bash) has no native
# amtool; mirror promtool-check.sh's containerized pattern.
if ! command -v docker >/dev/null 2>&1; then
  # CI 上下文 fail-closed:GitHub Actions 等 CI 恒设 CI=<非空>。在 CI 里既无原生 amtool
  # 又无 docker,则 Alertmanager 配置【根本没被校验】,静默 SKIP=假绿(空洞通过)。故 CI
  # 内二者皆缺 → 大声 FAIL;本地开发(CI 未设)保留诚实 SKIP。
  if [[ -n "${CI:-}" ]]; then
    echo "amtool-check: FAIL — in CI (CI=$CI) but neither amtool nor docker is available;" >&2
    echo "  the Alertmanager config was NOT validated and this MUST NOT be skipped silently. Provide" >&2
    echo "  docker or install amtool on the runner (see .github/workflows/ci.yml 'rules' job)." >&2
    exit 4
  fi
  echo "amtool-check: SKIP — neither amtool nor docker available (local dev; set CI=1 to enforce)" >&2
  exit 0
fi

MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' \
docker run --rm --label 'w2cpay.test=true' \
  --entrypoint amtool \
  -v "$(host_path "$ROOT"):/src" \
  "$IMAGE" check-config "/src/$CONFIG"

echo "amtool-check: check-config PASS (containerized $IMAGE)"
