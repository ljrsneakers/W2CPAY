#!/usr/bin/env bash
# =============================================================================
# tests/ci/promtool-check.sh — validate observability rule files with promtool
# =============================================================================
# 为什么存在 / why
#   deploy/observability/*.rules.yml 是 internal/metrics 导出指标的消费层(录制 +
#   告警规则)。规则里的指标名 / PromQL / 模板注解一旦拼错,只有在 Prometheus 加载
#   时才会暴露。本脚本用 promtool check rules 在 CI 里静态校验它们,把这类错误左移。
#
#   与 tests/ci/run.sh 同风格:本机通常无原生 promtool,故回退到 pinned
#   prom/prometheus 镜像(与 run.sh 用 pinned golang 容器一致)。
#
# 用法 / usage
#   tests/ci/promtool-check.sh
#
# 环境变量 / env
#   W2CPAY_PROMTOOL_IMAGE   校验用镜像,默认 prom/prometheus:v2.54.1
#
# 退出码:规则不合法 → 非零(红)。无 promtool 且无 docker →【CI 内(CI 环境变量已置)
#   fail-closed=FAIL(4),本地 SKIP(0)】,诚实告知——CI 里静默跳过=假绿,绝不允许。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

RULES_DIR="deploy/observability"
IMAGE="${W2CPAY_PROMTOOL_IMAGE:-prom/prometheus:v2.54.1}"

shopt -s nullglob
files=( "$RULES_DIR"/*.rules.yml )
test_files=( "$RULES_DIR"/*.test.yml )
shopt -u nullglob
if [[ ${#files[@]} -eq 0 ]]; then
  echo "promtool-check: no rule files under $RULES_DIR/ — nothing to check"
  exit 0
fi

echo "promtool-check: checking ${#files[@]} rule file(s):"
printf '  %s\n' "${files[@]}"

host_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -am "$1"; else printf '%s\n' "$1"; fi
}

# Fast path: a native promtool (e.g. a CI runner that installed it).
if command -v promtool >/dev/null 2>&1; then
  promtool check rules "${files[@]}"
  echo "promtool-check: check rules PASS (native promtool)"
  if [[ ${#test_files[@]} -gt 0 ]]; then
    promtool test rules "${test_files[@]}"
    echo "promtool-check: test rules PASS (native promtool)"
  else
    echo "promtool-check: no *.test.yml under $RULES_DIR/ — skipping test rules"
  fi
  exit 0
fi

# Fallback: pinned Prometheus image. The host (Windows/Git Bash) has no native
# promtool; mirror run.sh's containerized pattern.
if ! command -v docker >/dev/null 2>&1; then
  # CI 上下文 fail-closed:GitHub Actions 等 CI 恒设 CI=<非空>。在 CI 里既无原生 promtool
  # 又无 docker,则规则【根本没被校验】,静默 SKIP=假绿(空洞通过)。故 CI 内二者皆缺 →
  # 大声 FAIL;本地开发(CI 未设)保留诚实 SKIP,不阻塞无 docker 的开发者。
  if [[ -n "${CI:-}" ]]; then
    echo "promtool-check: FAIL — in CI (CI=$CI) but neither promtool nor docker is available;" >&2
    echo "  rules were NOT validated and this MUST NOT be skipped silently. Provide docker or" >&2
    echo "  install promtool on the runner (see .github/workflows/ci.yml 'rules' job)." >&2
    exit 4
  fi
  echo "promtool-check: SKIP — neither promtool nor docker available (local dev; set CI=1 to enforce)" >&2
  exit 0
fi

args=()
for f in "${files[@]}"; do args+=( "/src/$f" ); done

MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' \
docker run --rm --label 'w2cpay.test=true' \
  --entrypoint promtool \
  -v "$(host_path "$ROOT"):/src" \
  "$IMAGE" check rules "${args[@]}"

echo "promtool-check: check rules PASS (containerized $IMAGE)"

# Unit-test the rules (promtool test rules) over deploy/observability/*.test.yml.
# rule_files inside each *.test.yml are BARE filenames, resolved relative to the
# test file's own directory — under the mount that is /src/deploy/observability/,
# the same dir as the *.rules.yml — so the recording rules referenced by the
# alert tests load correctly. *.test.yml are never passed to `check rules` above
# (that glob is *.rules.yml only), so the two passes stay disjoint.
if [[ ${#test_files[@]} -gt 0 ]]; then
  targs=()
  for f in "${test_files[@]}"; do targs+=( "/src/$f" ); done
  MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' \
  docker run --rm --label 'w2cpay.test=true' \
    --entrypoint promtool \
    -v "$(host_path "$ROOT"):/src" \
    "$IMAGE" test rules "${targs[@]}"
  echo "promtool-check: test rules PASS (containerized $IMAGE)"
else
  echo "promtool-check: no *.test.yml under $RULES_DIR/ — skipping test rules"
fi
