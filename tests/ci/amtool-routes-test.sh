#!/usr/bin/env bash
# =============================================================================
# tests/ci/amtool-routes-test.sh — Alertmanager 路由【行为】测试(amtool routes test)
# =============================================================================
# 为什么存在 / why
#   tests/ci/amtool-check.sh 用 amtool check-config 做【结构】校验:它只证明配置
#   语法合法、字段可解析,并【不】证明每条告警最终会被【投递到正确的接收器】。
#   路由是一棵可嵌套的树:一处 route 嵌套错位、matcher 写错(severity=~"..." 写成
#   别的键、大小写/引号错、父子顺序颠倒),都会把本该进 critical 的告警投到别处 ——
#   而 amtool check-config 对此【一律放行】(结构仍然合法)。
#
#   本脚本对【每一条真实告警】跑 `amtool config routes test`,让 Alertmanager 用它
#   真正的路由树解析出接收器,再断言解析结果 == 预期接收器。按设计,接收器名 == 严重度
#   名(critical 告警 → 接收器 critical;warning → warning),故断言即“解析出的接收器
#   恰等于该告警的 severity”。
#
#   (alertname, severity) 配对【不硬编码】:从 w2cpay-alerts.rules.yml 现场解析,
#   使本测试随规则自动同步 —— 新增/改动告警会被自动纳入路由测试,规则漂移无法静默逃逸。
#
#   与 tests/ci/amtool-check.sh 同风格:本机通常无原生 amtool,回退到 pinned
#   prom/alertmanager 镜像;两者皆无则诚实 SKIP(0)。
#
# 用法 / usage
#   tests/ci/amtool-routes-test.sh
#
# 环境变量 / env
#   W2CPAY_ALERTMANAGER_IMAGE   校验用镜像,默认 prom/alertmanager:v0.27.0
#
# 退出码:任一告警被路由到错误接收器 → 非零(红)。无 amtool 且无 docker →【CI 内
#   (CI 环境变量已置)fail-closed=FAIL(4),本地 SKIP(0)】——CI 里静默跳过=假绿,绝不允许。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

OBS_DIR="deploy/observability"
CONFIG="$OBS_DIR/alertmanager.yml"
RULES="$OBS_DIR/w2cpay-alerts.rules.yml"
IMAGE="${W2CPAY_ALERTMANAGER_IMAGE:-prom/alertmanager:v0.27.0}"

if [[ ! -f "$CONFIG" ]]; then
  echo "amtool-routes-test: no $CONFIG — nothing to check"
  exit 0
fi
if [[ ! -f "$RULES" ]]; then
  echo "amtool-routes-test: no $RULES — nothing to route-test"
  exit 0
fi

echo "amtool-routes-test: routing $RULES alerts through $CONFIG"

host_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -am "$1"; else printf '%s\n' "$1"; fi
}

# ---------------------------------------------------------------------------
# 确定 amtool 调用方式:原生优先 → pinned 容器回退 → 皆无则 SKIP(0)。
# ---------------------------------------------------------------------------
MODE=""
HOSTROOT=""
if command -v amtool >/dev/null 2>&1; then
  MODE="native"
elif command -v docker >/dev/null 2>&1; then
  MODE="docker"
  HOSTROOT="$(host_path "$ROOT")"
else
  # CI 上下文 fail-closed(与其它 wrapper 同注):GitHub Actions 等 CI 恒设 CI=<非空>。
  # CI 里既无原生 amtool 又无 docker,则告警路由行为【根本没被测试】,静默 SKIP=假绿。
  # 故 CI 内二者皆缺 → 大声 FAIL;本地开发(CI 未设)保留诚实 SKIP。
  if [[ -n "${CI:-}" ]]; then
    echo "amtool-routes-test: FAIL — in CI (CI=$CI) but neither amtool nor docker is available;" >&2
    echo "  alert routing was NOT tested and this MUST NOT be skipped silently. Provide docker or" >&2
    echo "  install amtool on the runner (see .github/workflows/ci.yml 'rules' job)." >&2
    exit 4
  fi
  echo "amtool-routes-test: SKIP — neither amtool nor docker available (local dev; set CI=1 to enforce)" >&2
  exit 0
fi

# 用真正的路由树把一条告警解析成接收器。stdout 只输出接收器名(经验实证:
# `amtool config routes test` 仅打印一行裸接收器名 + 换行,无其它内容)。
route_receiver() {
  local name="$1" sev="$2"
  if [[ "$MODE" == "native" ]]; then
    amtool config routes test --config.file="$CONFIG" \
      alertname="$name" severity="$sev"
  else
    MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' \
    docker run --rm --label 'w2cpay.test=true' \
      --entrypoint amtool \
      -v "$HOSTROOT:/src" \
      "$IMAGE" config routes test --config.file="/src/$CONFIG" \
      alertname="$name" severity="$sev"
  fi
}

# ---------------------------------------------------------------------------
# 从 alerts 规则解析 (alertname, severity) 配对(制表符分隔,locale-safe,无 grep -P)。
# 每个 `- alert: <Name>` 块内联 `labels: {severity: <sev>}`;alert 行在前,severity 在后。
# ---------------------------------------------------------------------------
parse_pairs() {
  awk '
    function trim(s) {
      gsub(/^[[:space:]]+/, "", s); gsub(/[[:space:]]+$/, "", s)
      gsub(/^"+/, "", s); gsub(/"+$/, "", s)
      return s
    }
    /^[[:space:]]*-[[:space:]]*alert:/ {
      line = $0
      sub(/^[[:space:]]*-[[:space:]]*alert:[[:space:]]*/, "", line)
      current = trim(line)
      have = 0
      next
    }
    current != "" && have == 0 && /severity[[:space:]]*:/ {
      line = $0
      sub(/^.*severity[[:space:]]*:[[:space:]]*/, "", line)
      sub(/[[:space:],}].*$/, "", line)
      sev = trim(line)
      if (sev != "") { printf "%s\t%s\n", current, sev; have = 1 }
    }
  ' "$1"
}

PAIRS="$(parse_pairs "$RULES")"
if [[ -z "${PAIRS//[[:space:]]/}" ]]; then
  echo "amtool-routes-test: parsed 0 (alertname,severity) pairs from $RULES" >&2
  echo "  — parser or rules format changed; refusing to pass vacuously" >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# 逐条告警:实跑路由解析,断言接收器 == severity(按设计同名)。收集所有不匹配。
# ---------------------------------------------------------------------------
total=0
fail=0
while IFS=$'\t' read -r name sev; do
  [[ -z "$name" || -z "$sev" ]] && continue
  total=$((total + 1))

  if ! out="$(route_receiver "$name" "$sev")"; then
    echo "FAIL $name (severity=$sev): amtool routes test invocation failed" >&2
    fail=$((fail + 1))
    continue
  fi

  # 归一化:去 CR、丢空行 → 应恰剩一行裸接收器名。exact 全量匹配才算命中。
  receiver="$(printf '%s\n' "$out" | tr -d '\r' | grep -v '^[[:space:]]*$' || true)"

  if [[ "$receiver" == "$sev" ]]; then
    echo "OK $name (severity=$sev) -> $receiver"
  else
    echo "FAIL $name (severity=$sev): routed to '$receiver', expected '$sev'" >&2
    fail=$((fail + 1))
  fi
done <<< "$PAIRS"

echo "amtool-routes-test: tested $total alert(s), $fail mismatch(es)"

rc=0
if [[ "$fail" -ne 0 ]]; then
  echo "amtool-routes-test: FAIL — $fail alert(s) routed to the wrong receiver" >&2
  rc=1
else
  echo "amtool-routes-test: PASS — all $total alert(s) route to their severity receiver"
fi
exit $rc
