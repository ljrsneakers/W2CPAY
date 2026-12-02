#!/usr/bin/env bash
# =============================================================================
# tests/ci/observability-lint.sh — 静态结构校验 / static structural lint
# =============================================================================
# 为什么存在 / why
#   promtool(见 tests/ci/promtool-check.sh)只校验 Prometheus 规则本身;它不看
#   Grafana 仪表盘,也不管 YAML 缩进是否用了 tab,更不会发现"仪表盘引用了一个
#   并不存在的录制规则"。本脚本补上这四类 promtool 覆盖不到的结构性回归:
#
#     1) grafana-dashboard.json 必须是合法 JSON。
#     2) deploy/observability/*.yml 里不得出现字面 tab(YAML 禁止 tab 缩进)。
#     3) 仪表盘里出现的录制规则命名空间引用(形如 job:<x>:<y> 的 token)必须在
#        deploy/observability/*.rules.yml 中有对应的 `- record:` 名。只校验
#        job: 前缀的录制规则命名空间,不碰裸指标名(如 go_goroutines /
#        w2cpay_http_requests_in_flight)。这能抓住"面板引用了不存在的录制规则"。
#     4) *.rules.yml 里每条 `- alert:` 都必须在 RUNBOOK.md 中有对应处置条目
#        (小节标题逐字等于告警名),防止告警覆盖悄悄烂掉(runbook coverage)。
#
#   与 tests/ci/promtool-check.sh 同风格:JSON/引用校验的重活(解析 JSON、扫
#   record: 名、集合差)用 python 更省事 —— 本机通常无原生可用 python,故
#   原生快路径(且必须能真正执行)→ 回退 pinned python:3.12-slim 容器 → 二者皆
#   无则仅跳过这两项并诚实告知。tab 校验是纯 bash,任何情况下都会跑。
#
# 用法 / usage
#   tests/ci/observability-lint.sh
#
# 环境变量 / env
#   W2CPAY_PYTHON_IMAGE   JSON/引用校验用镜像,默认 python:3.12-slim
#
# 退出码:发现真实违规(非法 JSON / 出现 tab / 悬空 job: 引用 / 告警缺 RUNBOOK 条目 /
#         有 `- alert:` 行却解析出 0 个告警名的格式漂移)→ 非零(红)。
#         python 与 docker 皆不可用:【CI 内(CI 环境变量已置)= FAIL(4)】,因 JSON 合法性
#         (B)与引用完整性(C)根本没被校验,静默跳过=假绿,绝不允许;本地开发(CI 未设)
#         保留诚实 SKIP 这两项、tab 项(A)与 RUNBOOK 项(D)照跑,exit 0。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

OBS_DIR="deploy/observability"
DASHBOARD="$OBS_DIR/grafana-dashboard.json"
IMAGE="${W2CPAY_PYTHON_IMAGE:-python:3.12-slim}"

echo "observability-lint: linting $OBS_DIR/ (grafana json + yaml tabs + rule refs)"

host_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -am "$1"; else printf '%s\n' "$1"; fi
}

rc=0

# -----------------------------------------------------------------------------
# Check A — no literal tabs in *.yml (pure bash; always runs).
#   grep -P 在本机 locale 下报 "supports only unibyte and UTF-8 locales",故不用
#   正则,直接用 -F 匹配一个字面 tab 字节,locale 无关、-P 无关。
# -----------------------------------------------------------------------------
echo "-- check A: no literal tabs in $OBS_DIR/*.yml --"
shopt -s nullglob
yml_files=( "$OBS_DIR"/*.yml )
shopt -u nullglob
if [[ ${#yml_files[@]} -eq 0 ]]; then
  echo "  PASS (no *.yml files to scan)"
else
  tab="$(printf '\t')"
  tab_found=0
  for f in "${yml_files[@]}"; do
    if hits="$(grep -nF "$tab" "$f" 2>/dev/null)"; then
      while IFS= read -r line; do
        echo "  FAIL literal tab: $f:$line"
      done <<< "$hits"
      tab_found=1
    fi
  done
  if [[ $tab_found -eq 0 ]]; then
    echo "  PASS no literal tabs in ${#yml_files[@]} *.yml file(s)"
  else
    rc=1
  fi
fi

# -----------------------------------------------------------------------------
# Checks B + C — JSON validity + dashboard→recording-rule reference integrity.
#   These need a real python. Fast path: a native python3 that ACTUALLY runs
#   (on this Windows host `python3` is a non-functional Store stub — command -v
#   finds it but it exits non-zero doing nothing, so we probe with `-c pass`
#   before trusting it). Fallback: pinned python:3.12-slim container. Neither →
#   SKIP just these two checks (tab check above already ran).
#
#   python:3.12-slim has NO pyyaml and we must NOT pip install; so record: names
#   are gathered by a dependency-free line scan (`- record: <name>`), and the
#   dashboard is walked with json.load + a regex for job:<x>:<y> tokens.
#   The token/record regex captures the FULL colon-separated name so multi-
#   segment names (if ever added) stay consistent on both sides.
# -----------------------------------------------------------------------------
PYSCRIPT='
import json, os, re, sys

obs_dir = sys.argv[1] if len(sys.argv) > 1 else "deploy/observability"
dashboard = os.path.join(obs_dir, "grafana-dashboard.json")

failures = 0

# --- Check B: dashboard JSON validity ---
data = None
try:
    with open(dashboard, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    print("  PASS grafana-dashboard.json is valid JSON")
except FileNotFoundError:
    print("  FAIL grafana-dashboard.json not found at " + dashboard)
    failures += 1
except Exception as exc:
    print("  FAIL grafana-dashboard.json is not valid JSON: " + str(exc))
    failures += 1

# --- gather record: names from every *.rules.yml (dependency-free line scan) ---
rec_re = re.compile(r"^\s*-\s*record:\s*(\S+)\s*$")
records = set()
if os.path.isdir(obs_dir):
    for name in sorted(os.listdir(obs_dir)):
        if not name.endswith(".rules.yml"):
            continue
        try:
            with open(os.path.join(obs_dir, name), "r", encoding="utf-8") as fh:
                for line in fh:
                    m = rec_re.match(line)
                    if m:
                        records.add(m.group(1))
        except OSError:
            pass

# --- Check C: dashboard -> recording-rule reference integrity ---
tok_re = re.compile(r"job:[A-Za-z0-9_]+(?::[A-Za-z0-9_]+)+")
refs = set()
def walk(node):
    if isinstance(node, str):
        for tok in tok_re.findall(node):
            refs.add(tok)
    elif isinstance(node, dict):
        for v in node.values():
            walk(v)
    elif isinstance(node, list):
        for v in node:
            walk(v)

if data is None:
    print("  SKIP reference-integrity check (dashboard JSON did not parse)")
else:
    walk(data)
    dangling = sorted(refs - records)
    if dangling:
        for d in dangling:
            print("  FAIL dashboard references undefined recording rule: " + d)
        failures += 1
    else:
        print("  PASS all %d dashboard job:*:* reference(s) resolve (%d recording rule name(s) defined)" % (len(refs), len(records)))

sys.exit(1 if failures else 0)
'

run_native=0
if command -v python3 >/dev/null 2>&1 && python3 -c 'pass' >/dev/null 2>&1; then
  run_native=1
fi

if [[ $run_native -eq 1 ]]; then
  echo "-- checks B+C: grafana json + rule refs (native python3) --"
  if python3 -c "$PYSCRIPT" "$OBS_DIR"; then :; else rc=1; fi
elif command -v docker >/dev/null 2>&1; then
  echo "-- checks B+C: grafana json + rule refs (containerized $IMAGE) --"
  if MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' \
     docker run --rm -i --label 'w2cpay.test=true' \
       -v "$(host_path "$ROOT"):/src" -w /src \
       "$IMAGE" python -c "$PYSCRIPT" "$OBS_DIR"; then :; else rc=1; fi
else
  echo "-- checks B+C: grafana json + rule refs --"
  # CI 上下文 fail-closed(与 promtool-check/amtool-check 等 wrapper 同注):GitHub Actions
  # 等 CI 恒设 CI=<非空>。在 CI 里既无可用 python3 又无 docker,则 JSON 合法性(B)与
  # 仪表盘→录制规则引用完整性(C)【根本没被校验】,静默 SKIP=假绿(空洞通过)。故 CI 内
  # 二者皆缺 → 大声 FAIL(4);本地开发(CI 未设)保留诚实 SKIP(tab 项 A 已跑)。
  if [[ -n "${CI:-}" ]]; then
    echo "  FAIL — in CI (CI=$CI) but neither a working python3 nor docker is available;" >&2
    echo "         dashboard JSON validity (B) and dashboard->recording-rule reference integrity (C)" >&2
    echo "         were NOT validated and this MUST NOT be skipped silently. Provide docker or a working" >&2
    echo "         python3 on the runner (see .github/workflows/ci.yml)." >&2
    echo "observability-lint: FAIL" >&2
    exit 4
  fi
  echo "  SKIP — neither a working python3 nor docker available (local dev; set CI=1 to enforce; tab check above still ran)" >&2
fi

# -----------------------------------------------------------------------------
# Check D — every alert has a RUNBOOK.md entry (pure bash; always runs;
#   locale-safe, no grep -P).
#   扫 deploy/observability/*.rules.yml 里所有 `- alert: <Name>`,断言 RUNBOOK.md
#   内含该 <Name>(作为处置小节标题)。缺失 → FAIL,让"告警覆盖"不能悄悄烂掉。
#   0 个告警文件/告警 → PASS(无可校验);有告警但 RUNBOOK.md 缺失 → FAIL。
#   模式以 `-` 开头,故用 `-e` 显式标注,避免被当作选项(locale/-P 无关)。
# -----------------------------------------------------------------------------
echo "-- check D: every alert has a RUNBOOK.md entry --"
RUNBOOK="$OBS_DIR/RUNBOOK.md"
shopt -s nullglob
rules_files=( "$OBS_DIR"/*.rules.yml )
shopt -u nullglob

alert_names=()
raw_alert_count=0
if [[ ${#rules_files[@]} -gt 0 ]]; then
  # 原始 `- alert:` 行数(宽松,不要求命名前缀)—— 供下方反真空下限区分"确实无告警"
  # 与"有告警却因格式漂移一个名都没解析出来"。
  raw_alert_count="$( { grep -hoE -e '- alert:' "${rules_files[@]}" 2>/dev/null | grep -c . ; } || true )"
  while IFS= read -r name; do
    [[ -n "$name" ]] && alert_names+=( "$name" )
  done < <(grep -hoE -e '- alert:[[:space:]]*[A-Za-z0-9_]+' "${rules_files[@]}" 2>/dev/null \
             | sed -E 's/^- alert:[[:space:]]*//')
fi

# 反真空下限(与 rule-test-coverage-lint.sh 同款):有原始 `- alert:` 行、却一个告警名都
# 没解析出来(命名带引号/前缀被破坏等格式漂移)→ 绝不静默判 "no alerts to check",大声
# FAIL —— 否则 Check D 会在告警仍然存在(且 RUNBOOK 可能已缺失)时空洞变绿。
if [[ "${raw_alert_count:-0}" -gt 0 && ${#alert_names[@]} -eq 0 ]]; then
  echo "  FAIL found $raw_alert_count '- alert:' line(s) but parsed 0 alert name(s) — parser/naming drift, refusing to pass vacuously" >&2
  rc=1
elif [[ ${#alert_names[@]} -eq 0 ]]; then
  echo "  PASS (no alerts to check)"
elif [[ ! -f "$RUNBOOK" ]]; then
  echo "  FAIL RUNBOOK.md missing ($RUNBOOK) but ${#alert_names[@]} alert(s) defined"
  rc=1
else
  d_missing=0
  for name in "${alert_names[@]}"; do
    if ! grep -qF "$name" "$RUNBOOK"; then
      echo "  FAIL alert $name has no RUNBOOK.md entry"
      d_missing=1
    fi
  done
  if [[ $d_missing -eq 0 ]]; then
    echo "  PASS all ${#alert_names[@]} alert(s) have a RUNBOOK.md entry"
  else
    rc=1
  fi
fi

if [[ $rc -eq 0 ]]; then
  echo "observability-lint: PASS"
else
  echo "observability-lint: FAIL" >&2
fi
exit $rc
