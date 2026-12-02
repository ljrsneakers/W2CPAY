#!/usr/bin/env bash
# =============================================================================
# tests/ci/gate-rc-propagation-lint.sh — 被调方 rc 自传播 / lint(元门)
# =============================================================================
# 为什么存在 / why
#   本仓的门大多维护一个 rc 累加器:顶部 `rc=0`,发现违规时 `rc=1`,末尾以
#   `exit $rc` 把累加结果传播到进程退出码。run.sh 以 `if bash gate.sh; then OK;
#   else rc=1; fi` 消费退出码,ci.yml 以 `run: bash gate.sh` 让非零使 job 变红。
#
#   若某累加器门 `rc=1` 之后【忘了 exit $rc】,在 set -euo pipefail 下脚本会落到
#   最后一条命令 —— 典型是判决行 `if [[ $rc -eq 0 ]]; then echo PASS; else echo
#   FAIL >&2; fi`,该 if 块以 `echo FAIL`(返回 0)收尾 → 【脚本打印了 FAIL 却
#   exit 0】。run.sh 的 `if bash gate.sh` 走 then 分支、lane 全绿。这正是
#   ci-gate-teeth 头注释描述的假绿("日志里甚至打了 FAIL,判定却通过")。
#
#   但 ci-gate-teeth 只在【调用侧】(run.sh)防它:T-RUN 校验 run.sh 忠实转发被调
#   门的退出码。它【从不打开被调门脚本查其尾部是否 exit $rc】—— 被调方吞掉自己的
#   rc 对 teeth 完全隐形。本门补上【被调侧】保证:每个 rc 累加器门自身必须 exit $rc。
#   二者组合才完整:teeth = 调用方忠实转发被调方退出码;本门 = 被调方退出码忠实反映
#   内部 FAIL 判定。缺本门,teeth 的保证被架空。
#
#   不变量 R-EXIT:凡【rc 累加器门】(源码含词界锚定的 `rc=0` 且含 `rc=1`)的
#   tests/ci/*.sh(run.sh 除外 —— 它是编排器,用 `|| rc=$?` + `main "$@"` 惯用法,
#   与 ci-wiring W1 对 run.sh 的排除一致),其【最后一条非空非注释行】必须是
#   `exit $rc`(或 exit "$rc" / exit ${rc})。
#
#   非累加器门(tool-gate:amtool-check / floor-operator-integration / govet-check /
#   pg-live-catalog-audit / pg-migration-runner / prom-config-check / promtool-check)
#   天然豁免:它们无 rc 累加器,靠 set -e + 显式 exit N / return 1 传播,不在管辖内。
#
#   与既有元门严格正交:gate-selfcheck 查 H1 语法 / H2 严格模式 / H3 shebang / H4 无
#   PCRE;ci-gate-teeth 查【调用侧】(ci.yml continue-on-error + run.sh 调用行);
#   ci-wiring 查双接线;ci-consistency 查值锁步 —— 无一查【被调门脚本尾部退出码传播】。
#
# 用法 / usage
#   tests/ci/gate-rc-propagation-lint.sh
#
# 退出码:任一累加器门尾行非 exit $rc → 非零(红);全部合规 → 0(绿)。拒绝空洞:
#   扫到 0 个累加器门 → 大声 FAIL(检测子失效 / 目录空)。
#
# 实现约束:纯 bash + grep + sed,无需 docker,永远真跑。locale 安全(只用 grep -E,
#   不用 PCRE 模式,那依赖 locale)。累加器判定用【词界锚定】(^|[^A-Za-z0-9_])rc=0
#   与 rc=1,以排除 vet_rc=$? / rc=$? 这类局部变量,不误判 govet-check /
#   pg-live-catalog-audit 为累加器。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

DIR="tests/ci"
echo "gate-rc-propagation-lint: checking R-EXIT (every rc-accumulator gate ends with 'exit \$rc') in $DIR"

rc=0
n_acc=0
n_exempt=0

shopt -s nullglob
for f in "$DIR"/*.sh; do
  base="$(basename "$f")"
  # run.sh 是编排器,按名排除(与 ci-wiring W1 一致:它用 `|| rc=$?` + `main "$@"`)。
  if [[ "$base" == "run.sh" ]]; then
    continue
  fi
  body="$(tr -d '\r' < "$f")"
  # 累加器判定:词界锚定的 rc=0 且 rc=1(排除 vet_rc= / rc=$? 局部变量)。
  has0=0; has1=0
  printf '%s\n' "$body" | grep -qE '(^|[^A-Za-z0-9_])rc=0' && has0=1 || true
  printf '%s\n' "$body" | grep -qE '(^|[^A-Za-z0-9_])rc=1' && has1=1 || true
  if [[ "$has0" -ne 1 || "$has1" -ne 1 ]]; then
    n_exempt=$((n_exempt+1))
    continue
  fi
  n_acc=$((n_acc+1))
  # 取最后一条非空、非(整行)注释行。
  last="$(printf '%s\n' "$body" | sed -E 's/[[:space:]]+$//' | grep -vE '^[[:space:]]*(#|$)' | tail -n1 || true)"
  if printf '%s' "$last" | grep -qE '^[[:space:]]*exit[[:space:]]+("?\$rc"?|\$\{rc\})[[:space:]]*$'; then
    :
  else
    echo "  FAIL $f rc-accumulator gate does not end with 'exit \$rc' (last executable line: '$last') — a callee that swallows its own rc prints FAIL but exit 0, invisible to ci-gate-teeth" >&2
    rc=1
  fi
done

# 反真空:必须真找到累加器门(否则检测子失效 / 目录空)。
if [[ "$n_acc" -eq 0 ]]; then
  echo "  FAIL found 0 rc-accumulator gates — detector broken / empty dir (refusing to pass vacuously)" >&2
  rc=1
elif [[ $rc -eq 0 ]]; then
  echo "  PASS all $n_acc rc-accumulator gate(s) end with 'exit \$rc' ($n_exempt non-accumulator tool-gate(s) exempt; run.sh excluded)"
fi

if [[ $rc -eq 0 ]]; then echo "gate-rc-propagation-lint: PASS"; else echo "gate-rc-propagation-lint: FAIL" >&2; fi
exit $rc
