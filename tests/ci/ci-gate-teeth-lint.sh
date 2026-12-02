#!/usr/bin/env bash
# =============================================================================
# tests/ci/ci-gate-teeth-lint.sh — CI 门禁【牙齿】一致性 / gate-teeth lint
#                                   (守卫"每道已接线门禁的失败真能让所在 lane 变红")
# =============================================================================
# 为什么存在 / why
#   已有两道元门守着接线账本的不同轴:
#     - ci-wiring-lint     守【名字】:每道 tests/ci/*.sh 都被双接线进 run.sh 与 ci.yml。
#     - ci-consistency-lint 守【值】:工具链版本 / PG-排除正则 / 超时在多处保持锁步。
#   二者都【不】回答最要命的一问:一道门被接线了、名字对了、值也一致 —— 但它【失败时
#   真能把所在 lane 弄红吗】?一道门可以名字齐全却【无牙】:
#     (a) ci.yml 里某步挂了 `continue-on-error: true` → 该步失败,job 仍绿。
#     (b) run.sh 里某道门以 `bash tests/ci/x.sh || true`(或 `|| :`)吞掉退出码,
#         或调用形态压根不把失败传播给聚合的 rc → 门红了,run.sh 仍 exit 0。
#   这类"有门无牙"是最难察觉的假绿:门确实跑了、日志里甚至打了 FAIL,但 CI 判定为通过。
#   本门对两份编排文件做纯文本解析,断言每一道【已接线】门禁的失败确实会传播。
#
# 两条不变量 / the two invariants
#   T-CI  .github/workflows/ci.yml 中【没有】生效的 gate-neutering `continue-on-error`。
#         只认【真实 YAML 键】(行首缩进后紧跟 `continue-on-error:`),不认注释/散文里的
#         同名短语 —— 注释行以 `#` 开头,本锚点天然把它排除。历史上 pg job 曾是
#         continue-on-error、后被【刻意撤销】(ci.yml:26 与 :124 有两行注释明写"不再
#         continue-on-error"),故基线【应为零个真实键】= PASS,这是正确且预期的结果。
#         任何真实键其值不是字面 `false`(即 `true`,或 `${{ }}` 表达式)→ FAIL,打印
#         该 file:line。反真空:先确认 ci.yml 存在且非空;缺失/空 → FAIL(绝不在没读到
#         文件时以"没找到键所以通过"蒙混)。
#   T-RUN tests/ci/run.sh(自身跑在 `set -euo pipefail`,靠 `return $rc` / `|| rc=$?`
#         聚合)里的每一处门禁调用都把失败【传播】给 rc。门禁调用恰有三种既有写法:
#           1. validate 层 .sh 门(约 12 个):单行
#                `  if bash tests/ci/NAME.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi`
#              同时含 `if bash tests/ci` 与 `rc=1`。
#           2. pg 层门(3 个):`  bash tests/ci/NAME.sh || rc=1` —— 含 `|| rc`。
#           3. build 层 govet:`bash tests/ci/govet-check.sh` 嵌在 build 层的
#              `if go_container '...'; then ...; else ...; return 1; fi` 单引号命令串里,
#              失败经容器内 `set -e` + 外层 `if…else…return 1` 传播 —— 属【另一种合法构造】,
#              故【凡含 `go_container` 的行一律排除】出逐行传播要求,绝不误判为无牙。
#         判定:枚举 run.sh 中 (a) 含 `bash tests/ci/<x>.sh`、(b) 非注释行、(c) 不含
#         `go_container` 的行;每行必须匹配下列之一 —— 行内 `if bash tests/ci` / 含 `rc=1`
#         / 含 `|| rc` / 含 `return 1`;且【不得】含 `|| true` 或 `|| :`(吞码)。违规打印
#         file:line。另做一道"宁滥勿缺"的负向扫描:run.sh 全文(含被 go_container 排除的
#         行)中任何 `bash tests/ci/*.sh … || true`/`… || :` 一律 FAIL。反真空:枚举到的
#         门禁调用行数必须 >= 1(实际约 15);为 0 → 大声 FAIL(格式漂移),PASS 时打印计数。
#         同样先确认 run.sh 存在且非空。
#
# 用法 / usage
#   tests/ci/ci-gate-teeth-lint.sh
# 退出码:任一无牙门禁(T-CI/T-RUN)或反真空触发 → 非零(红);全部有牙 → 0(绿)。
#
# 实现约束(与仓内其它 lint 同风格):纯 bash + coreutils,无需 docker/promtool,永远
#   真跑(纯文本解析,绝不调用 docker)。locale 安全:本机 grep -P 会报 "supports only
#   unibyte and UTF-8 locales",故【绝不用 grep -P】,一律 grep -E / grep -oE /
#   [[:space:]]。所有提取管道以 `|| true` 兜底防 pipefail 误杀、以 `tr -d '\r'` 收尾兼容
#   CRLF。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

RUNSH="tests/ci/run.sh"
CIYML=".github/workflows/ci.yml"

echo "ci-gate-teeth-lint: checking that every wired CI gate's FAILURE actually fails its lane ($CIYML + $RUNSH)"

rc=0

# 计数辅助:对多行字符串数非空行数(空串记 0)。grep -c 命中 0 时退 1,以 || true 吞掉。
count_lines() {
  if [[ -z "$1" ]]; then echo 0; else printf '%s\n' "$1" | grep -c . || true; fi
}

# -----------------------------------------------------------------------------
# T-CI — ci.yml 无生效的 gate-neutering continue-on-error 键。
# -----------------------------------------------------------------------------
echo "-- T-CI: no active gate-neutering 'continue-on-error' YAML key in $CIYML --"
if [[ ! -f "$CIYML" ]]; then
  echo "  FAIL T-CI required file missing: $CIYML (cannot verify — refusing to pass vacuously)" >&2
  rc=1
elif [[ ! -s "$CIYML" ]]; then
  echo "  FAIL T-CI $CIYML is empty (cannot verify — refusing to pass vacuously)" >&2
  rc=1
else
  # 只认【真实键】:行首缩进后紧跟 continue-on-error:。注释行以 # 开头,故被本锚点排除。
  # grep -n 输出 lineno:content。命中 0 → 退 1,以 || true 吞掉(零键=预期的基线)。
  tci_hits="$( { grep -nE '^[[:space:]]*continue-on-error:[[:space:]]*' "$CIYML"; } | tr -d '\r' || true )"
  tci_bad=0
  if [[ -n "$tci_hits" ]]; then
    while IFS= read -r hit; do
      [[ -z "$hit" ]] && continue
      lineno="${hit%%:*}"
      content="${hit#*:}"
      # 取键值:剥掉键与前导空白,去掉行内 " # 注释",再去尾随空白。
      val="$( printf '%s' "$content" \
                | sed -E 's/^[[:space:]]*continue-on-error:[[:space:]]*//; s/[[:space:]]+#.*$//; s/[[:space:]]+$//' \
                | tr -d '\r' )"
      if [[ "$val" == "false" ]]; then
        echo "  note $CIYML:$lineno continue-on-error: false (benign — a failed step still fails the job)"
      else
        echo "  FAIL T-CI $CIYML:$lineno continue-on-error: ${val:-<empty>} — neuters the lane (a failed step would still pass the job)" >&2
        tci_bad=$((tci_bad + 1))
        rc=1
      fi
    done <<< "$tci_hits"
  fi
  if [[ $tci_bad -eq 0 ]]; then
    echo "  PASS T-CI no active gate-neutering continue-on-error key (baseline = zero real keys, as expected)"
  fi
fi

# -----------------------------------------------------------------------------
# T-RUN — run.sh 中每一处门禁调用都把失败传播给聚合 rc。
# -----------------------------------------------------------------------------
echo "-- T-RUN: every gate invocation in $RUNSH propagates failure (no swallow / no toothless call) --"
if [[ ! -f "$RUNSH" ]]; then
  echo "  FAIL T-RUN required file missing: $RUNSH (cannot verify — refusing to pass vacuously)" >&2
  rc=1
elif [[ ! -s "$RUNSH" ]]; then
  echo "  FAIL T-RUN $RUNSH is empty (cannot verify — refusing to pass vacuously)" >&2
  rc=1
else
  # 全部含 `bash tests/ci/<x>.sh` 的行(带行号),供枚举与负向扫描共用。
  bash_hits="$( { grep -nE 'bash[[:space:]]+tests/ci/[A-Za-z0-9_.-]+\.sh' "$RUNSH"; } | tr -d '\r' || true )"

  # 枚举门禁调用行:剔除注释行(lineno: 之后紧跟可选空白 + #)与含 go_container 的行。
  gate_lines="$( printf '%s\n' "$bash_hits" \
                   | grep -vE '^[0-9]+:[[:space:]]*#' \
                   | grep -v 'go_container' \
                   | grep -v '^$' || true )"
  n_gate="$( count_lines "$gate_lines" )"

  # 反真空:枚举不到任何门禁调用 = 格式漂移,绝不静默绿。
  if [[ "${n_gate:-0}" -eq 0 ]]; then
    echo "  FAIL T-RUN refusing to pass vacuously — extraction found no gate invocations (bash tests/ci/*.sh), format drift?" >&2
    rc=1
  else
    trun_bad=0
    while IFS= read -r line; do
      [[ -z "$line" ]] && continue
      lineno="${line%%:*}"
      content="${line#*:}"
      # 吞码优先:`|| true` 或 `|| :`(null 命令)后接空白/分隔符/行尾。
      if printf '%s' "$content" | grep -qE '\|\|[[:space:]]*(true|:)([[:space:]]|;|&|$)'; then
        echo "  FAIL T-RUN $RUNSH:$lineno swallows gate failure with '|| true'/'|| :' — the gate is toothless" >&2
        echo "         > $content" >&2
        trun_bad=$((trun_bad + 1)); rc=1
        continue
      fi
      # 传播:行内 `if bash tests/ci` / 含 rc=1 / 含 `|| rc` / 含 return 1 —— 满足其一即有牙。
      if printf '%s' "$content" | grep -qE '(^|[[:space:]])if[[:space:]]+bash[[:space:]]+tests/ci' \
         || printf '%s' "$content" | grep -qF 'rc=1' \
         || printf '%s' "$content" | grep -qE '\|\|[[:space:]]*rc' \
         || printf '%s' "$content" | grep -qF 'return 1'; then
        : # 传播失败,门有牙
      else
        echo "  FAIL T-RUN $RUNSH:$lineno gate invocation does NOT propagate failure (no 'if bash', 'rc=1', '|| rc' or 'return 1') — toothless" >&2
        echo "         > $content" >&2
        trun_bad=$((trun_bad + 1)); rc=1
      fi
    done <<< "$gate_lines"

    # 宁滥勿缺:全文(含被 go_container 排除的行)任何 `bash tests/ci/*.sh … || true`/`… || :`。
    # 剔除注释行以免把散文里描述吞码的字样误判为真吞码。
    belt="$( printf '%s\n' "$bash_hits" \
               | grep -vE '^[0-9]+:[[:space:]]*#' \
               | grep -E '\|\|[[:space:]]*(true|:)([[:space:]]|;|&|$)' \
               | grep -v '^$' || true )"
    belt_bad=0
    if [[ -n "$belt" ]]; then
      while IFS= read -r bline; do
        [[ -z "$bline" ]] && continue
        blineno="${bline%%:*}"
        bcontent="${bline#*:}"
        echo "  FAIL T-RUN (belt) $RUNSH:$blineno a 'bash tests/ci/*.sh … || true/:' swallow anywhere in run.sh is a toothless gate" >&2
        echo "         > $bcontent" >&2
        belt_bad=$((belt_bad + 1)); rc=1
      done <<< "$belt"
    fi

    if [[ $trun_bad -eq 0 && $belt_bad -eq 0 ]]; then
      echo "  PASS T-RUN all $n_gate gate invocation(s) propagate failure (0 swallow, 0 toothless; go_container build-layer line legitimately excluded)"
    fi
  fi
fi

if [[ $rc -eq 0 ]]; then
  echo "ci-gate-teeth-lint: PASS"
else
  echo "ci-gate-teeth-lint: FAIL" >&2
fi
exit $rc
