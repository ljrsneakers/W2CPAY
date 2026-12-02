#!/usr/bin/env bash
# =============================================================================
# tests/ci/rule-test-coverage-lint.sh — 规则→单元测试覆盖(守门人的守门人)/ lint
# =============================================================================
# 为什么存在 / why
#   CI 里已有一步 `promtool test rules deploy/observability/*.test.yml`,它会真跑所有
#   已写好的单元测试并断言其通过。但它只校验"已写的测试是否通过",【不】校验"每条
#   规则是否有人给它写了测试"。于是一条最隐蔽的漂移无人能发现:
#
#     有人新增了一条 `- record:` 或 `- alert:`,却忘了在任何 *.test.yml 里为它写断言。
#     promtool test rules 依旧全绿(它只跑现有测试),该新规则从此【零验证】地上线 ——
#     录制规则的表达式可能算错、告警的阈值/for 窗口可能永不触发,而 CI 毫无声息。
#
#   本门补上这道反向覆盖门:强制"每条 deploy/observability/*.rules.yml 里定义的录制
#   规则与告警,都必须至少被某个 *.test.yml 文件引用到"。它只做纯文本解析、即时得出
#   结论(绝不硬编码任何规则名),这样未来增删改规则/测试时本门会跟着一起演进 ——
#   它的价值正是发现"加了规则却没同步加测试"。
#
# 为什么"名字出现在测试文件里"就算被覆盖 / why substring-presence is a sound proxy
#   一条录制规则名出现在 *.test.yml 中,意味着要么某个 `promql_expr_test` 直接断言了
#   它的取值,要么某个 `alert_rule_test` 触发的告警 expr 引用了它 —— 两者都构成对该
#   录制规则的实际验证。一个告警名出现在测试文件中,意味着某个 `alert_rule_test` 的
#   `alertname` 字段正对着它做断言。录制规则名形如 `job:x:y`(冒号分段、长且具体),
#   告警名形如 CamelCase 标识符(如 W2cpayApiHighLatencyP95),都足够长且专属,因此
#   "整名字符串在测试文件中出现(grep -F 整串匹配)"是稳健的覆盖信号 —— 本门刻意
#   【不】去解析 promtool 的 YAML 测试语义(那样脆且易误判),整名文本存在即为不变量。
#
# 两条不变量 / the two invariants
#   T1(每条录制规则都有测试 / every recording rule is tested)
#       对 deploy/observability/*.rules.yml 中每条 `- record: <name>`,该整名 <name>
#       必须至少出现在一个 deploy/observability/*.test.yml 文件中。零引用 → T1 FAIL
#       并打印该录制规则名。
#   T2(每条告警都有测试 / every alert is tested)
#       对 deploy/observability/*.rules.yml 中每条 `- alert: <name>`,该整名 <name>
#       必须至少出现在一个 deploy/observability/*.test.yml 文件中。零引用 → T2 FAIL
#       并打印该告警名。
#
# 用法 / usage
#   tests/ci/rule-test-coverage-lint.sh
#
# 退出码 / exit:发现无测试的录制规则(T1)或无测试的告警(T2)→ 非零(红);
#   全部覆盖 → 0(绿)。
#   缺文件的处理:
#     - 无任何 *.rules.yml,或 *.rules.yml 中既无 `- record:` 也无 `- alert:` 定义
#       → 无可校验,exit 0 并打印说明。
#     - 有规则、却【一个 *.test.yml 都没有】→ 每条规则都无测试 → FAIL(高声,逐条列出)。
#   拒绝空洞通过:若存在 `- record:` / `- alert:` 行、却解析出 0 个规则名(解析器坏了
#   或命名约定被破坏)→ 打印告警并 exit 1,绝不静默绿。
#
# 实现约束 / constraints(与 tests/ci/recording-rule-integrity-lint.sh 同风格)
#   纯 bash + coreutils(grep/sed/sort),无需 docker/promtool,永远真跑(纯文本解析)。
#   locale 安全:本机 grep -P 会报 "supports only unibyte and UTF-8 locales",故【绝不
#   使用 grep -P】,一律用 grep -oE / grep -F / [[:space:]];以 '-' 开头的模式用 -e 显式
#   标注。所有提取管道以 `| tr -d '\r'` 收尾兼容 CRLF,并以 `|| true` 兜底防 pipefail 误杀。
#   整名匹配:用 `grep -F -- "<name>"` 做整串字面匹配 —— 录制规则名与告警名都足够长且
#   专属,整串匹配天然规避"某名是另一名子串"的误判。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

OBS_DIR="deploy/observability"

echo "rule-test-coverage-lint: checking every recording rule & alert has >=1 unit test in $OBS_DIR/"

rc=0

# 计数辅助:对"排序去重后的集合字符串"数行数(空集合记 0)。printf %s 后接 grep -c 会
# 因空串多算一行,故先判空;grep -c 命中 0 时退出 1,用 || true 吞掉以免 set -e 误伤。
count_lines() {
  if [[ -z "$1" ]]; then echo 0; else printf '%s\n' "$1" | grep -c . || true; fi
}

# -----------------------------------------------------------------------------
# 收集 *.rules.yml 与 *.test.yml。无任何规则文件 → 无可校验 → exit 0(绿)。
# -----------------------------------------------------------------------------
shopt -s nullglob
rules_files=( "$OBS_DIR"/*.rules.yml )
test_files=(  "$OBS_DIR"/*.test.yml  )
shopt -u nullglob

if [[ ${#rules_files[@]} -eq 0 ]]; then
  echo "  (no *.rules.yml files present in $OBS_DIR/ — nothing to validate)"
  echo "rule-test-coverage-lint: PASS"
  exit 0
fi

# -----------------------------------------------------------------------------
# 解析器 / parsers —— 全部即时解析,绝不硬编码规则名。
# (与 recording-rule-integrity-lint.sh 的录制/告警解析器逐字一致。)
# -----------------------------------------------------------------------------

# 录制规则定义名(job:-前缀):形如 `- record: job:w2cpay_http_requests:rate5m`。
rec_defs="$( { grep -hoE -e '- record:[[:space:]]*job:[A-Za-z0-9_:]+' "${rules_files[@]}" 2>/dev/null \
                | sed -E 's/^- record:[[:space:]]*//' | tr -d '\r'; } || true )"

# 告警定义名(CamelCase 标识符):形如 `- alert: W2cpayApiHighLatencyP95`。
alert_defs="$( { grep -hoE -e '- alert:[[:space:]]*[A-Za-z0-9_]+' "${rules_files[@]}" 2>/dev/null \
                  | sed -E 's/^- alert:[[:space:]]*//' | tr -d '\r'; } || true )"

# 原始 `- record:` / `- alert:` 行数(宽松,不要求命名前缀)—— 仅用于区分"根本没有
# 规则"(合法:文件缺失/为空 → exit 0)与"有规则却一条都没解析出来"(解析器坏了或
# 命名违约 → exit 1),以及后续的空洞通过防护。
raw_records="$( { grep -hoE -e '- record:' "${rules_files[@]}" 2>/dev/null | tr -d '\r'; } || true )"
raw_alerts="$(  { grep -hoE -e '- alert:'  "${rules_files[@]}" 2>/dev/null | tr -d '\r'; } || true )"

# 归集成排序去重的集合(供逐条遍历,输出稳定)。
rec_def_set="$(   printf '%s\n' "$rec_defs"   | grep -v '^$' | sort -u || true )"
alert_def_set="$( printf '%s\n' "$alert_defs" | grep -v '^$' | sort -u || true )"

raw_record_count="$(count_lines "$raw_records")"
raw_alert_count="$( count_lines "$raw_alerts")"
n_rec="$(  count_lines "$rec_def_set")"
n_alert="$(count_lines "$alert_def_set")"

# -----------------------------------------------------------------------------
# 缺文件/空 与 解析器坏了 的分流。
# -----------------------------------------------------------------------------
if [[ "$raw_record_count" -eq 0 && "$raw_alert_count" -eq 0 ]]; then
  echo "  (no '- record:' or '- alert:' definitions found in ${#rules_files[@]} *.rules.yml file(s) — rules absent/empty, nothing to validate)"
  echo "rule-test-coverage-lint: PASS"
  exit 0
fi

# 空洞通过防护:有原始定义行、却一个名都没解析出来 → 解析器坏了/命名违约,绝不静默绿。
if [[ "$raw_record_count" -gt 0 && "$n_rec" -eq 0 ]]; then
  echo "  WARN found $raw_record_count '- record:' line(s) but parsed 0 job:-prefixed record name(s)" >&2
  echo "       — parser may be broken or the job: naming convention was violated (refusing to pass vacuously)" >&2
  echo "rule-test-coverage-lint: FAIL" >&2
  exit 1
fi
if [[ "$raw_alert_count" -gt 0 && "$n_alert" -eq 0 ]]; then
  echo "  WARN found $raw_alert_count '- alert:' line(s) but parsed 0 alert name(s)" >&2
  echo "       — parser may be broken or the alert naming convention was violated (refusing to pass vacuously)" >&2
  echo "rule-test-coverage-lint: FAIL" >&2
  exit 1
fi

# -----------------------------------------------------------------------------
# 无任何 *.test.yml —— 但规则存在:每条规则都无测试 → FAIL(高声)。
# 显式提示,随后 T1/T2 会逐条把每个未覆盖规则列出。
# -----------------------------------------------------------------------------
if [[ ${#test_files[@]} -eq 0 ]]; then
  echo "  FAIL no *.test.yml files exist in $OBS_DIR/ at all — every one of the $n_rec recording rule(s) and $n_alert alert(s) is UNTESTED" >&2
fi

# 覆盖判定:整名【词界定界】匹配是否出现在任意 *.test.yml 中。
# 无任何测试文件时直接判未覆盖(不给 grep 传空文件列表以免读 stdin 阻塞)。
# ★为何用词界而非纯子串★:纯 `grep -F "<name>"` 是子串匹配,一旦某短名恰是某长名的
#   子串(如未来新增 job:x:rate 与 job:x:rate5m 并存),短名会在长名的测试里被"搭便车"
#   命中 → 短名明明没有自己的测试却判为已覆盖 = 潜伏假绿(class ②)。故改为要求名字两侧
#   均为【非名字字符】(名字字符集 [A-Za-z0-9_:])或行首/行尾,杜绝子串搭便车。
#   注:名字出现在注释/示例里仍算命中,这是本门刻意选择的文本代理(见头部 L19-26),
#   非本次改动范围 —— 词界化只消除子串搭便车,不改变代理语义(18/18 真名 happy-path 保绿)。
name_is_tested() {
  local name="$1" esc
  if [[ ${#test_files[@]} -eq 0 ]]; then
    return 1
  fi
  # 名字仅含 [A-Za-z0-9_:](无 ERE 元字符),仍做防御性转义以防未来命名引入特殊字符。
  esc="$(printf '%s' "$name" | sed -E 's/[][(){}.^$*+?|\\]/\\&/g')"
  grep -lE -- "(^|[^A-Za-z0-9_:])${esc}([^A-Za-z0-9_:]|$)" "${test_files[@]}" >/dev/null 2>&1
}

# -----------------------------------------------------------------------------
# T1 — 每条录制规则都至少被一个 *.test.yml 引用。
# -----------------------------------------------------------------------------
echo "-- T1: every recording rule has >=1 unit test (record name appears in some *.test.yml) --"
if [[ "$n_rec" -eq 0 ]]; then
  echo "  (no job:-prefixed recording rules defined — T1 vacuously satisfied)"
else
  t1_bad=0
  while IFS= read -r r; do
    [[ -z "$r" ]] && continue
    if name_is_tested "$r"; then :; else
      echo "  FAIL T1 recording rule '$r' is defined but has no unit test in any $OBS_DIR/*.test.yml (untested rule)"
      t1_bad=$((t1_bad + 1))
      rc=1
    fi
  done <<< "$rec_def_set"
  if [[ "$t1_bad" -eq 0 ]]; then
    echo "  PASS T1 all $n_rec recording rule(s) are covered by >=1 unit test"
  fi
fi

# -----------------------------------------------------------------------------
# T2 — 每条告警都至少被一个 *.test.yml 引用。
# -----------------------------------------------------------------------------
echo "-- T2: every alert has >=1 unit test (alert name appears in some *.test.yml) --"
if [[ "$n_alert" -eq 0 ]]; then
  echo "  (no alerts defined — T2 vacuously satisfied)"
else
  t2_bad=0
  while IFS= read -r a; do
    [[ -z "$a" ]] && continue
    if name_is_tested "$a"; then :; else
      echo "  FAIL T2 alert '$a' is defined but has no unit test in any $OBS_DIR/*.test.yml (untested alert)"
      t2_bad=$((t2_bad + 1))
      rc=1
    fi
  done <<< "$alert_def_set"
  if [[ "$t2_bad" -eq 0 ]]; then
    echo "  PASS T2 all $n_alert alert(s) are covered by >=1 unit test"
  fi
fi

if [[ $rc -eq 0 ]]; then
  echo "rule-test-coverage-lint: PASS"
else
  echo "rule-test-coverage-lint: FAIL" >&2
fi
exit $rc
