#!/usr/bin/env bash
# =============================================================================
# tests/ci/alerting-consistency-lint.sh — 告警三件套一致性交叉校验 / cross-artifact lint
# =============================================================================
# 为什么存在 / why
#   deploy/observability/ 下的三份告警产物各自都已被"孤立地"校验过:
#     - w2cpay-alerts.rules.yml  由 tests/ci/promtool-check.sh(promtool)校验语法;
#     - alertmanager.yml         由 tests/ci/amtool-check.sh(amtool check-config)校验语法;
#     - RUNBOOK.md               由 observability-lint.sh 的 Check D 校验"每条告警有条目"。
#   但【没有任何一项检查它们彼此之间是否仍然一致】。三份文件由人手分别维护,一次
#   重命名 / 删除告警很容易只改其中一两份 —— 而每份单独看都仍然合法,单文件校验
#   全绿,漂移却已经发生。最典型且最危险的是 alertmanager 的 inhibit_rules 引用了
#   一个已被改名的 alertname:配置语法完全合法,amtool 也不会报错,但该抑制规则从此
#   永远匹配不到任何告警 —— 抑制静默失效,无处报错,只会在真实故障时以"告警风暴"
#   的形式暴露。本脚本补上这一层"跨文件一致性",专抓单文件校验看不见的漂移。
#
#   全部结论均由【解析】三份文件即时得出(绝不硬编码告警名/严重度清单),这样未来
#   增删改告警时,本闸门会跟着三份文件一起演进 —— 它的价值正是发现"三份没同步改"。
#
# 四项交叉校验 / the four cross-checks
#   C1  每个告警用到的 severity 都必须有一条【显式】的 alertmanager 子路由。
#       告警侧 severity(labels: {severity: X})⊆ 路由侧 severity(matchers: severity="X")。
#       某 severity 没有专属子路由(只能落到 default 兜底)→ FAIL:运营意图是按
#       severity 分流(critical/warning 各自的接收器与重复间隔),落兜底即分流失效。
#   C2  alertmanager.yml 的 inhibit_rules 里引用到的每个 alertname 都必须是真实存在
#       的告警。既取精确匹配(alertname="X"),也取正则匹配(alertname=~"A|B|C" —— 按
#       "|" 拆分引号内容),source_matchers 与 target_matchers 都扫。悬空引用(常见于
#       告警改名后忘了同步)→ FAIL。★本项价值最高★:悬空的 inhibit 引用会让抑制
#       规则悄无声息地失效(任何工具都不报错),故障时才以告警风暴的形式暴露。
#   C3  RUNBOOK.md 里不得有【孤儿】告警小节(observability-lint.sh Check D 的反方向)。
#       取所有 `## <标题>`,凡标题形如告警名(^W2cpay[A-Za-z0-9_]+$)者,必须是真实存在
#       的告警;非告警形态的标题(如"系统前提")一律忽略。抓的是"告警被删/改名后,
#       RUNBOOK 里残留了对应小节"。Check D 已覆盖正方向(每条告警都有 RUNBOOK 条目)。
#   C4  alertmanager 里不得有【死】路由 severity。每个被子路由匹配的 severity 都必须
#       至少被一条告警使用;匹配了一个没有任何告警会发出的 severity → FAIL(死配置)。
#
# 用法 / usage
#   tests/ci/alerting-consistency-lint.sh
#
# 退出码:发现任何跨文件不一致(C1..C4 任一违规)→ 非零(红);全一致 → 0(绿)。
#         三份必需产物缺失任一 → FAIL(非零):这三份文件本就应当存在。
#
#   反空洞 / anti-vacuity:C1..C4 皆为 ⊆ 子集比较,天然对"抽取器解析出空集"脆弱——
#   空集会令 ⊆ 真空为真而放行。两道加固:(a) 各抽取器同时容忍带引号/无引号两种词法
#   形式(severity: "X" / severity=X / alertname=X),不因值写法漂移而漏解析;(b) 新增
#   F0 非空下限:凡"本仓库必然非空"的集合(告警/severity/路由 severity、及 inhibit_rules
#   存在时的 inhibit 引用)解析成空 → 判定抽取器/格式漂移,大声 FAIL,绝不空过。
#
# 实现约束 / constraints
#   纯 bash + coreutils(grep/sed/sort/comm),无需 docker/python,永远真跑(纯文本解析)。
#   locale 安全:本机 grep -P 会报 "supports only unibyte and UTF-8 locales",故【绝不
#   使用 grep -P】,一律用 grep -oE / grep -F / [[:space:]];模式以 '-' 开头者用 -e 显式
#   标注,避免被当成选项。缩进一律空格,禁用字面 tab。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

OBS_DIR="deploy/observability"
ALERTS="$OBS_DIR/w2cpay-alerts.rules.yml"
AM="$OBS_DIR/alertmanager.yml"
RUNBOOK="$OBS_DIR/RUNBOOK.md"

echo "alerting-consistency-lint: cross-checking alerts + alertmanager + RUNBOOK in $OBS_DIR/"

rc=0

# -----------------------------------------------------------------------------
# 前置:三份产物必须齐全。缺任一 → 无法做跨文件校验,直接 FAIL(非零)。
# -----------------------------------------------------------------------------
missing=0
for f in "$ALERTS" "$AM" "$RUNBOOK"; do
  if [[ ! -f "$f" ]]; then
    echo "  FAIL required artifact missing: $f"
    missing=1
  fi
done
if [[ $missing -eq 1 ]]; then
  echo "alerting-consistency-lint: FAIL" >&2
  exit 1
fi

# -----------------------------------------------------------------------------
# 解析器 / parsers —— 全部即时解析三份文件,绝不硬编码。
#   每个提取管道都以 `| tr -d '\r'` 收尾以兼容潜在的 CRLF(本机为 Windows),并以
#   `|| true` 兜底:grep 无命中时返回 1,在 set -e/pipefail 下会误伤,这里显式吞掉,
#   让"空集合"成为正常结果而非脚本中断。
# -----------------------------------------------------------------------------

# 告警名:形如 `- alert: W2cpayApiTargetDown`(模式以 '-' 开头,用 -e)。
alert_names() {
  { grep -hoE -e '- alert:[[:space:]]*[A-Za-z0-9_]+' "$ALERTS" 2>/dev/null \
      | sed -E 's/^- alert:[[:space:]]*//' | tr -d '\r'; } || true
}

# 告警用到的 severity:内联映射形式 `labels: {severity: critical}` 或带引号 `{severity: "critical"}`。
# 取 `severity:` 后【可选一个双引号】再到 '}'/空白/闭引号 之前的 token。容忍带引号形式是
# 为堵一类假绿:值写成 "critical" 时,旧模式 [A-Za-z0-9_]+ 在开引号处即失配 → 该 severity
# 解析不出 → C1 的 ⊆ 比较真空放行(未路由的 severity 被漏检)。
alert_sevs() {
  { grep -hoE 'severity:[[:space:]]*"?[A-Za-z0-9_]+' "$ALERTS" 2>/dev/null \
      | sed -E 's/^severity:[[:space:]]*"?//' | tr -d '\r'; } || true
}

# alertmanager 子路由匹配的 severity:精确形式 `severity="X"` 或无引号 `severity=X`。
# 取 `severity` 后 '='(容许空白)、【可选一个双引号】、再取 token。容忍无引号形式是为堵
# 对偶假绿:死路由写成 `severity=ghost`(无引号)时,旧模式 severity="X" 命不中 → C4 的
# ⊆ 比较真空放行(死路由漏检)。
# 注意:inhibit 里的正则形式 `severity=~"..."` 因 '=' 后紧跟 '~'(既非引号也非 [A-Za-z0-9_]),
# 不会被本模式命中 —— 这正是我们要的(C1/C4 只看路由 severity,不看 inhibit 的 severity 正则)。
route_sevs() {
  { grep -hoE 'severity[[:space:]]*=[[:space:]]*"?[A-Za-z0-9_]+' "$AM" 2>/dev/null \
      | sed -E 's/^severity[[:space:]]*=[[:space:]]*"?//' | tr -d '\r'; } || true
}

# inhibit 引用到的 alertname:精确 `alertname="X"` + 正则 `alertname=~"A|B|C"`(按 '|' 拆)。
# 本仓库中 `alertname=` 仅出现在 inhibit_rules 内(路由按 severity 分流,不按 alertname),
# 故全文件扫描即等价于"扫 source_matchers + target_matchers"。severity=~ 因前缀不同,
# 不会被误当作 alertname。
inhibit_refs() {
  # 精确(带引号):alertname="X"
  { grep -hoE 'alertname="[A-Za-z0-9_]+"' "$AM" 2>/dev/null \
      | sed -E 's/^alertname="//; s/"$//' | tr -d '\r'; } || true
  # 精确(无引号):alertname=X —— matcher 亦可不加引号书写。这一支专堵已实证的假绿:
  # 悬空引用写成无引号 `alertname=Ghost` 时,旧的带引号模式命不中 → C2 真空放行(抑制静默
  # 失效却无处报错)。与上式('=' 后是 '"')及下式的正则('=' 后是 '~')天然不重叠:本式
  # 要求 '=' 后【紧跟 [A-Za-z0-9_]】,故 `alertname="` 与 `alertname=~` 都不会被它命中。
  { grep -hoE 'alertname=[A-Za-z0-9_]+' "$AM" 2>/dev/null \
      | sed -E 's/^alertname=//' | tr -d '\r'; } || true
  # 正则:alertname=~"A|B|C" —— 取引号内容,按 '|' 拆成多行,并逐 token 去除首尾空白。
  { grep -hoE 'alertname=~"[^"]+"' "$AM" 2>/dev/null \
      | sed -E 's/^alertname=~"//; s/"$//' | tr '|' '\n' \
      | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//' | tr -d '\r'; } || true
}

# RUNBOOK 中形如告警名的 `## <标题>`。取 level-2 标题(`^## `,注意 '### ' 因第三字符是
# '#' 非空白,不会被 `^##[[:space:]]` 命中),去掉 `## ` 前缀与首尾空白,再用 -x 整行匹配
# 告警名形态 ^W2cpay[A-Za-z0-9_]+$ 过滤 —— "系统前提"等非告警标题被自然忽略。
runbook_alert_headings() {
  { grep -E '^##[[:space:]]' "$RUNBOOK" 2>/dev/null \
      | sed -E 's/^##[[:space:]]+//; s/[[:space:]]+$//' | tr -d '\r' \
      | grep -xE 'W2cpay[A-Za-z0-9_]+'; } || true
}

# 计算三份的"集合"(排序去重),供 comm 求差集。
alert_name_set="$(alert_names | sort -u)"
alert_sev_set="$(alert_sevs | sort -u)"
route_sev_set="$(route_sevs | sort -u)"
inhibit_ref_set="$(inhibit_refs | sort -u)"
runbook_head_set="$(runbook_alert_headings | sort -u)"

# 计数(去空行)。printf %s 后接 grep -c 会因空串多算一行,故用如下方式。
count_set() { [[ -z "$1" ]] && echo 0 || printf '%s\n' "$1" | grep -c .; }

n_alerts="$(count_set "$alert_name_set")"
n_alert_sev="$(count_set "$alert_sev_set")"
n_route_sev="$(count_set "$route_sev_set")"
n_inhibit="$(count_set "$inhibit_ref_set")"

# -----------------------------------------------------------------------------
# F0 — 拒绝空洞通过 / anti-vacuity floors。下游 C1..C4 全是 ⊆ 子集比较:一旦某个"本仓库
#      必然非空"的集合被解析成空集(几乎必是抽取器与文件格式漂移,而非真的没有告警),
#      对应的 ⊆ 比较会【真空为真】而放行。故对这些集合设非空下限,空 → 大声 FAIL。
#        alerts / alert-sev:本仓库恒有告警且每条都带 severity(护 C2/C3、C1)。
#        route-sev:C1 的设计前提就是"按 severity 显式分流",恒有子路由(护 C4)。
#        inhibit-refs:仅当 alertmanager.yml 确实写了 inhibit_rules 才要求非空
#                      (合法配置可以完全没有 inhibit 规则,故不无条件设限)(护 C2)。
# -----------------------------------------------------------------------------
echo "-- F0: anti-vacuity floors (parsed sets that must not be empty) --"
f0_ok=1
if [[ "${n_alerts:-0}" -eq 0 ]]; then
  echo "  FAIL F0 no alerts parsed from $ALERTS — extractor/format drift; refusing vacuous C2/C3 pass"
  f0_ok=0; rc=1
fi
if [[ "${n_alert_sev:-0}" -eq 0 ]]; then
  echo "  FAIL F0 no alert severities parsed from $ALERTS — extractor/format drift; refusing vacuous C1 pass"
  f0_ok=0; rc=1
fi
if [[ "${n_route_sev:-0}" -eq 0 ]]; then
  echo "  FAIL F0 no route severities parsed from $AM — extractor/format drift; refusing vacuous C4 pass"
  f0_ok=0; rc=1
fi
if grep -qE 'inhibit_rules' "$AM" 2>/dev/null && [[ "${n_inhibit:-0}" -eq 0 ]]; then
  echo "  FAIL F0 inhibit_rules present but no alertname refs parsed from $AM — extractor drift; refusing vacuous C2 pass"
  f0_ok=0; rc=1
fi
[[ $f0_ok -eq 1 ]] &&
  echo "  PASS F0 parsed sets non-empty (alerts=$n_alerts sev=$n_alert_sev route=$n_route_sev inhibit=$n_inhibit)"

# -----------------------------------------------------------------------------
# C1 — 每个告警 severity 都有显式 alertmanager 子路由(alert-sev ⊆ route-sev)。
#      违规 = 出现在告警侧、却不在路由侧的 severity(comm -23:仅在第一份中)。
# -----------------------------------------------------------------------------
echo "-- C1: every alert severity has an explicit alertmanager child route --"
c1_bad="$(comm -23 <(printf '%s\n' "$alert_sev_set" | grep -v '^$' || true) \
                    <(printf '%s\n' "$route_sev_set" | grep -v '^$' || true))"
if [[ -n "$c1_bad" ]]; then
  while IFS= read -r s; do
    [[ -n "$s" ]] && echo "  FAIL C1 alert severity '$s' has no explicit route matcher (severity=\"$s\") — falls through to default"
  done <<< "$c1_bad"
  rc=1
else
  echo "  PASS C1 all $n_alert_sev alert severity/ies have an explicit AM child route"
fi

# -----------------------------------------------------------------------------
# C2 — inhibit 引用的每个 alertname 都存在(inhibit-refs ⊆ alert-names)。★最高价值★
#      违规 = 被 inhibit 引用、却不在告警集合中的名字(悬空引用)。
# -----------------------------------------------------------------------------
echo "-- C2: every inhibit_rules alertname reference is a real alert --"
c2_bad="$(comm -23 <(printf '%s\n' "$inhibit_ref_set" | grep -v '^$' || true) \
                    <(printf '%s\n' "$alert_name_set" | grep -v '^$' || true))"
if [[ -n "$c2_bad" ]]; then
  while IFS= read -r a; do
    [[ -n "$a" ]] && echo "  FAIL C2 inhibit_rules references non-existent alert '$a' (dangling — suppression silently disabled)"
  done <<< "$c2_bad"
  rc=1
else
  echo "  PASS C2 all $n_inhibit inhibit alertname reference(s) resolve to real alerts"
fi

# -----------------------------------------------------------------------------
# C3 — RUNBOOK 无孤儿告警小节(runbook-shaped-headings ⊆ alert-names)。
#      违规 = 形如告警名、却不对应任何真实告警的 `## 小节`(改名/删除后的残留)。
# -----------------------------------------------------------------------------
echo "-- C3: no orphan RUNBOOK alert-section (reverse of Check D) --"
c3_bad="$(comm -23 <(printf '%s\n' "$runbook_head_set" | grep -v '^$' || true) \
                    <(printf '%s\n' "$alert_name_set" | grep -v '^$' || true))"
if [[ -n "$c3_bad" ]]; then
  while IFS= read -r h; do
    [[ -n "$h" ]] && echo "  FAIL C3 RUNBOOK.md has orphan section '## $h' matching no alert (stale after rename/removal)"
  done <<< "$c3_bad"
  rc=1
else
  n_head="$(count_set "$runbook_head_set")"
  echo "  PASS C3 all $n_head alert-shaped RUNBOOK heading(s) correspond to a real alert"
fi

# -----------------------------------------------------------------------------
# C4 — 无死路由 severity(route-sev ⊆ alert-sev)。
#      违规 = 被子路由匹配、却没有任何告警会发出的 severity(死配置)。
# -----------------------------------------------------------------------------
echo "-- C4: no dead alertmanager route severity --"
c4_bad="$(comm -23 <(printf '%s\n' "$route_sev_set" | grep -v '^$' || true) \
                    <(printf '%s\n' "$alert_sev_set" | grep -v '^$' || true))"
if [[ -n "$c4_bad" ]]; then
  while IFS= read -r s; do
    [[ -n "$s" ]] && echo "  FAIL C4 alertmanager route matches severity '$s' that no alert emits (dead route config)"
  done <<< "$c4_bad"
  rc=1
else
  echo "  PASS C4 all $n_route_sev route-matched severity/ies are used by >=1 alert"
fi

if [[ $rc -eq 0 ]]; then
  echo "alerting-consistency-lint: PASS"
else
  echo "alerting-consistency-lint: FAIL" >&2
fi
exit $rc
