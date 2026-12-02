#!/usr/bin/env bash
# =============================================================================
# tests/ci/alert-metadata-completeness-lint.sh — 告警元数据完整性 / lint
# =============================================================================
# 为什么存在 / why
#   deploy/observability/w2cpay-alerts.rules.yml 的每条 `- alert:` 若缺三样元数据,
#   会在【值班链路】上造成静默失效,而 promtool check rules 对此【一律放行】(在
#   Prometheus 里 for / labels / annotations 都是语法可选的),故这是典型的
#   "asserted-but-unenforced" 空白:
#
#     A1 labels.severity —— 缺 severity 的告警无法被 Alertmanager 的 severity 路由
#        分流(见 alerting-consistency-lint C1:它校验"每个 severity 有显式路由",却
#        【无法】校验"每条告警都声明了 severity")。一条无 severity 的告警会 fire 却
#        落不到任何 receiver = 静默丢失。
#
#     A2 for: —— 缺 for 的告警在【单次抓取】的瞬时抖动上即 fire(无持续时间去抖),
#        对非托管资金后端会制造首日告警风暴 / 狼来了,削弱真告警的可信度。
#
#     A3 annotations.summary —— 缺 summary 的告警推到值班手上是一条【无人类语境】的
#        裸告警名,拖慢 MTTR。本仓 RUNBOOK 的小节标题正是逐字对齐 summary 语境。
#
#   本门只读扫描该规则文件,逐 `- alert:` 块判定三者是否齐备,即时得出结论,不硬编码
#   任何具体告警名 —— 告警增删时本门随之演进。与姊妹门正交、零重叠:
#     promtool-check(YAML/PromQL 语法合法性)/ recording-rule-integrity(录制规则死链)
#     / metric-source-of-truth(引用指标名由 metrics.go 发出)/ rule-test-coverage(每
#     规则/告警有单测)/ runbook-reference(RUNBOOK→录制规则引用)/ alerting-consistency
#     (severity→AM 路由映射、悬空 inhibit、RUNBOOK 孤儿)—— 无一校验【每条告警三元
#     数据是否齐备】这一 presence 完整性。
#
#   刻意【不】要求 description / runbook_url:二者今日在 8 条告警上均为 0,把它们钉成
#   必需会让本门今日即红(那不是回归护栏,是新需求)。本门只钉今日全真的三样。
#
# 三条不变量 / the invariants(对每个 `- alert:` 块)
#   A1  块内出现 `severity:`(内联 `labels: {severity: ...}` 或块式 `severity:` 皆可)。
#   A2  块内出现【行首缩进的】`for:` 指令行。
#   A3  块内出现 `summary:`(annotations.summary,内联或块式皆可)。
#
# 用法 / usage
#   tests/ci/alert-metadata-completeness-lint.sh
#
# 退出码:任一告警缺任一元数据 → 非零(红);全部齐备 → 0(绿)。
#   拒绝空洞通过 / anti-vacuity:规则文件缺失/空 → FAIL;原始 `- alert:` 计数为 0 → FAIL;
#   awk 解析出的块数 ≠ 原始 `- alert:` 计数(解析器漂移)→ FAIL。绝不静默绿。
#
# 实现约束 / constraints(与仓内其它 lint 同风格)
#   纯 bash + coreutils(grep/awk/sed),无需 docker/promtool,永远真跑(纯文本解析)。
#   locale 安全:本机 grep -P 报 "supports only unibyte and UTF-8 locales",故【绝不用
#   grep -P】,一律 grep -E / [[:space:]]。读取以 tr -d '\r' 兼容 CRLF,管道以 || true
#   兜底防 pipefail 误杀。告警块以 `- alert:` 为分隔符切分(YAML 里每条 alert 的 for/
#   labels/annotations 均缩进于该行之下、且在下一条 `- alert:` 之前,故按分隔符切块正确)。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

RULES="deploy/observability/w2cpay-alerts.rules.yml"

echo "alert-metadata-completeness-lint: checking every alert declares severity + for + summary in $RULES"

# 反真空:文件必须存在且非空。
if [[ ! -f "$RULES" ]]; then
  echo "  FAIL required file missing: $RULES (refusing to pass vacuously)" >&2
  echo "alert-metadata-completeness-lint: FAIL" >&2; exit 1
fi
if [[ ! -s "$RULES" ]]; then
  echo "  FAIL $RULES is empty (refusing to pass vacuously)" >&2
  echo "alert-metadata-completeness-lint: FAIL" >&2; exit 1
fi

rc=0

CONTENT="$(tr -d '\r' < "$RULES")"

# 原始 `- alert:` 计数(反真空基准)。
raw_alerts="$(printf '%s\n' "$CONTENT" | grep -cE '^[[:space:]]*-[[:space:]]+alert:' || true)"
if [[ "${raw_alerts:-0}" -eq 0 ]]; then
  echo "  FAIL found 0 '- alert:' entries — sweep vacuous / format drift (refusing to pass vacuously)" >&2
  echo "alert-metadata-completeness-lint: FAIL" >&2; exit 1
fi

# -----------------------------------------------------------------------------
# 逐 `- alert:` 块累计三元数据齐备标志;每块产出一行
#   ALERT<TAB><name><TAB><has_sev><TAB><has_for><TAB><has_sum>
# 末行产出 PARSED=<解析出的块数>,用于与 raw_alerts 交叉核验解析器无漂移。
# -----------------------------------------------------------------------------
parsed_out="$(printf '%s\n' "$CONTENT" | awk '
  function emit() {
    if (inblk) { printf "ALERT\t%s\t%d\t%d\t%d\n", name, has_sev, has_for, has_sum; nblk++ }
  }
  /^[[:space:]]*-[[:space:]]+alert:/ {
    emit()
    inblk = 1
    name = $0
    sub(/^[[:space:]]*-[[:space:]]+alert:[[:space:]]*/, "", name); gsub(/[[:space:]]+$/, "", name)
    if (name == "") name = "(unnamed)"
    has_sev = 0; has_for = 0; has_sum = 0
    next
  }
  inblk == 1 {
    if ($0 ~ /severity:/)                 has_sev = 1
    if ($0 ~ /^[[:space:]]+for:[[:space:]]/) has_for = 1
    if ($0 ~ /summary:/)                  has_sum = 1
  }
  END { emit(); printf "PARSED=%d\n", nblk + 0 }
')"

parsed="$(printf '%s\n' "$parsed_out" | sed -nE 's/^PARSED=//p' | tail -n1)"
if [[ "${parsed:-0}" -ne "${raw_alerts}" ]]; then
  echo "  FAIL parser drift: parsed $parsed alert block(s) but grep counted $raw_alerts '- alert:' (refusing to pass vacuously)" >&2
  echo "alert-metadata-completeness-lint: FAIL" >&2; exit 1
fi
echo "  parsed $parsed alert block(s) (matches raw '- alert:' count)"

# -----------------------------------------------------------------------------
# A1/A2/A3 —— 逐块判定。任一标志为 0 → 指名报错。
# -----------------------------------------------------------------------------
while IFS=$'\t' read -r tag aname sev forr sum; do
  [[ "$tag" == "ALERT" ]] || continue
  if [[ "$sev" -ne 1 ]]; then
    echo "  FAIL A1 alert '$aname' has no severity label (would not route to any Alertmanager receiver)" >&2; rc=1
  fi
  if [[ "$forr" -ne 1 ]]; then
    echo "  FAIL A2 alert '$aname' has no 'for:' (fires on a single-scrape blip; no debounce)" >&2; rc=1
  fi
  if [[ "$sum" -ne 1 ]]; then
    echo "  FAIL A3 alert '$aname' has no annotations.summary (on-call gets a bare alert name, no context)" >&2; rc=1
  fi
done <<< "$parsed_out"

if [[ $rc -eq 0 ]]; then
  echo "alert-metadata-completeness-lint: PASS ($parsed alert(s): each has severity + for + summary)"
else
  echo "alert-metadata-completeness-lint: FAIL" >&2
fi
exit $rc
