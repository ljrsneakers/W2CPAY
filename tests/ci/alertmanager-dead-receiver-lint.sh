#!/usr/bin/env bash
# =============================================================================
# tests/ci/alertmanager-dead-receiver-lint.sh — alertmanager 死接收器 / lint
# =============================================================================
# 为什么存在 / why
#   alertmanager.yml 的每个 `receivers: - name: X` 若【不被路由树任何 receiver: 字段引用】,
#   即为死/孤儿接收器。这是既有 alerting-consistency C4(dead route-severity)的【接收器
#   对偶】:典型漂移是 owner 新增 `- name: pagerduty` 意图让 critical 页它,却忘了改
#   critical 子路由的 `receiver:` —— 新接收器空挂,critical 告警继续流向占位符接收器
#   (name-only、静默丢弃),而【amtool 保持绿】(未用接收器对 Alertmanager 完全合法),
#   于是关键告警静默失效。非托管支付后端里,漏页一次 critical = 静默事故。
#
#   不变量 AM-DEADRCV:∀ `receivers:` 块内定义的 `- name: X` ⇒ ∃ 路由树某 `receiver: X`
#     引用它(根 route.receiver 或任意嵌套 routes[].receiver)。
#     反空洞:定义集为空 或 引用集为空 → FAIL(提取器漂移 / 配置畸形,拒绝空过)。
#
#   零重叠(读毕相关门,逐一确认互斥):
#     · amtool-check(`amtool check-config`)—— 只校验【被路由引用的 receiver 是否已定义】
#       (正向)+ 名字唯一;Alertmanager【允许未用 receiver】,故死接收器一路绿过。正是
#       C4 dead-severity 当初必须手写的同一原因。
#     · amtool-routes-test —— 从 rules 文件解析 (alertname,severity) 并断言解析出的 receiver
#       == severity;只触达【有告警路由到的】receiver,从不读 `receivers:` 块,故无路由指向
#       的 receiver 对它不可见。
#     · alerting-consistency —— C1/C4 是 severity↔route-severity、C2 inhibit alertname、
#       C3 RUNBOOK 段;无一解析 `receivers:` 或路由 `receiver:` 字段。
#     · alert-metadata-completeness —— 只查每告警 severity/for/summary 存在;不解析接收器。
#     故 "定义的 receiver 是否被路由引用(死接收器方向)" 此前零门覆盖。
#
#   本门静态读 alertmanager.yml,不经 docker,永远真跑;不碰 55-57 / schema54。
#
# 用法 / usage
#   tests/ci/alertmanager-dead-receiver-lint.sh
#
# 退出码:任一定义的 receiver 无路由引用 → 非零(红);全被引用 → 0(绿)。
#
# 实现约束:纯 bash + awk/grep -E/sed。locale 安全(绝不 grep -P);tr -d '\r' 兼容 CRLF。
#   定义提取【scope 到 receivers: 块】—— 防 `time_intervals:`/`mute_time_intervals:` 的
#   `- name:` 被误当接收器(那些经 *_time_intervals: 引用而非 receiver:,会假阳为"死")。
#   引用提取靠 `receiver:`(单数+冒号)天然不匹配块头 `receivers:`(后随 `s` 非 `:`)。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

AM="deploy/observability/alertmanager.yml"
echo "alertmanager-dead-receiver-lint: checking AM-DEADRCV (every defined receiver is referenced by some route)"

rc=0

if [[ ! -s "$AM" ]]; then
  echo "  FAIL required file missing/empty: $AM (refusing to pass vacuously)" >&2
  echo "alertmanager-dead-receiver-lint: FAIL" >&2; exit 1
fi

# ---- 定义集:scope 到顶层 receivers: 块内的 `- name:` ----
mapfile -t defined < <(tr -d '\r' < "$AM" | awk '
  /^receivers:[[:space:]]*$/{inr=1; next}
  /^[A-Za-z]/{ if($0 !~ /^receivers:[[:space:]]*$/) inr=0 }
  inr && /^[[:space:]]*-[[:space:]]*name:[[:space:]]*/ {
    v=$0; sub(/^[[:space:]]*-[[:space:]]*name:[[:space:]]*/,"",v)
    sub(/[[:space:]]+#.*$/,"",v); sub(/[[:space:]]+$/,"",v)
    gsub(/^["'\'']|["'\'']$/,"",v)
    if(v!="") print v
  }
' | LC_ALL=C sort -u)
ndef=${#defined[@]}
if [[ $ndef -eq 0 ]]; then
  echo "  FAIL parsed 0 receiver definitions in receivers: block (parser broke — refusing to pass vacuously)" >&2
  echo "alertmanager-dead-receiver-lint: FAIL" >&2; exit 1
fi
echo "  defined receiver(s): $ndef [$(printf '%s ' "${defined[@]}")]"

# ---- 引用集:路由树 receiver: 字段(单数+冒号,不匹配 receivers:)----
mapfile -t referenced < <(tr -d '\r' < "$AM" \
  | grep -oE '(^|[[:space:]])receiver:[[:space:]]*"?[A-Za-z0-9_-]+' \
  | sed -E 's/.*receiver:[[:space:]]*"?//' \
  | LC_ALL=C sort -u)
nref=${#referenced[@]}
if [[ $nref -eq 0 ]]; then
  echo "  FAIL parsed 0 route 'receiver:' references (root route must have one — parser broke, refusing to pass vacuously)" >&2
  echo "alertmanager-dead-receiver-lint: FAIL" >&2; exit 1
fi
echo "  route receiver reference(s): $nref [$(printf '%s ' "${referenced[@]}")]"

# ---- AM-DEADRCV:每个定义 ∈ 引用集 ----
echo "-- AM-DEADRCV: every defined receiver is referenced by some route --"
dead=0
for d in "${defined[@]}"; do
  if printf '%s\n' "${referenced[@]}" | grep -qxF "$d"; then
    echo "  ok   '$d' referenced by a route"
  else
    echo "  FAIL receiver '$d' is defined but referenced by no route (dead/orphan receiver — alerts targeting it silently vanish)" >&2
    dead=$((dead+1)); rc=1
  fi
done
[[ $dead -eq 0 ]] && echo "  PASS all $ndef defined receiver(s) are reachable by a route"

if [[ $rc -eq 0 ]]; then echo "alertmanager-dead-receiver-lint: PASS"; else echo "alertmanager-dead-receiver-lint: FAIL" >&2; fi
exit $rc
