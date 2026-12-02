#!/usr/bin/env bash
# =============================================================================
# tests/ci/metric-source-of-truth-lint.sh — 指标名【权威源】一致性 / lint
#         (守卫"观测配置里引用的基础指标名,真的是 Go exposition 所发出的那些")
# =============================================================================
# 为什么存在 / why
#   已有 9 道可观测门相互校验【配置彼此】自洽:录制规则↔仪表盘↔告警↔RUNBOOK↔单测。
#   promtool check rules 亦只验 PromQL【语法】。但没有任何一门回答最根部的一问:
#   这些 PromQL 里引用的【基础(app 发出)指标名】,真的是应用 Go exposition 所发的
#   那些吗?若 Go 把 `w2cpay_http_requests_total` 改名/写错,而配置未跟 —— 配置内部
#   仍完全自洽、promtool 语法仍通过、9 门全绿,但每条下游 rate()/ratio/直方图规则、
#   每块面板、每条告警都【静默匹配到零序列】,永远不触发。这是观测栈最根部、最隐蔽
#   的一类假绿:整套观测配置建在一个应用其实并不产出的指标名上。
#
#   本门跨越【观测配置子系统 ↔ 喂它数据的应用】这条边界(平级新轴,非"守卫门禁"四轴
#   元门层的第五道):把 Go exposition 定为权威源,断言配置引用的每个基础指标都实产。
#
#   权威源 / source of truth = internal/metrics/metrics.go 里的【带引号字符串字面量】
#   `"w2cpay_..."`。刻意【只认字面量】:注释里的 `job:w2cpay_...` 无引号且带 job: 前缀,
#   天然排除;更关键的是,全仓有海量 PostgreSQL 角色名也以 w2cpay_ 起首(w2cpay_api /
#   w2cpay_watcher / w2cpay_m55_* / w2cpay_finality_* …),盲抓前缀会被角色名淹没 ——
#   故【绝不】跨仓盲抓 w2cpay_ 前缀,只在 exposition 源文件内取带引号的指标字面量。
#
#   命名空间 / namespaces = 两族基础指标均在管辖:
#     · w2cpay_*  应用自有指标(手写 exposition)。
#     · go_*      Go 运行时指标(go_info / go_goroutines / go_memstats_*)—— 本仓【亦手写】于
#                 metrics.go writeRuntimeMetrics(),【非】client_golang 自动注册,故与 w2cpay_*
#                 同等脆弱:Go 改名/删除、或配置拼错 → 其承载的 GoroutineLeak 告警(alerts:50)
#                 与整块运行时内存面板会静默匹配零序列。旧版刻意只认 w2cpay_ 留下的正是这块
#                 盲区,现纳入同一前向不变量 M1。
#
# 两条判定 / the checks
#   M1(硬 / 前向:无悬空基础指标引用)——【本门的核心不变量】
#       枚举录制规则 + 告警 + Grafana 仪表盘里,凡以【完整 PromQL 标识符】边界解析、
#       以 `w2cpay_` 起首【且不含 `:`】的 token = 基础(app)指标引用。逐一剥掉尾部的
#       直方图派生后缀 `_bucket|_sum|_count` 后,必须∈ Go 权威源集合。任一不在 → FAIL,
#       打印该悬空指标名(= 改名/拼写漂移致下游永远空转)。
#       【碎片陷阱】按完整标识符 `[A-Za-z_][A-Za-z0-9_:]*` 提取至关重要:录制序列名形如
#       `job:w2cpay_http_requests_4xx:ratio5m` 是【一个】含 `:` 的 token(以 job: 起首,
#       被 `^w2cpay_` 过滤掉);若改用裸子串抓取,会把中段 `w2cpay_http_requests_4xx`
#       误当成一个并不存在的基础指标 → 假红。含 `:` 者一律视为录制序列(归 recording-
#       rule-integrity 门管),不在本门管辖。
#   M2(信息 / 反向:发出但未被消费的指标)——【永不致红,仅提示】
#       Go 发出、却未在任何规则/告警/仪表盘被引用的基础指标,列为 informational。
#       刻意【不】致红:未被预建面板消费的裸 gauge(如若干 pgxpool 连接数)仍可供运维
#       在 Grafana Explore 即席查询,属合理的原始遥测,非缺陷。仅提示潜在"死遥测"。
#
# 反假绿(遵循本仓"假绿/空洞通过"审计教训)
#   缺任一源文件(metrics.go / 两规则文件 / 仪表盘)→ 大声 FAIL。Go 权威源抽取为空
#   (n_go=0,格式漂移/文件被重构致字面量模式不命中)→ FAIL,绝不"空∈空"真空通过。
#   配置侧基础指标引用抽取为空(n_ref=0)→ FAIL(规则文件被清空/提取坏了)。
#   纯 bash + coreutils,无 docker/promtool,永远真跑。
#
# 用法 / usage:tests/ci/metric-source-of-truth-lint.sh
# 退出码:任一悬空引用(M1)或反真空触发 → 非零(红);全部实产 → 0(绿)。M2 永不致红。
#
# 实现约束(与仓内其它 lint 同风格):locale 安全,【绝不用 grep -P】(本机报 unibyte/
#   UTF-8 only),一律 grep -E / grep -oE / [[:space:]];抽取管道以 `|| true` 兜底防
#   pipefail 误杀、以 `tr -d '\r'` 收尾兼容 CRLF。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

METRICS_GO="internal/metrics/metrics.go"
REC="deploy/observability/w2cpay-recording.rules.yml"
ALERTS="deploy/observability/w2cpay-alerts.rules.yml"
DASH="deploy/observability/grafana-dashboard.json"

echo "metric-source-of-truth-lint: checking every base metric referenced in observability config is actually emitted by $METRICS_GO"

rc=0

# 缺任一源文件 → 无法校验 → 大声失败(绝不因缺文件静默绿)。
for f in "$METRICS_GO" "$REC" "$ALERTS" "$DASH"; do
  if [[ ! -f "$f" ]]; then
    echo "  FAIL required source file missing: $f (cannot verify — refusing to pass vacuously)" >&2
    exit 1
  fi
done

# -----------------------------------------------------------------------------
# 权威源集合 GO = metrics.go 里的带引号 "w2cpay_..." / "go_..." 字面量(只此一处,不跨仓盲抓)。
# -----------------------------------------------------------------------------
go_metrics="$( { grep -oE '"(w2cpay_|go_)[a-z0-9_]+"' "$METRICS_GO" | tr -d '"' \
                 | sort -u | grep -v '^$'; } | tr -d '\r' || true )"
n_go="$( { [[ -z "$go_metrics" ]] && echo 0 || printf '%s\n' "$go_metrics" | grep -c .; } || true )"
if [[ "${n_go:-0}" -eq 0 ]]; then
  echo "  FAIL could not extract any \"w2cpay_...\" / \"go_...\" metric literal from $METRICS_GO" >&2
  echo "       (exposition source refactored? refusing to pass vacuously)" >&2
  exit 1
fi
echo "-- source of truth: $n_go metric name(s) emitted by $METRICS_GO --"
printf '%s\n' "$go_metrics" | sed 's/^/     · /'

# -----------------------------------------------------------------------------
# 配置侧基础指标引用 REF:从 录制规则 + 告警 + 仪表盘 里,按【完整 PromQL 标识符】边界
# 提取,保留以 w2cpay_ 或 go_ 起首【且不含 :】的 token(含 : 的是 job:... 录制序列,排除)。
#   先剥【YAML 注释】(两规则文件):注释里的通配散文如 `w2cpay_http_*` 会被 `*`/空格
#   截出带尾下划线的碎片(w2cpay_http_),污染引用集 —— 剥掉行首或空白后的 `#…` 即除。
#   仪表盘是 JSON(无 # 注释),原样喂入。再加"真实指标名绝不以 `_` 结尾"防线带
#   (grep -vE '_$'):任何残留的通配碎片(如 JSON 描述里的 w2cpay_http_*)一并滤除,
#   而合法指标/直方图后缀均以词收尾,绝不会被误滤。
# -----------------------------------------------------------------------------
yaml_body="$( { sed -E 's/(^|[[:space:]])#.*$//' "$REC" "$ALERTS"; } | tr -d '\r' || true )"
json_body="$( tr -d '\r' < "$DASH" || true )"
refs="$( { { printf '%s\n' "$yaml_body"; printf '%s\n' "$json_body"; } \
           | grep -oE '[A-Za-z_][A-Za-z0-9_:]*' \
           | grep -E '^(w2cpay_|go_)' | grep -v ':' | grep -vE '_$' \
           | sort -u | grep -v '^$'; } | tr -d '\r' || true )"
n_ref="$( { [[ -z "$refs" ]] && echo 0 || printf '%s\n' "$refs" | grep -c .; } || true )"
if [[ "${n_ref:-0}" -eq 0 ]]; then
  echo "  FAIL found 0 base (w2cpay_ / go_) metric reference across rules/alerts/dashboard" >&2
  echo "       (config emptied / extraction broke? refusing to pass vacuously)" >&2
  exit 1
fi

# -----------------------------------------------------------------------------
# M1 — 前向:每个基础指标引用(剥直方图后缀后)必须∈ 权威源。
# -----------------------------------------------------------------------------
echo "-- M1: every referenced base metric ($n_ref distinct) is emitted by the Go exposition --"
m1_bad=0
while IFS= read -r ref; do
  [[ -z "$ref" ]] && continue
  # 剥尾部直方图派生后缀 _bucket/_sum/_count(仅锚定行尾;_count_total 以 _total 收尾不受影响)。
  base="$( printf '%s' "$ref" | sed -E 's/_(bucket|sum|count)$//' )"
  if printf '%s\n' "$go_metrics" | grep -qxF "$base"; then
    :  # 实产,OK
  else
    echo "  FAIL M1 base metric '$ref' referenced in observability config is NOT emitted by $METRICS_GO" >&2
    if [[ "$base" != "$ref" ]]; then
      echo "         (histogram suffix stripped → '$base'; still not in source of truth)" >&2
    fi
    echo "         where:" >&2
    grep -rnE "(^|[^A-Za-z0-9_:])${ref}([^A-Za-z0-9_:]|\$)" "$REC" "$ALERTS" "$DASH" 2>/dev/null \
      | sed 's/^/           /' | head -n 6 >&2 || true
    m1_bad=$((m1_bad + 1))
    rc=1
  fi
done <<< "$refs"
if [[ $m1_bad -eq 0 ]]; then
  echo "  PASS M1 all $n_ref referenced base metric(s) are emitted by the Go exposition (no dangling reference)"
fi

# -----------------------------------------------------------------------------
# M2 — 反向(信息,永不致红):Go 发出但配置未引用的指标 = 潜在死遥测 / 合理裸 gauge。
# -----------------------------------------------------------------------------
echo "-- M2 (informational, never fails): metrics emitted but not referenced by any rule/alert/dashboard --"
# 把 refs 剥后缀后作为"被消费基础名"集合。
consumed="$( { while IFS= read -r ref; do
                 [[ -z "$ref" ]] && continue
                 printf '%s' "$ref" | sed -E 's/_(bucket|sum|count)$//'; echo
               done <<< "$refs"; } | sort -u | grep -v '^$' || true )"
unref=0
while IFS= read -r m; do
  [[ -z "$m" ]] && continue
  if printf '%s\n' "$consumed" | grep -qxF "$m"; then
    :
  else
    echo "  note $m — emitted but not referenced (raw gauge for ad-hoc query, or candidate dead telemetry)"
    unref=$((unref + 1))
  fi
done <<< "$go_metrics"
[[ $unref -eq 0 ]] && echo "  (all emitted metrics are referenced by at least one rule/alert/dashboard)"

if [[ $rc -eq 0 ]]; then
  echo "metric-source-of-truth-lint: PASS"
else
  echo "metric-source-of-truth-lint: FAIL" >&2
fi
exit $rc
