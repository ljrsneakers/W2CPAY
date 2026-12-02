#!/usr/bin/env bash
# =============================================================================
# tests/ci/recording-rule-integrity-lint.sh — 录制规则完整性(反向 + 依赖)/ lint
# =============================================================================
# 为什么存在 / why
#   deploy/observability/ 下已有一道 observability-lint.sh 的 Check C,它只校验
#   【引用 → 定义】这一个方向:仪表盘 target 里出现的 job:x:y 录制规则引用必须能
#   在 *.rules.yml 中找到对应的 `- record:`(即"仪表盘不得引用不存在的录制规则")。
#   但没有任何一道门校验反方向与依赖方向,于是两类漂移无人能发现:
#
#     R1(无死录制规则 / no dead recording rule)
#       某条 `- record:` 被定义了、也许还配了单元测试,却【既不上仪表盘、也不被任何
#       告警使用】—— 运营上它就是一条死规则:白白占用 recording interval 的计算与存储,
#       且极易在后续维护中误以为"有人在用"。删除某面板/某告警后忘了删对应录制规则,
#       正是这条漂移最典型的来源。
#
#     R2(告警 → 录制规则依赖不悬空 / no dangling alert->record dep)
#       某条告警 expr 引用了一个【已不存在】的录制规则(改名/删除录制规则后忘了同步
#       告警)。promtool check rules 只做静态语法检查,不会因为"表达式里引用了一个
#       当前规则集里没有定义的 recording rule 名"而报错(它在运行期才对着 TSDB 求值,
#       届时只是静默返回空向量)—— 于是该告警永远不会触发,故障时毫无声息。
#
#   本门只做纯文本解析、即时得出结论(绝不硬编码任何录制规则名),这样未来增删改
#   录制规则/面板/告警时,本门会跟着三份文件一起演进 —— 它的价值正是发现"没同步改"。
#
# 两条不变量 / the two invariants
#   R1  对 deploy/observability/*.rules.yml 中每条 `- record: <name>`,该 <name> 必须
#       至少被下列【运营面】之一消费:
#         (a) grafana-dashboard.json 的某个 target expr 含该名,或
#         (b) w2cpay-alerts.rules.yml 的某条告警 expr 含该名。
#       ★消费者刻意只算 {仪表盘, 告警} 两个运营面,不算 *.test.yml★:一条录制规则
#       若只有单元测试、却既不上盘也不告警,在运营上就是死规则,应被本门抓出;若把
#       测试也当作"消费者",反而会掩盖这种死规则(测试恰恰应随规则一起删除)。
#       两处都不消费 → R1 FAIL 并打印死规则名。
#   R2  对【所有】*.rules.yml(排除 `- record:` 定义行本身)每条 expr,抽取其中所有
#       形如 `job:...:...` 的录制规则引用 token(录制规则命名恒以 `job:` 开头且含冒号;
#       原始指标如 up / go_goroutines / w2cpay_http_requests_in_flight 不以 `job:` 开头,
#       天然不匹配;`job="w2cpay-api"` 这类标签选择器用的是 `job=` 而非 `job:`,同样不
#       匹配),每个这样的 token 必须存在于录制规则定义集合中。引用了不存在的 record →
#       R2 FAIL 并打印悬空引用名。★刻意扫全 glob 而非硬编码的单个告警文件名★:否则改名
#       /新增的 *.rules.yml 里的悬空依赖会静默逃逸(rec-defs 用全 glob、refs 却只认一个
#       文件名 = 假绿盲点),且这也顺带覆盖"录制规则 expr 交叉引用另一录制规则"的悬空依赖。
#
# 用法 / usage
#   tests/ci/recording-rule-integrity-lint.sh
#
# 退出码:发现死录制规则(R1)或悬空告警依赖(R2)→ 非零(红);全部干净 → 0(绿)。
#   缺文件的处理:
#     - 无任何 *.rules.yml,或 *.rules.yml 中无任何 `- record:` 定义(录制文件缺失/为空)
#       → 无可校验,exit 0 并打印说明。
#     - grafana-dashboard.json 或 w2cpay-alerts.rules.yml 缺失 → 视作"该来源零引用"
#       (不因缺文件崩溃)。
#   拒绝空洞通过:若存在 `- record:` 行、却解析出 0 个 job:-前缀录制规则名(解析器坏了
#   或命名约定被破坏)→ 打印告警并 exit 1,绝不静默绿。
#
# 实现约束 / constraints(与仓内其它 lint 同风格)
#   纯 bash + coreutils(grep/sed/sort/comm),无需 docker/promtool,永远真跑(纯文本解析)。
#   locale 安全:本机 grep -P 会报 "supports only unibyte and UTF-8 locales",故【绝不
#   使用 grep -P】,一律用 grep -oE / grep -F / [[:space:]];以 '-' 开头的模式用 -e 显式
#   标注。所有提取管道以 `| tr -d '\r'` 收尾兼容 CRLF,并以 `|| true` 兜底防 pipefail 误杀。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

OBS_DIR="deploy/observability"
DASHBOARD="$OBS_DIR/grafana-dashboard.json"
# 注意:R2 的引用集刻意扫【所有】*.rules.yml(见下),不再绑定单个硬编码告警文件名 ——
# 那样会漏掉改名/新增规则文件里的悬空依赖(假绿盲点)。

echo "recording-rule-integrity-lint: checking recording-rule consumption + alert deps in $OBS_DIR/"

rc=0

# 计数辅助:对"排序去重后的集合字符串"数行数(空集合记 0)。printf %s 后接 grep -c 会
# 因空串多算一行,故先判空;grep -c 0 命中时退出 1,用 || true 吞掉以免 set -e 误伤。
count_lines() {
  if [[ -z "$1" ]]; then echo 0; else printf '%s\n' "$1" | grep -c . || true; fi
}

# -----------------------------------------------------------------------------
# 收集 *.rules.yml。无任何规则文件 → 无可校验 → exit 0(绿)。
# -----------------------------------------------------------------------------
shopt -s nullglob
rules_files=( "$OBS_DIR"/*.rules.yml )
shopt -u nullglob

if [[ ${#rules_files[@]} -eq 0 ]]; then
  echo "  (no *.rules.yml files present in $OBS_DIR/ — nothing to validate)"
  echo "recording-rule-integrity-lint: PASS"
  exit 0
fi

# -----------------------------------------------------------------------------
# 解析器 / parsers —— 全部即时解析,绝不硬编码规则名。
# -----------------------------------------------------------------------------

# 录制规则定义名(job:-前缀):形如 `- record: job:w2cpay_http_requests:rate5m`。
# 模式以 '-' 开头 → 用 -e;-h 抑制多文件的文件名前缀;剥掉 `- record:` 前缀后即为
# 完整的冒号分段名(多段名两侧写法一致,便于跨文件比较)。
rec_defs="$( { grep -hoE -e '- record:[[:space:]]*job:[A-Za-z0-9_:]+' "${rules_files[@]}" 2>/dev/null \
                | sed -E 's/^- record:[[:space:]]*//' | tr -d '\r'; } || true )"

# 原始 `- record:` 行(宽松,不要求 job: 前缀)—— 仅用于区分"根本没有录制规则"
# (合法:录制文件缺失/为空 → exit 0)与"有录制规则却一条都没解析出来"(解析器坏了
# 或命名违约 → exit 1)。
raw_records="$( { grep -hoE -e '- record:' "${rules_files[@]}" 2>/dev/null | tr -d '\r'; } || true )"

# 仪表盘中的录制规则引用 token(job:x:y)。缺文件 → 零引用,不崩。
dash_refs=""
if [[ -f "$DASHBOARD" ]]; then
  dash_refs="$( { grep -hoE 'job:[A-Za-z0-9_:]+' "$DASHBOARD" 2>/dev/null | tr -d '\r'; } || true )"
fi

# 录制规则【引用】token(job:x:y):扫【所有】*.rules.yml,但用 grep -v 排除 `- record:`
# 定义行本身(定义≠引用)。★不再只认硬编码的单个告警文件名★ —— 否则改名/新增的
# *.rules.yml 里的悬空告警依赖会静默逃逸(rec-defs 用全 glob,refs 却只认一个文件名 =
# 假绿盲点)。告警的标签选择器用 `job=`(非 `job:`)、注解/摘要为中文文本,均不含
# `job:`,故排除定义行后全文件扫 job: token 即等价于"扫每条告警(及录制规则)expr 中的
# 录制规则引用"(对多行 expr 也稳)。-h 抑制多文件名前缀;缺文件由 nullglob 兜住不崩。
alert_refs="$( { grep -hE -v -e '^[[:space:]]*-[[:space:]]*record:' "${rules_files[@]}" 2>/dev/null \
                 | grep -oE 'job:[A-Za-z0-9_:]+' | tr -d '\r'; } || true )"

# 归集成排序去重的集合(供 comm 求差集)。
rec_def_set="$(  printf '%s\n' "$rec_defs"   | grep -v '^$' | sort -u || true )"
dash_ref_set="$( printf '%s\n' "$dash_refs"  | grep -v '^$' | sort -u || true )"
alert_ref_set="$(printf '%s\n' "$alert_refs" | grep -v '^$' | sort -u || true )"
# 消费者集合 = 仪表盘 ∪ 告警(刻意不含 *.test.yml,见头部 R1 说明)。
consumed_set="$(printf '%s\n%s\n' "$dash_refs" "$alert_refs" | grep -v '^$' | sort -u || true )"

raw_record_count="$(count_lines "$raw_records")"
n_rec="$(count_lines "$rec_def_set")"
n_alert_ref="$(count_lines "$alert_ref_set")"

# -----------------------------------------------------------------------------
# 缺文件/空 与 解析器坏了 的分流。
# -----------------------------------------------------------------------------
if [[ "$raw_record_count" -eq 0 ]]; then
  echo "  (no '- record:' definitions found in ${#rules_files[@]} *.rules.yml file(s) — recording rules absent/empty, nothing to validate)"
  echo "recording-rule-integrity-lint: PASS"
  exit 0
fi

if [[ "$n_rec" -eq 0 ]]; then
  echo "  WARN found $raw_record_count '- record:' line(s) but parsed 0 job:-prefixed record name(s)" >&2
  echo "       — parser may be broken or the job: naming convention was violated (refusing to pass vacuously)" >&2
  echo "recording-rule-integrity-lint: FAIL" >&2
  exit 1
fi

# 信息项:job:-前缀名少于原始 `- record:` 行数 → 有非 job:-前缀录制规则,超出本门作用域。
if [[ "$n_rec" -lt "$raw_record_count" ]]; then
  echo "  NOTE parsed $n_rec job:-prefixed record name(s) out of $raw_record_count '- record:' line(s); non-job: records are outside this gate's scope"
fi

# -----------------------------------------------------------------------------
# R1 — 每条录制规则都被仪表盘或告警消费(rec-defs ⊆ consumed)。
#      违规 = 已定义、却不在消费者集合中的录制规则(死规则)。
# -----------------------------------------------------------------------------
echo "-- R1: every recording rule is consumed by dashboard or alerts (no dead rule) --"
r1_bad="$(comm -23 <(printf '%s\n' "$rec_def_set"  | grep -v '^$' || true) \
                   <(printf '%s\n' "$consumed_set" | grep -v '^$' || true))"
if [[ -n "$r1_bad" ]]; then
  while IFS= read -r r; do
    [[ -n "$r" ]] && echo "  FAIL R1 recording rule '$r' is defined but consumed by neither dashboard nor alerts (dead rule)"
  done <<< "$r1_bad"
  rc=1
else
  echo "  PASS R1 all $n_rec recording rule(s) are consumed by the dashboard and/or an alert"
fi

# -----------------------------------------------------------------------------
# R2 — 规则文件里(告警 + 录制规则 expr)引用的每个录制规则都存在(refs ⊆ rec-defs)。
#      违规 = 被某条 expr 引用、却不在定义集合中的名字(悬空依赖)。
# -----------------------------------------------------------------------------
echo "-- R2: every rule-file job:*:* reference resolves (no dangling dep) --"
r2_bad="$(comm -23 <(printf '%s\n' "$alert_ref_set" | grep -v '^$' || true) \
                   <(printf '%s\n' "$rec_def_set"   | grep -v '^$' || true))"
if [[ -n "$r2_bad" ]]; then
  while IFS= read -r a; do
    [[ -n "$a" ]] && echo "  FAIL R2 rule expr references undefined recording rule '$a' (dangling dep — referencing alert/rule silently returns empty)"
  done <<< "$r2_bad"
  rc=1
else
  echo "  PASS R2 all $n_alert_ref rule-file job:*:* reference(s) resolve to a defined recording rule"
fi

if [[ $rc -eq 0 ]]; then
  echo "recording-rule-integrity-lint: PASS"
else
  echo "recording-rule-integrity-lint: FAIL" >&2
fi
exit $rc
