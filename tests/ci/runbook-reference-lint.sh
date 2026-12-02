#!/usr/bin/env bash
# =============================================================================
# tests/ci/runbook-reference-lint.sh — RUNBOOK→录制规则引用完整性 / lint
# =============================================================================
# 为什么存在 / why
#   运维手册 deploy/observability/RUNBOOK.md 在每条告警的处置小节里,用【引述其
#   PromGL 触发条件】的方式告诉 on-call 工程师"这条告警凭什么触发",而触发条件里
#   往往逐字写着某条录制规则名,例如:
#       `job:w2cpay_http_request_duration_seconds:p95 > 0.75`
#   一旦某条录制规则被改名或删除(在 *.rules.yml 里同步更新了、告警 expr 也改了),
#   RUNBOOK 里这段【硬编码的文字引述】却极易被漏改 —— 于是手册会在故障现场静默地
#   继续引用一个【已经不存在】的录制规则名,把 on-call 引向一条查不到数据的 PromQL,
#   在最需要准确的时候误导人。这类漂移目前【无任何一道门能发现】:
#
#     · observability-lint.sh 的 Check D 只校验【告警名 ↔ RUNBOOK 小节】的覆盖关系
#       (每条告警在 RUNBOOK 里都有对应小节),不看小节正文里引述了哪些录制规则名。
#     · alerting-consistency-lint.sh 的 C3 只校验【RUNBOOK 无孤儿告警小节】(不存在
#       对应告警的小节),同样不看正文引述。
#     · recording-rule-integrity-lint.sh 的 R2 只校验【告警 expr → 录制规则】依赖,
#       校验的是 *.rules.yml 内部,完全不碰 RUNBOOK.md。
#
#   三道门都绕开了 RUNBOOK 正文里的录制规则引用。本门专门补上这个方向:
#   【RUNBOOK → 录制规则】的引用必须落到一条真实定义的 `- record:` 上。
#
#   本门只做纯文本解析、即时得出结论(绝不硬编码任何录制规则名),这样未来增删改
#   录制规则/RUNBOOK 时,本门会随两份文件一起演进 —— 它的价值正是发现"没同步改"。
#
# 不变量 / the invariant
#   RB1(RUNBOOK→录制规则引用不悬空 / no dangling RUNBOOK->record reference)
#       RUNBOOK.md 中出现的每一个形如 `job:<x>:<y>` 的录制规则引用 token,都必须存在于
#       deploy/observability/*.rules.yml 定义的 `- record:` 名字集合中。RUNBOOK 里指向
#       "无任何录制规则定义"的 job: token → RB1 FAIL,并打印该悬空 token。
#
# 作用域决定 / scope decision(为何只校验 job: 录制规则引用,而非原始指标名)
#   本门【刻意只】校验 `job:x:y` 形态的录制规则引用,【不】去校验 RUNBOOK 里 `curl ...
#   | grep <metric>` 这类诊断命令中出现的原始指标名(w2cpay_http_... / go_goroutines /
#   w2cpay_http_requests_in_flight / up 等)。原因:原始指标是在 Go 源码
#   (internal/metrics/metrics.go)里定义的,deploy/observability/ 下并没有一份可机读的
#   指标清单可供比对,若强行校验会非常脆弱且超出本门职责。而 `job:` 前缀恰好能干净地把
#   录制规则引用隔离出来:
#     · 录制规则命名恒为 `job:...:...`(以 job: 开头且含冒号);
#     · 标签选择器用的是 `job=`(等号,非冒号),如 `up{job="w2cpay-api"}` —— 用 `job:`
#       token 提取器天然【不会】匹配到它;
#     · 原始指标如 up / go_goroutines / w2cpay_http_requests_in_flight 不以 `job:` 开头,
#       同样天然不匹配。
#   这与 recording-rule-integrity-lint.sh 里 R2 采用的是同一套经过验证的隔离手法。
#
# 用法 / usage
#   tests/ci/runbook-reference-lint.sh
#
# 退出码:RUNBOOK 引用了不存在的录制规则(RB1)→ 非零(红);全部干净 → 0(绿)。
#   缺文件/空集合的处理:
#     - 无 RUNBOOK.md → 无可校验 → 打印说明并 exit 0(绿)。
#     - RUNBOOK.md 存在但【零个 job: token】→ exit 0(绿)并打印说明:一份 RUNBOOK
#       完全可以不引述任何录制规则,这是合法情形,【不】当作解析器坏了处理(区别于
#       录制规则定义那种"有 record 行却解析出 0 个名"的判空洞逻辑)。
#     - 有 job: 引用、但 *.rules.yml 缺失/无任何 `- record:` 定义 → 每个引用都悬空
#       → RB1 FAIL 并逐个打印(缺文件不当作"放行")。
#     - 若 RUNBOOK.md 与 *.rules.yml 【都】不存在 → 无可校验 → exit 0(绿)并说明。
#
# 实现约束 / constraints(与仓内其它 lint 同风格)
#   纯 bash + coreutils(grep/sed/sort/comm),无需 docker/promtool,永远真跑(纯文本解析)。
#   locale 安全:本机 grep -P 会报 "supports only unibyte and UTF-8 locales",故【绝不
#   使用 grep -P】,一律用 grep -oE / grep -F / [[:space:]];以 '-' 开头的模式用 -e 显式
#   标注。所有提取管道以 `| tr -d '\r'` 收尾兼容 CRLF,并以 `|| true` 兜底防 pipefail 误杀。
#   markdown 反引号/`>` 比较符/空格等围绕 token 的排版一律无关:`grep -oE 'job:[A-Za-z0-9_:]+'`
#   只抠出裸 token 本身。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

OBS_DIR="deploy/observability"
RUNBOOK="$OBS_DIR/RUNBOOK.md"

echo "runbook-reference-lint: checking RUNBOOK->recording-rule references in $OBS_DIR/"

rc=0

# 计数辅助:对"排序去重后的集合字符串"数行数(空集合记 0)。printf %s 后接 grep -c 会
# 因空串多算一行,故先判空;grep -c 命中 0 时退出 1,用 || true 吞掉以免 set -e 误伤。
count_lines() {
  if [[ -z "$1" ]]; then echo 0; else printf '%s\n' "$1" | grep -c . || true; fi
}

# -----------------------------------------------------------------------------
# 收集 *.rules.yml(用于求录制规则定义集合)。缺文件不崩:视作"零定义"。
# -----------------------------------------------------------------------------
shopt -s nullglob
rules_files=( "$OBS_DIR"/*.rules.yml )
shopt -u nullglob

# -----------------------------------------------------------------------------
# 无 RUNBOOK.md → 无可校验(绿)。这一分支覆盖"两者皆缺"的 vacuous PASS 情形。
# -----------------------------------------------------------------------------
if [[ ! -f "$RUNBOOK" ]]; then
  echo "  (no RUNBOOK.md present at $RUNBOOK — nothing to validate)"
  echo "runbook-reference-lint: PASS"
  exit 0
fi

# -----------------------------------------------------------------------------
# 解析器 / parsers —— 全部即时解析,绝不硬编码规则名。
# -----------------------------------------------------------------------------

# 录制规则定义名(job:-前缀):形如 `- record: job:w2cpay_http_requests:rate5m`。
# 模式以 '-' 开头 → 用 -e;-h 抑制多文件的文件名前缀;剥掉 `- record:` 前缀后即为
# 完整的冒号分段名。无任何 *.rules.yml → 空集合(每个 RUNBOOK 引用都会悬空)。
rec_defs=""
if [[ ${#rules_files[@]} -gt 0 ]]; then
  rec_defs="$( { grep -hoE -e '- record:[[:space:]]*job:[A-Za-z0-9_:]+' "${rules_files[@]}" 2>/dev/null \
                  | sed -E 's/^- record:[[:space:]]*//' | tr -d '\r'; } || true )"
fi

# RUNBOOK 中的录制规则引用 token(job:x:y)。标签选择器 `job=`(等号)、原始指标名
# (不以 job: 开头)均天然不匹配;markdown 反引号/`>`/空格等排版无关,只抠裸 token。
runbook_refs="$( { grep -hoE 'job:[A-Za-z0-9_:]+' "$RUNBOOK" 2>/dev/null | tr -d '\r'; } || true )"

# 归集成排序去重的集合(供 comm 求差集)。
rec_def_set="$(     printf '%s\n' "$rec_defs"     | grep -v '^$' | sort -u || true )"
runbook_ref_set="$( printf '%s\n' "$runbook_refs" | grep -v '^$' | sort -u || true )"

n_rec="$(count_lines "$rec_def_set")"
n_ref="$(count_lines "$runbook_ref_set")"

# -----------------------------------------------------------------------------
# RUNBOOK 零 job: 引用 → 合法(手册可以不引述任何录制规则)→ 绿。
#   注意:此处【刻意不】把"零 token"当作解析器坏了处理 —— 与录制规则定义(有 record
#   行却解析出 0 个名 = 判空洞失败)不同,RUNBOOK 本就可能一条录制规则都不引述。
# -----------------------------------------------------------------------------
if [[ "$n_ref" -eq 0 ]]; then
  echo "  (RUNBOOK.md present but cites zero 'job:' recording-rule tokens — nothing to check; a RUNBOOK need not quote recording rules)"
  echo "runbook-reference-lint: PASS"
  exit 0
fi

if [[ ${#rules_files[@]} -eq 0 || "$n_rec" -eq 0 ]]; then
  echo "  NOTE RUNBOOK cites $n_ref recording-rule token(s) but no '- record:' definitions exist in $OBS_DIR/*.rules.yml — every reference is dangling"
fi

# -----------------------------------------------------------------------------
# RB1 — RUNBOOK 引用的每个录制规则都存在(runbook-refs ⊆ rec-defs)。
#        违规 = 被 RUNBOOK 引述、却不在定义集合中的名字(悬空引用)。
# -----------------------------------------------------------------------------
echo "-- RB1: every RUNBOOK->recording-rule reference resolves (no dangling reference) --"
rb1_bad="$(comm -23 <(printf '%s\n' "$runbook_ref_set" | grep -v '^$' || true) \
                    <(printf '%s\n' "$rec_def_set"     | grep -v '^$' || true))"
if [[ -n "$rb1_bad" ]]; then
  while IFS= read -r t; do
    [[ -n "$t" ]] && echo "  FAIL RB1 RUNBOOK.md references undefined recording rule '$t' (dangling — the runbook cites a rule that no *.rules.yml defines; misleads on-call during an incident)"
  done <<< "$rb1_bad"
  rc=1
else
  echo "  PASS RB1 all $n_ref RUNBOOK->record reference(s) resolve to a defined recording rule"
fi

if [[ $rc -eq 0 ]]; then
  echo "runbook-reference-lint: PASS"
else
  echo "runbook-reference-lint: FAIL" >&2
fi
exit $rc
