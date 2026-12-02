#!/usr/bin/env bash
# =============================================================================
# tests/ci/ci-wiring-lint.sh — CI 接线一致性(守卫门禁的门禁)/ lint
# =============================================================================
# 为什么存在 / why
#   本仓的每一道 CI 门禁都是一个 tests/ci/*.sh 脚本,而这些脚本本身【只有被
#   接线进 CI 编排器才会真跑】。当前的接线冗余地存在于两处、二者必须同步:
#     (1) tests/ci/run.sh —— 本地一次性 golang 容器的回归编排(gate 在 job_validate
#         里以 `bash tests/ci/<x>.sh` 调用;唯 govet-check.sh 例外,它嵌在 build 层
#         go_container 的单引号命令串中 `bash tests/ci/govet-check.sh`)。
#     (2) .github/workflows/ci.yml —— GitHub 托管 ubuntu runner 上的等价四/五层。
#
#   于是有一整类【最隐蔽】的漂移无人能发现 —— 门禁本身的接线漂移:
#
#     W1(无未接线门禁 / no unwired gate)
#       有人新增了一道 tests/ci/<新门>.sh,却忘了把它接进 run.sh 或 ci.yml(或两者)。
#       该门禁于是【永远不跑】:CI 全绿,而它本应守护的那类回归毫无声息地溜过去。
#       这正是"假绿"最阴险的一种:门写了、评审过了、却从未被执行。
#
#     W2(无悬空门禁引用 / no reference to a nonexistent gate)
#       有人删除/重命名了一道门禁脚本,却忘了同步 run.sh / ci.yml 里对它的调用。
#       run.sh 里 `bash tests/ci/<已删>.sh` 会在运行期以 "No such file" 报错(尚算
#       有声),但 ci.yml 里的同类悬空引用极易被漏改,且"引用了一个不存在的门"本身
#       就是接线账本与现实脱节的确凿信号,应在静态期即被抓出。
#
#   本门只做纯文本解析、即时得出结论(绝不硬编码任何门禁脚本名),这样未来增删改
#   门禁时,本门会跟着 tests/ci/ 与两份编排文件一起演进 —— 它的价值正是发现
#   "加了门却没接线""删了门却没撤线"这两类没同步改。
#
#   自包含(刻意):本脚本自己也是一道 tests/ci/*.sh 门禁,因而【同样受 W1 约束】——
#   它必须被接进 run.sh 与 ci.yml 两处。我们不为自己开白名单:若本门尚未被接线,
#   本门会如实报出自身的 W1 FAIL。这正是"守卫门禁的门禁"应有的诚实。
#
# 两条不变量 / the two invariants
#   W1  对 tests/ci/*.sh 中【除 run.sh 之外】的每一个门禁文件 <x>.sh,必须【同时】以
#       【真实调用形式】`bash tests/ci/<x>.sh` 出现在 tests/ci/run.sh 与
#       .github/workflows/ci.yml 两份文件中。缺任一侧 → W1 FAIL,并打印是哪个文件、缺在
#       哪一侧(run.sh / ci.yml / 两者)。★run.sh 自身被排除在门禁集合之外:它是【调用】
#       门禁的编排器,不是门禁,自然无需调用自己。★
#       ——为何要"调用形式"而非仅"字面 token 出现":一道门若只在【注释 / SKIP 文案 / echo
#       字符串】里被提及路径、却没有真正 `bash` 调用,它【永远不跑】,但"token 出现在文本中"
#       仍成立 → 假绿。故 W1 只认 `bash tests/ci/<x>.sh` 调用(前缀 `bash ` + 空白),
#       注释/echo 里的裸路径提及【不计入接线】。本仓库全部门禁均以此形式调用(run.sh 的
#       job_* 各层与 go_container 单引号命令串、ci.yml 的 `run: bash tests/ci/<x>.sh` 步),
#       故真库全绿;删掉某门的真实调用而仅留注释/echo 提及,W1 会如实抓出。
#   W2  对 run.sh 或 ci.yml 中出现的每一个 `tests/ci/<something>.sh` token,该路径必须
#       对应 tests/ci/ 下一个【真实存在】的文件。悬空引用(脚本已删/改名而编排仍在
#       调用它)→ W2 FAIL,并打印该悬空 token 及是哪份文件在引用它。
#       (注:`tests/ci/run.sh` 会作为 token 出现在两份文件的注释里,但它真实存在,
#        故 W2 天然放行;它只是不进 W1 的门禁集合。)
#
# 用法 / usage
#   tests/ci/ci-wiring-lint.sh
#
# 退出码:发现未接线门禁(W1)或悬空引用(W2)→ 非零(红);全部干净 → 0(绿)。
#   缺文件的处理:
#     - tests/ci/run.sh 或 .github/workflows/ci.yml 缺失 → 视作"该编排文件零引用"
#       (不因缺文件崩溃);这会让 W1 对全部门禁大声失败,属可接受的响亮失败。
#   拒绝空洞通过:若门禁集合(tests/ci/*.sh 减去 run.sh)为空、或在文件明明存在时
#   却解析出 0 个门禁文件(glob 坏了)→ 打印告警并 exit 1,绝不静默绿。
#
# 实现约束 / constraints(与仓内其它 lint 同风格)
#   纯 bash + coreutils(grep/sed/sort/comm/basename),无需 docker/promtool,永远真跑
#   (纯文本解析)。locale 安全:本机 grep -P 会报 "supports only unibyte and UTF-8
#   locales",故【绝不使用 grep -P】,一律用 grep -oE / grep -F / [[:space:]];以 '-'
#   开头的模式用 -e 显式标注。所有提取管道以 `| tr -d '\r'` 收尾兼容 CRLF,并以
#   `|| true` 兜底防 pipefail 误杀。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CI_DIR="tests/ci"
RUNSH="$CI_DIR/run.sh"
CIYML=".github/workflows/ci.yml"

echo "ci-wiring-lint: checking CI gate wiring drift across $RUNSH + $CIYML"

rc=0

# 计数辅助:对"排序去重后的集合字符串"数行数(空集合记 0)。printf %s 后接 grep -c 会
# 因空串多算一行,故先判空;grep -c 命中 0 时退出 1,用 || true 吞掉以免 set -e 误伤。
count_lines() {
  if [[ -z "$1" ]]; then echo 0; else printf '%s\n' "$1" | grep -c . || true; fi
}

# extract_refs <file> —— 打印该文件中所有 `tests/ci/<name>.sh` token(排序去重)。
# 缺文件 → 空集合(不崩)。基名字符集刻意收窄为 [A-Za-z0-9_.-],既覆盖现有命名
# (govet-check / recording-rule-integrity-lint / ci-wiring-lint 等),又不吞掉周边
# 空白/引号;ERE 会回溯以令末尾 `\.sh` 落在真正的 `.sh` 后缀上。
extract_refs() {
  local f="$1"
  if [[ -f "$f" ]]; then
    { grep -hoE 'tests/ci/[A-Za-z0-9_.-]+\.sh' "$f" 2>/dev/null \
        | tr -d '\r' | grep -v '^$' | sort -u; } || true
  fi
}

# extract_invocations <file> —— 打印该文件中所有【真实调用形式】`bash tests/ci/<name>.sh`
# 的门禁 token(去掉 `bash ` 前缀后取 `tests/ci/<name>.sh`,排序去重)。仅用于 W1"该门是否
# 真的会被执行"的判定。与 extract_refs 的区别:extract_refs 抓【任何】文本里出现的路径
# (含注释/echo),供 W2 查悬空;extract_invocations 只认带 `bash ` 前缀的调用,故注释/
# SKIP 文案/echo 里裸提及的路径【不算接线】—— 这正是 W1 要防的假绿(门写进文案却没跑)。
extract_invocations() {
  local f="$1"
  if [[ -f "$f" ]]; then
    { grep -hoE 'bash[[:space:]]+tests/ci/[A-Za-z0-9_.-]+\.sh' "$f" 2>/dev/null \
        | sed -E 's/^bash[[:space:]]+//' | tr -d '\r' | grep -v '^$' | sort -u; } || true
  fi
}

# -----------------------------------------------------------------------------
# 收集门禁文件集合 = tests/ci/*.sh 减去编排器 run.sh 自身。
# -----------------------------------------------------------------------------
shopt -s nullglob
all_sh=( "$CI_DIR"/*.sh )
shopt -u nullglob

gate_files=()
for f in "${all_sh[@]}"; do
  [[ "$(basename -- "$f")" == "run.sh" ]] && continue
  gate_files+=( "$f" )
done

# 拒绝空洞通过:门禁集合为空(仓里除 run.sh 外无任何 *.sh,或 glob 坏了)→ 大声失败。
if [[ ${#gate_files[@]} -eq 0 ]]; then
  echo "  WARN found ${#all_sh[@]} $CI_DIR/*.sh file(s) but 0 gate file(s) after excluding run.sh" >&2
  echo "       — nothing to validate; glob broken or gates absent (refusing to pass vacuously)" >&2
  echo "ci-wiring-lint: FAIL" >&2
  exit 1
fi

# -----------------------------------------------------------------------------
# 采集两份编排文件里的 `tests/ci/*.sh` 引用集合。缺文件 → 空集合(W1 会因此大声失败)。
# -----------------------------------------------------------------------------
[[ -f "$RUNSH" ]] || echo "  NOTE $RUNSH is missing — treated as zero references (W1 will fail loudly)"
[[ -f "$CIYML" ]] || echo "  NOTE $CIYML is missing — treated as zero references (W1 will fail loudly)"

run_refs="$(extract_refs "$RUNSH")"          # 任何文本提及(供 W2 查悬空)
ci_refs="$(extract_refs "$CIYML")"
run_invokes="$(extract_invocations "$RUNSH")" # 仅 `bash tests/ci/x.sh` 真实调用(供 W1)
ci_invokes="$(extract_invocations "$CIYML")"

n_gate="${#gate_files[@]}"
all_refs="$(printf '%s\n%s\n' "$run_refs" "$ci_refs" | grep -v '^$' | sort -u || true)"
n_refs="$(count_lines "$all_refs")"

# in_set <set-string> <token> —— token 是否作为整行出现在集合中(定长匹配)。
in_set() { printf '%s\n' "$1" | grep -qxF -- "$2"; }

# -----------------------------------------------------------------------------
# W1 — 每个门禁(除 run.sh)都被 run.sh 与 ci.yml 两处接线。
#      违规 = 缺在任一侧的门禁,打印缺在哪一侧。
# -----------------------------------------------------------------------------
echo "-- W1: every $CI_DIR/*.sh gate (except run.sh) is INVOKED (bash tests/ci/x.sh) in BOTH run.sh and ci.yml --"
w1_bad=0
for f in "${gate_files[@]}"; do
  base="$(basename -- "$f")"
  token="$CI_DIR/$base"
  in_run=no; in_ci=no
  in_set "$run_invokes" "$token" && in_run=yes || true
  in_set "$ci_invokes"  "$token" && in_ci=yes  || true
  if [[ "$in_run" == yes && "$in_ci" == yes ]]; then
    continue
  fi
  missing=""
  [[ "$in_run" == no ]] && missing="run.sh"
  [[ "$in_ci"  == no ]] && missing="${missing:+$missing, }ci.yml"
  echo "  FAIL W1 gate '$token' is NOT invoked (bash $token) in: $missing (a gate not invoked never runs; a mere comment/echo mention does not count)"
  w1_bad=$((w1_bad + 1))
  rc=1
done
if [[ $w1_bad -eq 0 ]]; then
  echo "  PASS W1 all $n_gate gate(s) are invoked in both run.sh and ci.yml"
fi

# -----------------------------------------------------------------------------
# W2 — 每个被 run.sh/ci.yml 引用的 tests/ci/*.sh token 都对应真实存在的文件。
#      违规 = 引用了不存在文件的悬空 token,打印是哪份文件在引用。
# -----------------------------------------------------------------------------
echo "-- W2: every $CI_DIR/*.sh reference in run.sh/ci.yml resolves to an existing file --"
w2_bad=0
if [[ -n "$all_refs" ]]; then
  while IFS= read -r token; do
    [[ -z "$token" ]] && continue
    [[ -f "$token" ]] && continue
    where=""
    in_set "$run_refs" "$token" && where="run.sh" || true
    in_set "$ci_refs"  "$token" && where="${where:+$where, }ci.yml" || true
    echo "  FAIL W2 reference '$token' (in $where) has no matching file under $CI_DIR/ (dangling — script deleted/renamed but harness still calls it)"
    w2_bad=$((w2_bad + 1))
    rc=1
  done <<< "$all_refs"
fi
if [[ $w2_bad -eq 0 ]]; then
  echo "  PASS W2 all $n_refs referenced $CI_DIR/*.sh token(s) resolve to an existing file"
fi

if [[ $rc -eq 0 ]]; then
  echo "ci-wiring-lint: PASS"
else
  echo "ci-wiring-lint: FAIL" >&2
fi
exit $rc
