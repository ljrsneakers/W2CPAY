#!/usr/bin/env bash
# =============================================================================
# tests/ci/observability-orphan-rulefile-lint.sh — Prometheus 孤儿规则文件 / lint
# =============================================================================
# 为什么存在 / why
#   deploy/observability/ 下每个 `*.rules.yml`(recording + alerts)只有被
#   prometheus.yml 的 `rule_files:` 列表【引用】,Prometheus 才会加载并求值其中的
#   recording rule / alert。一个躺在磁盘上却未被 rule_files 列出的规则文件 = 孤儿:
#   它语法可能完全正确、有单测、被 dashboard 引用,但 Prometheus 从不加载它 → 其
#   recording 序列永不产生、其 alert 永不触发,且【无任何报错】—— 最隐蔽的静默失效。
#   今日:磁盘 2 个(w2cpay-recording.rules.yml / w2cpay-alerts.rules.yml),
#   rule_files 恰引用这 2 个 → 0 孤儿。
#
#   现状缺口(本门补齐)—— 只有【前向】被覆盖,【反向】无门:
#     · prom-config-check.sh / promtool-check.sh —— `promtool check config` 只【前向】
#       加载校验 rule_files 里【已列出】的条目;它对一个【没被列出】的磁盘文件一无所知
#       (config 只认它引用的东西)。promtool-check 又只 glob 磁盘文件查语法/跑测,从不读
#       prometheus.yml → 无法得知某语法正确的磁盘文件是否真被 config 加载。
#     · recording-rule-integrity-lint.sh —— 只查规则【内部】依赖(record 被 dashboard/alert
#       消费、alert→record 依赖可解),从不打开 prometheus.yml。
#     · rule-test-coverage-lint.sh —— 只查每条规则有单测,从不读 prometheus.yml。
#   即 "磁盘有 *.rules.yml 但 prometheus.yml 未引用它"(拆分/重命名/新增 alerts 文件而漏更
#   rule_files)今日【零门覆盖】。本门做反向闭合,与仓内既有反向闭合门(nginx↔compose /
#   metric-source-of-truth 等)同族。
#
#   不变量 O-ORPHAN:每个 deploy/observability/*.rules.yml 的文件名,都被 prometheus.yml
#     `rule_files:` 的某条目匹配(字面 basename 相等,或该条目是 glob 且 glob 命中)。
#     反空洞:磁盘 0 个 *.rules.yml → 大声 FAIL(dir 移动/detector 崩)。
#
#   刻意【只做反向】:前向(rule_files 条目须存在)由 promtool check config 覆盖,不重复。
#   本门不校验规则内容、不跑 promtool、不碰 55-57 / schema54,与发布路径决策零纠缠。
#
# 用法 / usage
#   tests/ci/observability-orphan-rulefile-lint.sh
#
# 退出码:任一磁盘规则文件是孤儿(未被 rule_files 引用)→ 非零(红);全被引用 → 0(绿)。
#
# 实现约束:纯 bash + awk,无需 docker/promtool,永远真跑。locale 安全(只用 grep -E/-F,
#   绝不 grep -P);tr -d '\r' 兼容 CRLF。rule_files 支持块式(`- name`)与行内(`[a, b]`),
#   条目一律取 basename 比对(prometheus.yml 里 rule_files 相对 config 目录解析)。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

OBS="deploy/observability"
PROM="$OBS/prometheus.yml"
echo "observability-orphan-rulefile-lint: checking O-ORPHAN (every $OBS/*.rules.yml is referenced by $PROM rule_files:)"

rc=0

if [[ ! -s "$PROM" ]]; then
  echo "  FAIL required file missing/empty: $PROM (refusing to pass vacuously)" >&2
  echo "observability-orphan-rulefile-lint: FAIL" >&2; exit 1
fi

# ---- 磁盘规则文件(basename)----
mapfile -t disk < <(find "$OBS" -maxdepth 1 -type f -name '*.rules.yml' 2>/dev/null | LC_ALL=C sort)
ndisk=${#disk[@]}
if [[ $ndisk -eq 0 ]]; then
  echo "  FAIL found 0 *.rules.yml under $OBS/ (dir moved / detector broke — refusing to pass vacuously)" >&2
  echo "observability-orphan-rulefile-lint: FAIL" >&2; exit 1
fi
echo "  discovered $ndisk rule file(s) on disk under $OBS/"

# ---- prometheus.yml rule_files 条目(块式 + 行内),取 basename ----
mapfile -t entries < <(tr -d '\r' < "$PROM" | awk '
  function ind(s,   i,n){ n=0; for(i=1;i<=length(s);i++){ if(substr(s,i,1)==" ") n++; else break } return n }
  {
    line=$0; n=ind(line); t=line; sub(/^[[:space:]]+/,"",t); sub(/[[:space:]]+$/,"",t)
    if (t=="" || t ~ /^#/) next
    if (n==0) {
      if (t ~ /^rule_files:/) {
        inrf=1
        rest=t; sub(/^rule_files:[[:space:]]*/,"",rest)
        if (rest ~ /^\[/) {                 # 行内列表
          g=rest; gsub(/[][]/,"",g); m=split(g,a,",")
          for(i=1;i<=m;i++){ x=a[i]; gsub(/^[[:space:]]+|[[:space:]]+$/,"",x); gsub(/^["'\'']|["'\'']$/,"",x); if(x!="") print x }
          inrf=0
        }
        next
      } else { inrf=0; next }
    }
    if (inrf==1) {
      if (t ~ /^-[[:space:]]*/) {           # 块式条目
        x=t; sub(/^-[[:space:]]*/,"",x); sub(/[[:space:]]+#.*$/,"",x); gsub(/^["'\'']|["'\'']$/,"",x)
        if (x!="") print x
      }
      # 其它 0<indent 行(注释已滤)不属条目;遇 0 缩进键会在上支 inrf=0
    }
  }
' || true)
nent=${#entries[@]}
echo "  parsed $nent rule_files entry(ies) from $PROM"

# 取 basename 集合(可能含 glob)
decl_bn=()
for e in "${entries[@]:-}"; do
  [[ -z "$e" ]] && continue
  decl_bn+=("$(basename -- "$e")")
done

# ---- O-ORPHAN:每个磁盘文件被某条目(字面或 glob)覆盖 ----
echo "-- O-ORPHAN: every on-disk *.rules.yml is listed in rule_files --"
orphan=0
for f in "${disk[@]}"; do
  b="$(basename -- "$f")"
  hit=0
  for p in "${decl_bn[@]:-}"; do
    [[ -z "$p" ]] && continue
    # shellcheck disable=SC2053  (glob-aware match: literal entries match exactly; glob entries glob)
    if [[ "$b" == $p ]]; then hit=1; break; fi
  done
  if [[ $hit -eq 1 ]]; then
    echo "  ok   $b (referenced by rule_files)"
  else
    echo "  FAIL orphan: $OBS/$b exists on disk but is NOT listed in $PROM rule_files: — its rules/alerts will silently never load" >&2
    orphan=$((orphan+1)); rc=1
  fi
done

[[ $orphan -eq 0 ]] && echo "  PASS all $ndisk on-disk rule file(s) are referenced by rule_files"

if [[ $rc -eq 0 ]]; then echo "observability-orphan-rulefile-lint: PASS"; else echo "observability-orphan-rulefile-lint: FAIL" >&2; fi
exit $rc
