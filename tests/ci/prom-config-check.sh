#!/usr/bin/env bash
# =============================================================================
# tests/ci/prom-config-check.sh — validate the example Prometheus config
# =============================================================================
# 为什么存在 / why
#   deploy/observability/prometheus.yml 是把两份规则文件(录制 + 告警)与
#   Alertmanager 路由【串起来】的示例 Prometheus 配置。它的价值在于让 owner 有一份
#   自洽、可照抄的骨架;但骨架里 rule_files 引用错、抓取任务字段拼错等问题,只有
#   Prometheus 加载配置时才暴露。本脚本用 `promtool check config` 在 CI 里静态校验它
#   —— 这不仅检查配置语法,还会【递归加载并校验它引用的每一个 rule_files】(check
#   config 会打印找到的规则文件数),把这类接线错误左移。
#
#   两段职责(务必分清,曾经此注释过度声称由 promtool 覆盖 J1,实则不然,已更正):
#     J1(纯 bash,恒跑)——job 标签接线一致性。告警/规则/仪表盘里的【精确】job="X"
#       选择子,X 必须是本 prometheus.yml 声明的某个 scrape job_name。`promtool check
#       config` 只验配置结构 + 递归规则【语法】,【绝不】把告警 PromQL 里 job="..." 的
#       值与 scrape job_name 做跨文件数据关联(那是运行时数据面的事,静态阶段看不出)。
#       故若 job_name 拼错 / 告警里的 up{job=...} 写错,promtool 依旧 PASS,但 up{job=}
#       的 TargetDown 死人开关及一切 job-scoped 告警会【静默匹配零序列、永不触发】——
#       与悬空指标名(metric-source-of-truth-lint)同类、最隐蔽的观测假绿。prometheus.yml
#       顶部亦白纸黑字要求 job_name 必须等于告警里 up{job="w2cpay-api"};本 J1 是其唯一
#       强制门。恒跑=不被下方 promtool/docker 缺失的 SKIP 路径吞掉(纯 bash 无外部依赖)。
#     J2(promtool check config)——配置结构 + rule_files 递归语法,见下(需 promtool/docker)。
#
#   与 tests/ci/promtool-check.sh / amtool-check.sh 同风格:本机通常无原生 promtool,
#   故回退到 pinned prom/prometheus 镜像(与 run.sh 用 pinned 容器一致)。
#
# rule_files 路径解析(已用 v2.54.1 实测):`promtool check config` 把 rule_files 按
#   【配置文件所在目录】解析。为对新旧版本都稳妥,容器以【工作目录 = 配置文件所在目录
#   (deploy/observability)】运行,配 prometheus.yml 内的【裸文件名】—— 无论解析基准
#   是配置目录还是 CWD,两份规则文件都能被定位并一并校验。
#
# 用法 / usage
#   tests/ci/prom-config-check.sh
#
# 环境变量 / env
#   W2CPAY_PROMTOOL_IMAGE   校验用镜像,默认 prom/prometheus:v2.54.1
#
# 退出码:J1 job 标签接线不一致 / J1 反真空(缺源文件、零 job_name、零 job 引用)→ 5。
#   配置(含其引用的规则文件)不合法 → 非零(红,promtool 原样退码)。无 promtool 且无
#   docker →【CI 内(CI 环境变量已置)fail-closed=FAIL(4),本地 SKIP(0)】,诚实告知——
#   CI 里静默跳过=假绿,绝不允许。缺 prometheus.yml → nothing to check(0)。
#   注:J1 纯 bash 恒跑,在 promtool 段之前,故【本地无 docker 也照跑 J1】,仅 J2 会 SKIP。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

OBS_DIR="deploy/observability"
CONFIG="$OBS_DIR/prometheus.yml"
IMAGE="${W2CPAY_PROMTOOL_IMAGE:-prom/prometheus:v2.54.1}"

if [[ ! -f "$CONFIG" ]]; then
  echo "prom-config-check: no $CONFIG — nothing to check"
  exit 0
fi

echo "prom-config-check: checking $CONFIG (rule_files resolve under $OBS_DIR/)"

# =============================================================================
# J1(纯 bash,恒跑,在 promtool/docker 段之前 —— 本地无 docker 也照跑,绝不被 SKIP 吞)
#   每个在 录制规则 / 告警 / 仪表盘 里出现的【精确】job="X" 选择子,X 必须是本
#   prometheus.yml 声明的某个 scrape job_name。否则运行时静默匹配零序列、对应告警
#   (尤其 up{job=} 的 TargetDown 死人开关)永不触发。仅认操作符 `=` 的精确匹配:
#   =~ 正则 / != 反选 / Grafana 模板 $var 因 grep 模式要求 `=` 后紧跟可选空格再 `"`
#   而天然排除。反假绿:缺任一源文件 / 零 job_name / 零 job 引用 → 大声 FAIL(5)。
# =============================================================================
REC="$OBS_DIR/w2cpay-recording.rules.yml"
ALERTS="$OBS_DIR/w2cpay-alerts.rules.yml"
DASH="$OBS_DIR/grafana-dashboard.json"
for f in "$REC" "$ALERTS" "$DASH"; do
  if [[ ! -f "$f" ]]; then
    echo "  FAIL J1 required source file missing: $f (cannot verify job-label wiring — refusing to pass vacuously)" >&2
    exit 5
  fi
done

# 声明侧:prometheus.yml 的 scrape job_name(剥注释,含引号/裸两式)。
job_names="$( { sed -E 's/(^|[[:space:]])#.*$//' "$CONFIG" \
                | grep -oE 'job_name:[[:space:]]*("[^"]+"|[A-Za-z0-9_.:-]+)' \
                | sed -E 's/job_name:[[:space:]]*//; s/^"//; s/"$//'; } \
              | tr -d '\r' | sort -u | grep . || true )"
n_jn="$( { [[ -z "$job_names" ]] && echo 0 || printf '%s\n' "$job_names" | grep -c .; } || true )"
if [[ "${n_jn:-0}" -eq 0 ]]; then
  echo "  FAIL J1 no scrape job_name declared in $CONFIG (broken scrape config? refusing to pass vacuously)" >&2
  exit 5
fi

# 引用侧:rec+alerts 剥注释 + dashboard 原样,取精确 job="X" 的值(排除模板 $var)。
job_refs="$( { { sed -E 's/(^|[[:space:]])#.*$//' "$REC" "$ALERTS"; tr -d '\r' < "$DASH"; } \
              | grep -oE 'job[[:space:]]*=[[:space:]]*"[^"]*"' \
              | sed -E 's/job[[:space:]]*=[[:space:]]*"//; s/"$//' \
              | grep -v '\$'; } | tr -d '\r' | sort -u | grep . || true )"
n_jr="$( { [[ -z "$job_refs" ]] && echo 0 || printf '%s\n' "$job_refs" | grep -c .; } || true )"
if [[ "${n_jr:-0}" -eq 0 ]]; then
  echo "  FAIL J1 found 0 exact job=\"...\" selector across rules/alerts/dashboard" >&2
  echo "       (extraction broke, or alerts no longer scope by job — prometheus.yml top requires up{job=} parity; refusing to pass vacuously)" >&2
  exit 5
fi

echo "-- J1: every exact job=\"...\" selector ($n_jr distinct) is a scraped job_name ($n_jn declared) --"
j1_bad=0
while IFS= read -r r; do
  [[ -z "$r" ]] && continue
  if printf '%s\n' "$job_names" | grep -qxF "$r"; then
    :
  else
    echo "  FAIL J1 job=\"$r\" is referenced in rules/alerts/dashboard but is NOT a scrape job_name in $CONFIG" >&2
    echo "         where:" >&2
    grep -rnE "job[[:space:]]*=[[:space:]]*\"${r}\"" "$REC" "$ALERTS" "$DASH" 2>/dev/null \
      | sed 's/^/           /' | head -n 6 >&2 || true
    j1_bad=$((j1_bad + 1))
  fi
done <<< "$job_refs"
if [[ $j1_bad -gt 0 ]]; then
  echo "  FAIL J1 $j1_bad dangling job-label reference(s) — up{job=} / job-scoped alerts would silently match zero series" >&2
  exit 5
fi
echo "  PASS J1 all $n_jr referenced job label(s) are scraped by $CONFIG (no dangling job selector)"

host_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -am "$1"; else printf '%s\n' "$1"; fi
}

# Fast path: a native promtool (e.g. a CI runner that installed it). cd into the
# config's directory so bare rule_file names resolve, then use the bare config name.
if command -v promtool >/dev/null 2>&1; then
  ( cd "$OBS_DIR" && promtool check config prometheus.yml )
  echo "prom-config-check: check config PASS (native promtool)"
  exit 0
fi

# Fallback: pinned Prometheus image. The host (Windows/Git Bash) has no native
# promtool; mirror promtool-check.sh's containerized pattern. -w sets the working
# dir to the mounted config directory so the bare rule_file names resolve.
if ! command -v docker >/dev/null 2>&1; then
  # CI 上下文 fail-closed:GitHub Actions 等 CI 恒设 CI=<非空>。在 CI 里既无原生 promtool
  # 又无 docker,则示例配置(及其递归引用的规则文件)【根本没被校验】,静默 SKIP=假绿。
  # 故 CI 内二者皆缺 → 大声 FAIL;本地开发(CI 未设)保留诚实 SKIP。
  if [[ -n "${CI:-}" ]]; then
    echo "prom-config-check: FAIL — in CI (CI=$CI) but neither promtool nor docker is available;" >&2
    echo "  the Prometheus config was NOT validated and this MUST NOT be skipped silently. Provide" >&2
    echo "  docker or install promtool on the runner (see .github/workflows/ci.yml 'rules' job)." >&2
    exit 4
  fi
  echo "prom-config-check: SKIP — neither promtool nor docker available (local dev; set CI=1 to enforce)" >&2
  exit 0
fi

MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' \
docker run --rm --label 'w2cpay.test=true' \
  --entrypoint promtool \
  -v "$(host_path "$ROOT"):/src" \
  -w "/src/$OBS_DIR" \
  "$IMAGE" check config prometheus.yml

echo "prom-config-check: check config PASS (containerized $IMAGE)"
