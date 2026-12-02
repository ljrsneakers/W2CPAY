#!/usr/bin/env bash
# =============================================================================
# tests/ci/ci-consistency-lint.sh — run.sh ↔ ci.yml ↔ go.mod 值一致性 lint
#                                    (守卫编排层【值漂移】,补 ci-wiring-lint 之外一层)
# =============================================================================
# 为什么存在 / why
#   ci-wiring-lint 保证每道门禁的【名字】被双接线进 run.sh 与 ci.yml;但 run.sh 与
#   ci.yml(及众多 test-infra 脚本)是同一批 job 的【手工编码】。凡被字面写在多处
#   的【值】都能静默漂移 —— 一处改了、别处没跟上,而没有任何检查发现二者不再相等。
#   CI/本地于是可能对着与 go.mod 声明【不同】的工具链、或与本地门声称【不同】的包集
#   构建,却全绿。这是编排层最隐蔽的一类"假绿"。本门校验这些重复值保持锁步。
#
#   权威源 / source of truth:go.mod 的 `toolchain goX.Y.Z` 行(精确工具链;
#   【非】`go X.Y.Z` 语言下限行 —— 二者刻意可不同,下限只是模块可编译的最低版本)。
#
#   C1  — ci.yml `GO_VERSION: "X.Y.Z"` 必须 == go.mod toolchain 核心。
#   C1b — 全仓每一处 `golang:X.Y.Z` 镜像默认 tag 的【核心 X.Y.Z】(忽略 -bookworm /
#         -alpine 等变体后缀)必须 == go.mod toolchain 核心。动态全仓发现,【不硬编码
#         文件名】—— 否则新增一条 Go 测试 lane 却漏检就成了本门自己的盲点。
#         覆盖 run.sh / pg-migration-runner.sh / floor-operator-integration.sh /
#         tests/docker/go-unit.sh / docker-compose.yml / Dockerfile / tests/deploy/* 等。
#   C2  — unit 层 PG-排除包正则两方相等:
#           run.sh `PG_EXCLUDE_REGEX='<re>'`  ==  ci.yml unit job `grep -vE '<re>'`
#         漂移 → CI 的 unit 测试包集与本地门声称的不同(测了/漏测不同的包)。
#   C3  — unit 层 go test 超时两方相等:
#           run.sh job_unit `go test $pkgs ... -timeout=Xs`  ==  ci.yml unit job 同项
#         漂移 → 重包(assemblyv2 ~129s)在一条 lane 绿、另一条超时红 = lane 相关抖动。
#         (刻意只比这【镜像的同一次 unit 调用】;pg-migration 的 600s / floor 的 300s
#          是各自独立测试的预算,不并入。)
#   C4  — 全仓每一处 `nginxinc/nginx-unprivileged:<tag>` 字面量的【完整 tag】必须彼此相等
#         (distinct == 1)。此镜像同时是 web 前端镜像(Dockerfile.web)与边缘反代镜像
#         (deploy/nginx/Dockerfile)的基 —— 二者必须是同一版本 nginx;该版本又被回响在
#         .env.example 的 W2CPAY_NGINX_UNPRIVILEGED_IMAGE 默认值、docker-compose.yml 三处
#         build-arg 默认、两个 Dockerfile 的 ARG 默认 —— 共六向。任一处 bump 而别处没跟 →
#         生产里跑两个不同版本的 nginx,却全绿。与 C1b(golang tag 锁步)同属【值漂移】类,
#         但【无单一权威源】,判据是"所有出现处互等";动态全仓发现,【不硬编码文件名】。
#
# 反假绿(本门自身遵循"假绿/空洞通过"审计教训)
#   每一处抽取【必须非空】;任一源抽取为空(格式漂移致模式不命中)→ 大声 FAIL,
#   绝不落入"两个空字符串相等 → 真空通过";C1b 找到 0 个 golang: tag、或 C4 找到 0 处
#   nginx-unprivileged tag → FAIL(sweep 真空 / grep broken,拒绝真空通过)。
#   缺任一源文件 → FAIL。纯 bash + coreutils,无 docker/promtool,永远真跑。
#
# 用法 / usage
#   tests/ci/ci-consistency-lint.sh
# 退出码:任一不变量违规(不一致或抽取真空)→ 非零(红);全部锁步 → 0(绿)。
#
# 实现约束(与仓内其它 lint 同风格):locale 安全,【绝不用 grep -P】(本机报 unibyte/
#   UTF-8 only),一律 grep -oE / [[:space:]];抽取管道以 `|| true` 兜底防 pipefail 误杀、
#   以 `tr -d '\r'` 收尾兼容 CRLF。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

RUNSH="tests/ci/run.sh"
CIYML=".github/workflows/ci.yml"
GOMOD="go.mod"
SELF="tests/ci/ci-consistency-lint.sh"

echo "ci-consistency-lint: checking value drift across $RUNSH + $CIYML + $GOMOD + repo-wide golang: tags"

rc=0

# 缺任一源文件 → 无法校验一致性 → 大声失败(绝不因缺文件静默绿)。
for f in "$RUNSH" "$CIYML" "$GOMOD"; do
  if [[ ! -f "$f" ]]; then
    echo "  FAIL required source file missing: $f (cannot verify consistency — refusing to pass vacuously)" >&2
    exit 1
  fi
done

# need <label> <captured-value> —— 抽取值为空即 FAIL(反真空);非空返回 0。
need() {
  if [[ -z "$2" ]]; then
    echo "  FAIL could not extract $1 (format drift? refusing to pass vacuously)" >&2
    rc=1
    return 1
  fi
  return 0
}

# -----------------------------------------------------------------------------
# 权威版本 T = go.mod 的 toolchain 核心。刻意【不】匹配 `go X.Y.Z` 语言下限行。
# -----------------------------------------------------------------------------
T="$( { grep -oE '^toolchain[[:space:]]+go[0-9]+\.[0-9]+\.[0-9]+' "$GOMOD" | head -n1 \
        | grep -oE '[0-9]+\.[0-9]+\.[0-9]+'; } | tr -d '\r' || true )"

echo "-- C1: ci.yml GO_VERSION agrees with go.mod toolchain --"
ci_go="$( { grep -oE 'GO_VERSION:[[:space:]]*"[0-9]+\.[0-9]+\.[0-9]+"' "$CIYML" | head -n1 \
            | grep -oE '[0-9]+\.[0-9]+\.[0-9]+'; } | tr -d '\r' || true )"
c1_ok=1
need "go.mod toolchain version (toolchain goX.Y.Z)" "$T" || c1_ok=0
need "ci.yml GO_VERSION" "$ci_go" || c1_ok=0
if [[ $c1_ok -eq 1 ]]; then
  if [[ "$ci_go" == "$T" ]]; then
    echo "  PASS C1 ci.yml GO_VERSION $ci_go == go.mod toolchain $T"
  else
    echo "  FAIL C1 ci.yml GO_VERSION=$ci_go != go.mod toolchain=$T (CI installs a Go the module does not pin)" >&2
    rc=1
  fi
fi

# -----------------------------------------------------------------------------
# C1b — 全仓每个 golang:X.Y.Z 镜像默认 tag 的核心 == T。动态发现,排除:
#       node_modules/.git(依赖/元数据)、*.md(文档散文)、注释行(^\s*#)、本门自身。
# -----------------------------------------------------------------------------
echo "-- C1b: every repo-wide 'golang:X.Y.Z' image tag core == go.mod toolchain --"
golang_hits="$( { grep -rnE --exclude-dir=node_modules --exclude-dir=.git --exclude='*.md' \
                    'golang:[0-9]+\.[0-9]+\.[0-9]+' . 2>/dev/null; } | tr -d '\r' || true )"
# 丢掉注释行(grep -rn 输出为 path:lineno:content;content 以可选空白 + # 开头即注释)。
functional="$( { printf '%s\n' "$golang_hits" \
                  | grep -vE '^[^:]*'"$SELF"'[^:]*:' \
                  | grep -vE '^[^:]*:[0-9]+:[[:space:]]*#'; } || true )"
cores="$( { printf '%s\n' "$functional" | grep -oE 'golang:[0-9]+\.[0-9]+\.[0-9]+' \
            | sed -E 's#^golang:##' | sort -u | grep -v '^$'; } || true )"
n_cores="$( { [[ -z "$cores" ]] && echo 0 || printf '%s\n' "$cores" | grep -c .; } || true )"
if [[ "${n_cores:-0}" -eq 0 ]]; then
  echo "  FAIL C1b found 0 functional 'golang:X.Y.Z' image tag(s) repo-wide — sweep vacuous / grep broken (refusing to pass vacuously)" >&2
  rc=1
elif [[ "$cores" == "$T" && -n "$T" ]]; then
  n_hits="$( printf '%s\n' "$functional" | grep -c 'golang:' || true )"
  echo "  PASS C1b all $n_hits functional golang: tag(s) share core $T (== go.mod toolchain)"
else
  echo "  FAIL C1b golang: image tag core(s) diverge from go.mod toolchain $T; distinct core(s) found: $(printf '%s ' $cores)" >&2
  echo "         offending occurrence(s):" >&2
  printf '%s\n' "$functional" | grep -vE "golang:${T}([^0-9]|$)" | sed 's/^/           /' >&2 || true
  rc=1
fi

# -----------------------------------------------------------------------------
# C2 — unit 层 PG-排除正则:run.sh PG_EXCLUDE_REGEX == ci.yml unit-job grep -vE
# -----------------------------------------------------------------------------
echo "-- C2: unit-test PG-exclude regex agrees between run.sh (PG_EXCLUDE_REGEX) and ci.yml (grep -vE) --"
run_re="$( { grep -E "^PG_EXCLUDE_REGEX=" "$RUNSH" | head -n1 \
             | sed -E "s/^PG_EXCLUDE_REGEX=//; s/^'//; s/'.*$//"; } | tr -d '\r' || true )"
ci_re="$( { grep -oE "grep -vE '[^']*'" "$CIYML" | head -n1 \
            | sed -E "s/^grep -vE '//; s/'$//"; } | tr -d '\r' || true )"
c2_ok=1
need "run.sh PG_EXCLUDE_REGEX value" "$run_re" || c2_ok=0
need "ci.yml unit-job 'grep -vE' regex" "$ci_re" || c2_ok=0
if [[ $c2_ok -eq 1 ]]; then
  if [[ "$run_re" == "$ci_re" ]]; then
    echo "  PASS C2 PG-exclude regex '$run_re' consistent (run.sh == ci.yml)"
  else
    echo "  FAIL C2 unit PG-exclude regex MISMATCH: run.sh='$run_re'  ci.yml='$ci_re'" >&2
    echo "         (these must agree; a drift makes CI's unit package set differ from the local gate's)" >&2
    rc=1
  fi
fi

# -----------------------------------------------------------------------------
# C3 — unit 层 go test 超时:run.sh job_unit == ci.yml unit job(镜像的同一次调用)。
#      锚点:同时含 `go test`、`pkgs`、`-timeout=` 的那一行(唯 unit 调用如此;
#      pg-migration 的 `go test ./internal/platform/migration/` 无 pkgs,天然排除)。
# -----------------------------------------------------------------------------
echo "-- C3: unit-test go-test -timeout agrees between run.sh (job_unit) and ci.yml (unit job) --"
run_to="$( { grep -E 'go test.*pkgs.*-timeout=' "$RUNSH" | head -n1 \
             | grep -oE -- '-timeout=[0-9]+s' | head -n1; } | tr -d '\r' || true )"
ci_to="$( { grep -E 'go test.*pkgs.*-timeout=' "$CIYML" | head -n1 \
            | grep -oE -- '-timeout=[0-9]+s' | head -n1; } | tr -d '\r' || true )"
c3_ok=1
need "run.sh job_unit go-test -timeout" "$run_to" || c3_ok=0
need "ci.yml unit-job go-test -timeout" "$ci_to" || c3_ok=0
if [[ $c3_ok -eq 1 ]]; then
  if [[ "$run_to" == "$ci_to" ]]; then
    echo "  PASS C3 unit-test $run_to consistent (run.sh == ci.yml)"
  else
    echo "  FAIL C3 unit-test timeout MISMATCH: run.sh='$run_to'  ci.yml='$ci_to'" >&2
    echo "         (these must agree; a heavy package can pass in one lane and time-out red in the other)" >&2
    rc=1
  fi
fi

# -----------------------------------------------------------------------------
# C4 — 全仓每处 nginxinc/nginx-unprivileged:<tag> 必须彼此相等(distinct==1)。同一 nginx
#      版本跨 web 前端(Dockerfile.web)/ 边缘反代(deploy/nginx/Dockerfile)/ .env.example
#      默认 / docker-compose.yml 三处 build-arg 默认 —— 共六向回响,无单一权威源,判据=互等。
#      动态全仓发现,排除 node_modules/.git/*.md/注释行/本门自身;0 处 → sweep 真空 → FAIL。
# -----------------------------------------------------------------------------
echo "-- C4: every repo-wide 'nginxinc/nginx-unprivileged:<tag>' pins one identical version (web front == edge proxy) --"
nginx_hits="$( { grep -rnE --exclude-dir=node_modules --exclude-dir=.git --exclude='*.md' \
                   'nginxinc/nginx-unprivileged:[A-Za-z0-9._-]+' . 2>/dev/null; } | tr -d '\r' || true )"
# 丢弃本门自身行 与 注释行(grep -rn 输出为 path:lineno:content;content 以可选空白 + # 开头即注释)。
nginx_functional="$( { printf '%s\n' "$nginx_hits" \
                        | grep -vE '^[^:]*'"$SELF"'[^:]*:' \
                        | grep -vE '^[^:]*:[0-9]+:[[:space:]]*#'; } || true )"
nginx_tags="$( { printf '%s\n' "$nginx_functional" \
                  | grep -oE 'nginxinc/nginx-unprivileged:[A-Za-z0-9._-]+' \
                  | sed -E 's#^nginxinc/nginx-unprivileged:##' | sort -u | grep -v '^$'; } || true )"
n_nginx="$( { [[ -z "$nginx_tags" ]] && echo 0 || printf '%s\n' "$nginx_tags" | grep -c .; } || true )"
if [[ "${n_nginx:-0}" -eq 0 ]]; then
  echo "  FAIL C4 found 0 functional 'nginxinc/nginx-unprivileged:<tag>' occurrence(s) repo-wide — sweep vacuous / grep broken (refusing to pass vacuously)" >&2
  rc=1
elif [[ "${n_nginx:-0}" -eq 1 ]]; then
  n_nhits="$( printf '%s\n' "$nginx_functional" | grep -c 'nginxinc/nginx-unprivileged:' || true )"
  echo "  PASS C4 all $n_nhits functional nginx-unprivileged tag(s) share one version '$nginx_tags'"
else
  echo "  FAIL C4 nginx-unprivileged image tag(s) diverge — must pin one version (web front must == edge proxy); distinct tag(s) found: $(printf '%s ' $nginx_tags)" >&2
  echo "         offending occurrence(s):" >&2
  printf '%s\n' "$nginx_functional" | grep -E 'nginxinc/nginx-unprivileged:' | sed 's/^/           /' >&2 || true
  rc=1
fi

if [[ $rc -eq 0 ]]; then
  echo "ci-consistency-lint: PASS"
else
  echo "ci-consistency-lint: FAIL" >&2
fi
exit $rc
