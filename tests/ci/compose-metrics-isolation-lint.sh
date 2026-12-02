#!/usr/bin/env bash
# =============================================================================
# tests/ci/compose-metrics-isolation-lint.sh — /metrics 内网隔离的 compose 侧守卫
# =============================================================================
# 为什么存在 / why
#   /metrics 是【免鉴权】端点(见 internal/metrics/metrics.go:506-515 的注释:它只暴露
#   有界标签计数 + Go 运行时统计,绝无资金/PII,且【预期仅内网抓取网络可达】)。API 进程
#   把 /metrics 与全部业务路由挂在同一端口 8080(cmd/api/main.go:304),它的唯一防线是
#   【网络隔离】:该端口只在 docker 内网可达,Prometheus 直连 api:8080/metrics 抓取、
#   刻意绕过反向代理(deploy/nginx/nginx.conf:104-114 的安全注释【明文依赖】
#   "The api service publishes no host port (docker-compose.yml `api` has no `ports:`)")。
#
#   已有的 tests/ci/nginx-metrics-isolation-lint.sh 守的是【nginx.conf 一侧】(/metrics
#   不被反代到外网);但它【完全不读 docker-compose.yml】。真正能把 api:8080(连同
#   /metrics 与每一条业务路由)暴露到宿主/公网的漂移在【compose 一侧】:只要有人给 `api`
#   服务加上 `ports:`(如 "8080:8080"),/metrics 就【直接对宿主可达、彻底绕过 nginx 的
#   return 404】—— 反代侧一切守卫瞬间失效。这一 compose 侧的宿主端口发布面【当前无任何
#   门守卫】:hermetic 部署门只断言 matcher(tests/deploy/006:293)/ reconciler(007:253)/
#   finality-attestor(003:120)/ discovery(017:26)无 ports,【独独不含 api】。本门把
#   "api 不发布宿主端口、且只有 nginx 发布" 钉成显式、可回归的不变量。
#
# 两条不变量 / the invariants
#   M1  `api` 服务【不发布任何宿主端口】(其服务块内无 `ports:` 键)。这正是 nginx.conf
#       安全注释所依赖的那一条:一旦破坏,api:8080/metrics 直接对宿主可达。
#   M2  全 compose 里【唯一】发布宿主端口的服务是 `nginx`(单一反向代理入口)。任何其它
#       服务出现 `ports:` = 新开一个绕过 nginx 的入站面,可能重新暴露 /metrics 或内网路由。
#
# 实现约束 / constraints(与 tests/deploy/017 及 nginx-metrics-isolation-lint 同族)
#   纯 bash + coreutils,无需 docker/compose,永远真跑。解析【只在 `services:` 区间内】
#   进行,从而干净排除文件顶部的 `x-*` YAML 锚点(它们在 services 之前)与末尾 volumes/
#   networks/secrets。服务块按【2 空格缩进、裸冒号结尾的服务头】切分(compose 服务在 2 空格
#   缩进,其键在更深缩进)。locale 安全:本机 grep -P 报 "supports only unibyte and UTF-8
#   locales",故【绝不用 grep -P】,一律 grep -E / grep -F / [[:space:]]。`tr -d '\r'`
#   兼容 CRLF;管道 `|| true` 兜底 pipefail。
#
#   反假绿 / anti-vacuity:docker-compose.yml 缺失/不可读 → 大声 FAIL;`services:` 区间
#   解析不出任何服务头 → FAIL;M1 定位不到 `api:` 块 → FAIL;M2 全文找不到任何 `ports:`
#   发布者(预期恰为 nginx)→ FAIL。绝不空洞通过。
#
# 用法 / usage
#   tests/ci/compose-metrics-isolation-lint.sh
#
# 退出码:任一不变量失败 / 反真空触发 → 非零(红);全绿 → 0。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

COMPOSE="docker-compose.yml"

echo "compose-metrics-isolation-lint: checking host-port publish isolation in $COMPOSE (api has no ports; nginx is the sole publisher)"

if [[ ! -r "$COMPOSE" ]]; then
  echo "  FAIL $COMPOSE is missing or unreadable (cannot verify /metrics network isolation)" >&2
  echo "compose-metrics-isolation-lint: FAIL" >&2
  exit 1
fi

body="$( tr -d '\r' < "$COMPOSE" || true )"

# services 区间(从 `services:` 到下一个顶层键 `volumes:`/`networks:`/`secrets:`),排除顶部
# 的 x-* 锚点。锚点若定义 ports 亦不会被误归到某服务。
services="$( printf '%s\n' "$body" | awk '
  /^services:[[:space:]]*$/ { inreg = 1; next }
  inreg == 1 && /^[A-Za-z]/ { inreg = 0 }
  inreg == 1 { print }
' || true )"

n_svc="$( { [[ -z "$services" ]] && echo 0 || printf '%s\n' "$services" | grep -cE '^  [A-Za-z][A-Za-z0-9_.-]*:[[:space:]]*$'; } || true )"
if [[ "${n_svc:-0}" -eq 0 ]]; then
  echo "  FAIL parsed 0 service headers under 'services:' in $COMPOSE (parser broke? refusing to pass vacuously)" >&2
  echo "compose-metrics-isolation-lint: FAIL" >&2
  exit 1
fi

rc=0

# -----------------------------------------------------------------------------
# M1 — `api` 服务块内无 `ports:`。块 = 从 `  api:` 起,到下一个 2 空格服务头止(其自身的
#      键在 4 空格缩进,不会误判为块结束)。
# -----------------------------------------------------------------------------
echo "-- M1: the 'api' service publishes no host port (no 'ports:' key in its service block) --"
api_block="$( printf '%s\n' "$services" | awk '
  /^  api:[[:space:]]*$/ { inblk = 1; next }
  inblk == 1 && /^  [A-Za-z]/ { inblk = 0 }
  inblk == 1 { print }
' || true )"
if [[ -z "$api_block" ]]; then
  echo "  FAIL M1 could not locate the 'api:' service block under services: in $COMPOSE (refusing to pass vacuously)" >&2
  rc=1
elif printf '%s\n' "$api_block" | grep -qE '^[[:space:]]+ports:'; then
  echo "  FAIL M1 the 'api' service declares a host 'ports:' mapping — api:8080 (and therefore /metrics" >&2
  echo "         and every business route) would be reachable from the host, BYPASSING nginx's" >&2
  echo "         return-404 isolation entirely." >&2
  printf '%s\n' "$api_block" | grep -nE '^[[:space:]]+ports:' | sed 's/^/           api-block: /' >&2 || true
  rc=1
else
  echo "  PASS M1 'api' declares no host ports: (the /metrics endpoint stays intra-network only)"
fi

# -----------------------------------------------------------------------------
# M2 — 唯一发布宿主端口的服务是 nginx。在 services 区间内跟踪当前 2 空格服务头,遇到任意
#      缩进的 `ports:` 键即把当前服务名计入发布者集合;该集合必须恰为 {nginx}。
# -----------------------------------------------------------------------------
echo "-- M2: nginx is the ONLY service that publishes host ports (single reverse-proxy ingress) --"
publishers="$( printf '%s\n' "$services" | awk '
  /^  [A-Za-z][A-Za-z0-9_.-]*:[[:space:]]*$/ { svc = $0; sub(/^  /, "", svc); sub(/:[[:space:]]*$/, "", svc); next }
  /^[[:space:]]+ports:/ { if (svc != "") print svc }
' | sort -u | grep . || true )"
n_pub="$( { [[ -z "$publishers" ]] && echo 0 || printf '%s\n' "$publishers" | grep -c .; } || true )"
if [[ "${n_pub:-0}" -eq 0 ]]; then
  echo "  FAIL M2 found 0 'ports:' publishers under services: — parser broke, or the reverse proxy no" >&2
  echo "         longer publishes any host port (expected exactly nginx). Refusing to pass vacuously." >&2
  rc=1
else
  bad="$( printf '%s\n' "$publishers" | grep -vxF 'nginx' || true )"
  if [[ -n "$bad" ]]; then
    echo "  FAIL M2 service(s) other than nginx publish host ports:" >&2
    printf '%s\n' "$bad" | sed 's/^/           offender: /' >&2
    echo "         every external entrypoint must funnel through the single nginx reverse proxy;" >&2
    echo "         a newly host-published port can re-expose /metrics or an internal route." >&2
    rc=1
  else
    echo "  PASS M2 nginx is the sole host-port publisher (publishers: $(printf '%s' "$publishers" | tr '\n' ' '))"
  fi
fi

if [[ $rc -eq 0 ]]; then
  echo "compose-metrics-isolation-lint: PASS"
else
  echo "compose-metrics-isolation-lint: FAIL" >&2
fi
exit $rc
