#!/usr/bin/env bash
# =============================================================================
# tests/ci/nginx-metrics-isolation-lint.sh — /metrics 反代隔离 / lint
# =============================================================================
# 为什么存在 / why
#   API 进程把 Prometheus 抓取端点 /metrics 挂在【与业务路由同一端口】(8080)上,
#   且【免鉴权】(见 deploy/observability/README.md §5)。它只暴露有界标签计数 +
#   Go 运行时统计,绝不含任何资金/PII 字段;但仍绝不可从信任边界外可达。
#
#   现有两道天然防线:
#     (1) docker-compose.yml 的 `api` 服务【不发布任何宿主端口】(无 `ports:`),故
#         api:8080 只在 docker 内网(database / api-proxy / cache / egress)可达;
#     (2) deploy/nginx/nginx.conf 的 8443 server 是【默认拒绝】拓扑:未显式列出的
#         路径统统落到 `location / { return 404; }`,/metrics 因而对外已 404。
#
#   风险在于【未来漂移】:若有人把某个兜底 `location /` 从 `return` 改成 `proxy_pass`,
#   /metrics 会随之被静默代理到外网 —— 一次看似无关的反代放宽,就把内网端点捅到公网。
#   为把"/metrics 永不被反代到外网"钉成【显式、可回归】的不变量,nginx.conf 增设了一个
#   精确匹配的 `location = /metrics { return 404; }`(exact-match 优先级最高,压过任何
#   prefix/正则 location)。本门禁静态守护该显式 deny,以及"任何 prefix 兜底 `location /`
#   都不得 proxy_pass"这一默认拒绝姿态不被改回代理。
#
#   本门刻意【只做静态解析】:真正 `nginx -t` 需解析 upstream 主机名(api/admin-web/
#   checkout-web)与 TLS 证书,非 hermetic,不适合 CI 静态层;而"/metrics 是否被代理"
#   这一安全属性完全可由配置文本判定 —— 显式 deny 块存在、其体内无 proxy_pass、且无任何
#   兜底 `location /` 代理未列出路径,三者合取即证明 /metrics 不会被本反代对外路由。
#
# 三条不变量 / the invariants
#   N1  存在精确匹配块 `location = /metrics { ... }`。
#   N2  该 /metrics 块体内【含 return 404】(拒绝)且【不含 proxy_pass】(不代理)。
#   N3  对【每一个】prefix 兜底 `location / { ... }` 块(排除精确匹配 `location = /`):
#         N3a 至少有一个这样的块以 `return 404` 默认拒绝(公网 TLS server 的兜底);
#         N3b 【没有任何】这样的块含 proxy_pass(未列出路径绝不被盲目代理到 upstream,
#             否则 /metrics 及一切内网路径都会被静默暴露)。
#       注:端口 8080 server 的 `location / { return 308 https }`(HTTP→HTTPS 跳转)是
#       合法兜底,它既不 return 404 也不 proxy_pass —— N3a 只要求"存在至少一个 404 兜底"
#       (由 8443 server 满足),N3b 对它同样成立(无 proxy_pass),故不会误报。
#
# 用法 / usage
#   tests/ci/nginx-metrics-isolation-lint.sh
#
# 退出码:任一不变量失败 → 非零(红);全部干净 → 0(绿)。
#   拒绝空洞通过:nginx.conf 缺失/不可读、或解析不出 /metrics 块 / 兜底块 → 大声 FAIL。
#
# 实现约束 / constraints(与仓内其它 lint 同风格)
#   纯 bash + coreutils(grep/awk/sed),无需 docker/nginx,永远真跑。locale 安全:
#   本机 grep -P 报 "supports only unibyte and UTF-8 locales",故【绝不用 grep -P】,
#   一律 grep -E / grep -F / [[:space:]]。awk 正则里的字面括号/斜杠用字符类 [{] [}] [/]
#   以免 "escape sequence" 告警。提取以 `tr -d '\r'` 收尾兼容 CRLF,管道以 `|| true`
#   兜底防 pipefail 误杀。
#
#   块边界【按花括号深度】判定,不按"首个含 '}' 的行":nginx 里 `if (...) { ... }`、
#   `limit_except { }` 等内嵌块在同一行即可开合花括号,若见首个 '}' 即收尾,会把块在内嵌
#   `if` 处【提前截断】,漏读其后的 proxy_pass —— 这正是本门要防的漂移形态(形如
#   `location = /metrics { if (...) { return 404; } proxy_pass ...; }` 会被误判为纯 deny)。
#   故用逐字符计数 nb() 累计 opens-closes,深度归 0 才算块收尾。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CONF="deploy/nginx/nginx.conf"

echo "nginx-metrics-isolation-lint: checking /metrics reverse-proxy isolation in $CONF"

rc=0

# 拒绝空洞通过:配置缺失/不可读 → 大声失败。
if [[ ! -r "$CONF" ]]; then
  echo "  FAIL $CONF is missing or unreadable (cannot verify /metrics isolation)" >&2
  echo "nginx-metrics-isolation-lint: FAIL" >&2
  exit 1
fi

# extract_first_block <open-line-ERE> —— 打印从【首个】匹配开括号行起、到该块【花括号深度
# 归 0】的行止(含首尾)的块文本(CRLF 去除)。深度用逐字符计数 nb() 累计 opens-closes,
# 故内嵌 `if (...) { ... }`(同行开合、净 0)不会把块提前截断。
extract_first_block() {
  local open_re="$1"
  awk -v re="$open_re" '
    function nb(s, ch,   n, i) { n = 0; for (i = 1; i <= length(s); i++) if (substr(s, i, 1) == ch) n++; return n }
    $0 ~ re && inblk == 0 { inblk = 1; depth = 0 }
    inblk == 1 {
      print
      depth += nb($0, "{") - nb($0, "}")
      if (depth <= 0) exit
    }
  ' "$CONF" | tr -d '\r'
}

# -----------------------------------------------------------------------------
# N1 + N2 — 精确匹配 /metrics 块存在,且拒绝(return 404)而非代理(无 proxy_pass)。
# -----------------------------------------------------------------------------
echo "-- N1: an exact-match 'location = /metrics { ... }' block exists --"
metrics_block="$(extract_first_block 'location[[:space:]]*=[[:space:]]*[/]metrics[[:space:]]*[{]' || true)"
if [[ -z "$metrics_block" ]]; then
  echo "  FAIL N1 no exact-match 'location = /metrics { ... }' block found in $CONF"
  echo "       (/metrics must be explicitly denied at the proxy — defense-in-depth against a"
  echo "        future 'location /' broadening silently exposing the internal metrics endpoint)"
  rc=1
else
  echo "  PASS N1 exact-match /metrics location block present"

  echo "-- N2: the /metrics block denies (return 404) and does NOT proxy_pass --"
  n2_ok=1
  if printf '%s\n' "$metrics_block" | grep -qE 'proxy_pass'; then
    echo "  FAIL N2 the /metrics block contains proxy_pass — it must NOT be proxied anywhere"
    n2_ok=0; rc=1
  fi
  if ! printf '%s\n' "$metrics_block" | grep -qE 'return[[:space:]]+404'; then
    echo "  FAIL N2 the /metrics block lacks 'return 404' — it must explicitly deny (hide existence)"
    n2_ok=0; rc=1
  fi
  [[ $n2_ok -eq 1 ]] && echo "  PASS N2 /metrics block denies with return 404 and never proxy_passes"
fi

# -----------------------------------------------------------------------------
# N3 — 扫描【所有】prefix 兜底 `location / { ... }` 块(排除 `location = /`),每块产出
#      "BLOCK <has404> <hasproxy>" 一行,交由 bash 聚合判定 N3a / N3b。块边界同样【按花括号
#      深度】判定(见 extract_first_block 注),内嵌 `if (...) { ... }` 不会提前收尾。
# -----------------------------------------------------------------------------
echo "-- N3: every prefix catch-all 'location / { ... }' default-denies, none proxy_pass --"
catchall_summary="$(
  awk '
    function nb(s, ch,   n, i) { n = 0; for (i = 1; i <= length(s); i++) if (substr(s, i, 1) == ch) n++; return n }
    function flush() {
      if (inblk) { printf "BLOCK %d %d\n", has404, hasproxy }
      inblk = 0; has404 = 0; hasproxy = 0; depth = 0
    }
    $0 ~ /location[[:space:]]*[/][[:space:]]*[{]/ && $0 !~ /location[[:space:]]*=/ {
      flush(); inblk = 1; depth = 0
    }
    inblk == 1 {
      if ($0 ~ /return[[:space:]]+404/) has404 = 1
      if ($0 ~ /proxy_pass/)            hasproxy = 1
      depth += nb($0, "{") - nb($0, "}")
      if (depth <= 0)                   flush()
    }
    END { flush() }
  ' "$CONF" | tr -d '\r' || true
)"

n_catchall="$(printf '%s\n' "$catchall_summary" | grep -c '^BLOCK ' || true)"
if [[ "${n_catchall:-0}" -eq 0 ]]; then
  echo "  FAIL N3 no prefix catch-all 'location / { ... }' block found (proxy must default-deny)"
  rc=1
else
  n3_ok=1
  # N3b — 没有任何兜底块含 proxy_pass。
  if printf '%s\n' "$catchall_summary" | grep -qE '^BLOCK [0-9]+ 1$'; then
    echo "  FAIL N3b a catch-all 'location /' block contains proxy_pass — unknown paths would be"
    echo "       PROXIED upstream, silently exposing /metrics and every other internal path"
    n3_ok=0; rc=1
  fi
  # N3a — 至少一个兜底块以 return 404 默认拒绝(公网 TLS server 的兜底)。
  if ! printf '%s\n' "$catchall_summary" | grep -qE '^BLOCK 1 '; then
    echo "  FAIL N3a no catch-all 'location /' block default-denies with 'return 404'"
    echo "       (the public TLS server must return 404 for unlisted paths)"
    n3_ok=0; rc=1
  fi
  [[ $n3_ok -eq 1 ]] &&
    echo "  PASS N3 all $n_catchall catch-all 'location /' block(s) default-deny (>=1 return 404, 0 proxy_pass)"
fi

if [[ $rc -eq 0 ]]; then
  echo "nginx-metrics-isolation-lint: PASS"
else
  echo "nginx-metrics-isolation-lint: FAIL" >&2
fi
exit $rc
