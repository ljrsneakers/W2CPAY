#!/usr/bin/env bash
# =============================================================================
# tests/ci/nginx-edge-hardening-lint.sh — nginx 边缘反代硬化不变量 / lint
# =============================================================================
# 为什么存在 / why
#   deploy/nginx/nginx.conf 是 W2CPAY 唯一对外入口(单一反向代理),它承载几条彼此
#   正交的边缘硬化姿态,任何一条被无意漂移放宽都会把信任边界撕开:
#     · 反代目标白名单 —— proxy_pass 只能指向三个受控 upstream(api/admin/checkout),
#       且明文 :8080 server 是【纯健康检查 + 308 跳转】零代理(TLS 卸载前不得代理明文流量,
#       否则安全头/HSTS/限流全被绕过、流量以明文出内网);
#     · TLS 协议下限 —— 只允许 TLSv1.2/1.3,任何 SSLv2/3 或 TLSv1(.1) 回退都是降级面;
#     · 安全响应头 —— 6 条 always 头(HSTS / nosniff / DENY / Referrer / Permissions / CSP);
#     · 敏感端点限流 + body 上限 —— auth 类端点必须挂 api_sensitive(5r/s)限流带 + 16k
#       body 帽,防登录/鉴权面被打爆或被超大 body 撑爆内存。
#   这些属性都能由配置【文本静态判定】(无需 nginx -t / TLS 证书 / upstream DNS 解析),
#   故适合放进 hermetic CI 静态层,把它们钉成【显式、可回归】的不变量。
#
#   与姊妹门的分工:nginx-metrics-isolation-lint 守 /metrics 不被反代到外网;
#   compose-metrics-isolation-lint 守 compose 侧宿主端口发布面;本门守【边缘硬化】的
#   四条正交姿态(反代目标白名单 / TLS 下限 / 安全头 / 敏感端点限流),互不覆盖。
#
# 四条不变量 / the invariants
#   E1(高)  所有 proxy_pass 目标 host ∈ {w2cpay_api,w2cpay_admin,w2cpay_checkout};
#            所有 `upstream <名>` 块名 ∈ 同一白名单、且其 `server` 目标 ∈
#            {api:8080,admin-web:8080,checkout-web:8080};明文 `listen 8080` server 块
#            内 proxy_pass 计数 = 0(明文流量只跳转/健康检查,绝不代理)。
#   E2(高)  存在 ssl_protocols 行,含 TLSv1.2 与 TLSv1.3,且【不含】任何降级令牌
#            (SSLv2 / SSLv3 / TLSv1.1 / 裸 TLSv1)。
#   E3(中高)6 条安全响应头各带 always。
#   E4(中)  存在 `limit_req_zone ... zone=api_sensitive`;且某 location 块【同时】挂
#            `limit_req zone=api_sensitive` 与 `client_max_body_size 16k`。
#
# 用法 / usage
#   tests/ci/nginx-edge-hardening-lint.sh
#
# 退出码:任一不变量失败 / 反真空触发 → 非零(红);全绿 → 0。
#   拒绝空洞通过 / anti-vacuity:nginx.conf 缺失/不可读 → 大声 FAIL;抽取到 0 条
#   proxy_pass 或 0 个 upstream(解析器坏)→ FAIL;明文 8080 server 块定位不到 → FAIL。
#
# 实现约束 / constraints(与仓内其它 nginx/compose lint 同风格)
#   纯 bash + coreutils(grep/awk/sed),无需 nginx/docker/证书,永远真跑(hermetic)。
#   locale 安全:本机 grep -P 报 "supports only unibyte and UTF-8 locales",故【绝不用
#   grep -P】,一律 grep -E / grep -F / [[:space:]]。块边界【按花括号深度】判定(逐字符
#   计数 opens-closes,深度归 0 才收尾),故内嵌 location / if 的 `{ }` 不会把外层 server /
#   upstream 块提前截断。提取以 `tr -d '\r'` 收尾兼容 CRLF;管道以 `|| true` 兜底防
#   pipefail 误杀。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CONF="deploy/nginx/nginx.conf"

echo "nginx-edge-hardening-lint: checking edge reverse-proxy hardening invariants in $CONF"

# 拒绝空洞通过:配置缺失/不可读 → 大声失败。
if [[ ! -r "$CONF" ]]; then
  echo "  FAIL $CONF is missing or unreadable (cannot verify edge hardening)" >&2
  echo "nginx-edge-hardening-lint: FAIL" >&2
  exit 1
fi

rc=0

# 白名单(单一事实源):反代目标 host / upstream 块名共用;upstream 后端 server 目标单列。
HOST_WL=$'w2cpay_api\nw2cpay_admin\nw2cpay_checkout'
UPSTREAM_TARGET_WL=$'api:8080\nadmin-web:8080\ncheckout-web:8080'

# extract_server_block_containing <marker-ERE> —— 打印【首个】其块体匹配 marker 的
# `server { ... }` 块(含首尾行,CRLF 去除)。块边界按花括号深度累计(逐字符 nb()),
# 内嵌 location / if 的 `{ }` 不会提前收尾。明文 server 与 TLS server 共享同一开括号
# 行形态 `server {`,故【必须】以块体内的 marker(如 `listen 8080`)区分二者。
extract_server_block_containing() {
  local marker_re="$1"
  awk -v mre="$marker_re" '
    function nb(s, ch,   n, i) { n = 0; for (i = 1; i <= length(s); i++) if (substr(s, i, 1) == ch) n++; return n }
    $0 ~ /^[[:space:]]*server[[:space:]]*[{]/ && inblk == 0 { inblk = 1; depth = 0; buf = ""; matched = 0 }
    inblk == 1 {
      buf = buf $0 "\n"
      if ($0 ~ mre) matched = 1
      depth += nb($0, "{") - nb($0, "}")
      if (depth <= 0) {
        if (matched) { printf "%s", buf; exit }
        inblk = 0
      }
    }
  ' "$CONF" | tr -d '\r'
}

# -----------------------------------------------------------------------------
# E1 — proxy_pass 目标白名单 + upstream 白名单 + 明文 8080 零代理。
#      任一目标越出白名单、任一明文 proxy_pass 出现 → 边缘拓扑被放宽 → FAIL。
# -----------------------------------------------------------------------------
echo "-- E1: proxy_pass targets & upstreams are whitelisted; the plaintext :8080 server proxies nothing --"
e1_ok=1

# (a) proxy_pass 目标 host:抽 `proxy_pass http://<host>...;` 的 host 段。
#     反假绿:0 条 proxy_pass = 解析器坏,拒空洞通过。
n_proxy="$(grep -cE 'proxy_pass[[:space:]]' "$CONF" || true)"
if [[ "${n_proxy:-0}" -eq 0 ]]; then
  echo "  FAIL E1 extracted 0 proxy_pass directives (parser broke? refusing to pass vacuously)" >&2
  e1_ok=0; rc=1
else
  proxy_targets="$(grep -E 'proxy_pass[[:space:]]' "$CONF" | tr -d '\r' \
    | sed -E 's#.*proxy_pass[[:space:]]+https?://##; s#[/:;[:space:]].*$##' | grep . || true)"
  bad_pp="$(printf '%s\n' "$proxy_targets" | grep . | grep -vxF "$HOST_WL" || true)"
  if [[ -n "$bad_pp" ]]; then
    echo "  FAIL E1 proxy_pass target(s) outside the {w2cpay_api,w2cpay_admin,w2cpay_checkout} whitelist:" >&2
    printf '%s\n' "$bad_pp" | sed 's/^/           offender: /' >&2
    e1_ok=0; rc=1
  fi
fi

# (b) upstream 块名:抽 `upstream <name> {` 的 name。反假绿:0 个 upstream = 拒空洞通过。
n_up="$(grep -cE '^[[:space:]]*upstream[[:space:]]' "$CONF" || true)"
if [[ "${n_up:-0}" -eq 0 ]]; then
  echo "  FAIL E1 extracted 0 'upstream' blocks (parser broke? refusing to pass vacuously)" >&2
  e1_ok=0; rc=1
else
  up_names="$(grep -E '^[[:space:]]*upstream[[:space:]]' "$CONF" | tr -d '\r' \
    | sed -E 's#^[[:space:]]*upstream[[:space:]]+##; s#[[:space:]{].*$##' | grep . || true)"
  bad_up="$(printf '%s\n' "$up_names" | grep . | grep -vxF "$HOST_WL" || true)"
  if [[ -n "$bad_up" ]]; then
    echo "  FAIL E1 upstream block name(s) outside the whitelist:" >&2
    printf '%s\n' "$bad_up" | sed 's/^/           offender: /' >&2
    e1_ok=0; rc=1
  fi
fi

# (c) upstream 后端 server 目标:仅在 upstream 块【内】抽 `server <host:port>;`(块外的
#     `server {` / `server_name` 不会被误捕,因为它们 inblk==0)。
up_targets="$(awk '
  function nb(s, ch,   n, i) { n = 0; for (i = 1; i <= length(s); i++) if (substr(s, i, 1) == ch) n++; return n }
  /^[[:space:]]*upstream[[:space:]]/ && inblk == 0 { inblk = 1; depth = 0 }
  inblk == 1 {
    depth += nb($0, "{") - nb($0, "}")
    if ($0 ~ /^[[:space:]]*server[[:space:]]/) { t = $0; sub(/^[[:space:]]*server[[:space:]]+/, "", t); sub(/[;[:space:]].*$/, "", t); print t }
    if (depth <= 0) inblk = 0
  }
' "$CONF" | tr -d '\r' | grep . || true)"
if [[ -z "$up_targets" ]]; then
  echo "  FAIL E1 extracted 0 'server' targets inside upstream blocks (parser broke? refusing to pass vacuously)" >&2
  e1_ok=0; rc=1
else
  bad_ut="$(printf '%s\n' "$up_targets" | grep -vxF "$UPSTREAM_TARGET_WL" || true)"
  if [[ -n "$bad_ut" ]]; then
    echo "  FAIL E1 upstream server target(s) outside the {api:8080,admin-web:8080,checkout-web:8080} whitelist:" >&2
    printf '%s\n' "$bad_ut" | sed 's/^/           offender: /' >&2
    e1_ok=0; rc=1
  fi
fi

# (d) 明文 8080 server 块内零 proxy_pass(TLS 卸载前不得代理明文流量)。
plain_block="$(extract_server_block_containing 'listen[[:space:]]+8080' || true)"
if [[ -z "$plain_block" ]]; then
  echo "  FAIL E1 could not locate the plaintext 'listen 8080' server block (parser broke? refusing to pass vacuously)" >&2
  e1_ok=0; rc=1
else
  n_plain_pp="$(printf '%s\n' "$plain_block" | grep -cE 'proxy_pass[[:space:]]' || true)"
  if [[ "${n_plain_pp:-0}" -ne 0 ]]; then
    echo "  FAIL E1 the plaintext ':8080' server block contains $n_plain_pp proxy_pass — it must only" >&2
    echo "         health-check / 308-redirect to HTTPS, never proxy cleartext traffic upstream." >&2
    e1_ok=0; rc=1
  fi
fi

[[ $e1_ok -eq 1 ]] &&
  echo "  PASS E1 proxy_pass/upstream targets whitelisted; plaintext :8080 proxies nothing (proxy_pass=$n_proxy, upstreams=$n_up)"

# -----------------------------------------------------------------------------
# E2 — TLS 协议下限:ssl_protocols 存在,含 TLSv1.2/1.3,且不含降级令牌。
# -----------------------------------------------------------------------------
echo "-- E2: ssl_protocols pins TLSv1.2/1.3 and enables no downgrade protocol --"
ssl_line="$(grep -E '^[[:space:]]*ssl_protocols[[:space:]]' "$CONF" | tr -d '\r' | grep . || true)"
if [[ -z "$ssl_line" ]]; then
  echo "  FAIL E2 no 'ssl_protocols' directive found (the TLS floor is unpinned)" >&2
  rc=1
else
  e2_ok=1
  if ! printf '%s\n' "$ssl_line" | grep -qF 'TLSv1.2'; then
    echo "  FAIL E2 ssl_protocols does not enable TLSv1.2" >&2; e2_ok=0; rc=1
  fi
  if ! printf '%s\n' "$ssl_line" | grep -qF 'TLSv1.3'; then
    echo "  FAIL E2 ssl_protocols does not enable TLSv1.3" >&2; e2_ok=0; rc=1
  fi
  # 降级令牌:SSLv2 / SSLv3 / TLSv1.1 字面量,以及【裸 TLSv1】(其后接非 '.' 字符或行末,
  # 故 `TLSv1.2`/`TLSv1.3` 因后接 '.' 不误伤)。绝不用 grep -P 前瞻,改用 `TLSv1([^.]|$)`。
  if printf '%s\n' "$ssl_line" | grep -qE 'SSLv2|SSLv3|TLSv1\.1|TLSv1([^.]|$)'; then
    echo "  FAIL E2 ssl_protocols enables a downgrade protocol (SSLv2 / SSLv3 / TLSv1.1 / bare TLSv1):" >&2
    printf '%s\n' "$ssl_line" | sed 's/^/           /' >&2
    e2_ok=0; rc=1
  fi
  [[ $e2_ok -eq 1 ]] && echo "  PASS E2 ssl_protocols pins TLSv1.2 + TLSv1.3 with no downgrade protocol"
fi

# -----------------------------------------------------------------------------
# E3 — 6 条安全响应头各带 always(header 名后需一个空白作词界,防前缀误配)。
# -----------------------------------------------------------------------------
echo "-- E3: all six security response headers are present with 'always' --"
e3_ok=1
for hdr in Strict-Transport-Security X-Content-Type-Options X-Frame-Options Referrer-Policy Permissions-Policy Content-Security-Policy; do
  if ! grep -E "add_header[[:space:]]+${hdr}[[:space:]].*always" "$CONF" >/dev/null 2>&1; then
    echo "  FAIL E3 missing security header (with 'always'): $hdr" >&2
    e3_ok=0; rc=1
  fi
done
[[ $e3_ok -eq 1 ]] &&
  echo "  PASS E3 all six security headers present with always (HSTS / nosniff / DENY / Referrer / Permissions / CSP)"

# -----------------------------------------------------------------------------
# E4 — 敏感端点:api_sensitive 限流 zone 存在 + 某 location 块【同时】挂限流与 16k body 帽。
#      location 块按花括号深度切分,逐块产出 "BLOCK <hassens> <hasbody>",要求存在 `BLOCK 1 1`。
# -----------------------------------------------------------------------------
echo "-- E4: an api_sensitive rate-limit zone exists and a location applies it together with a 16k body cap --"
e4_ok=1
if ! grep -E 'limit_req_zone.*zone=api_sensitive' "$CONF" >/dev/null 2>&1; then
  echo "  FAIL E4 no 'limit_req_zone ... zone=api_sensitive' declaration (sensitive-endpoint rate limit undefined)" >&2
  e4_ok=0; rc=1
fi
loc_summary="$(awk '
  function nb(s, ch,   n, i) { n = 0; for (i = 1; i <= length(s); i++) if (substr(s, i, 1) == ch) n++; return n }
  function flush() { if (inblk) printf "BLOCK %d %d\n", hassens, hasbody; inblk = 0; hassens = 0; hasbody = 0; depth = 0 }
  /location[[:space:]]/ && /[{]/ { flush(); inblk = 1; depth = 0 }
  inblk == 1 {
    if ($0 ~ /limit_req[[:space:]]+zone=api_sensitive/) hassens = 1
    if ($0 ~ /client_max_body_size[[:space:]]+16k/)     hasbody = 1
    depth += nb($0, "{") - nb($0, "}")
    if (depth <= 0) flush()
  }
  END { flush() }
' "$CONF" | tr -d '\r' || true)"
if ! printf '%s\n' "$loc_summary" | grep -qxE 'BLOCK 1 1'; then
  echo "  FAIL E4 no single location block applies BOTH 'limit_req zone=api_sensitive' AND 'client_max_body_size 16k'" >&2
  echo "         (auth/sensitive endpoints must carry the 5r/s sensitive rate limit and the 16k body cap together)" >&2
  e4_ok=0; rc=1
fi
[[ $e4_ok -eq 1 ]] &&
  echo "  PASS E4 api_sensitive zone declared and applied by a location with a 16k body cap"

if [[ $rc -eq 0 ]]; then
  echo "nginx-edge-hardening-lint: PASS"
else
  echo "nginx-edge-hardening-lint: FAIL" >&2
fi
exit $rc
