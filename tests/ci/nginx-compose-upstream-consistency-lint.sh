#!/usr/bin/env bash
# =============================================================================
# tests/ci/nginx-compose-upstream-consistency-lint.sh — 边缘反代↔编排 一致性 / lint
# =============================================================================
# 为什么存在 / why
#   nginx 是资金栈唯一入口:它把外部流量按 upstream 反代到内部服务。
#   deploy/nginx/nginx.conf 里每个 `upstream <名> { server <host>:<port>; }` 的
#   后端 host 必须是 docker-compose.yml 里【真实存在的服务名】—— compose 用服务名做
#   DNS,nginx 才能解析到容器。今日 3 个 upstream 后端:
#     w2cpay_api      → server api:8080
#     w2cpay_admin    → server admin-web:8080
#     w2cpay_checkout → server checkout-web:8080
#   而 {api, admin-web, checkout-web} 均是 compose 服务名 → 闭合。
#
#   风险 / 何以是回归天坑:nginx.conf 是【静态文件】(Dockerfile COPY 进镜像,
#   entrypoint 只做 TLS 证书分支、不 envsubst 主机名),故它对 compose 的引用是
#   【硬编码的、不会自动跟随 compose 改名】。若某天把 compose 服务 `api` 改名/删除/
#   拆分(而 nginx.conf 仍写 `server api:8080`)—— compose 与 nginx 各自语法都合法、
#   任何单文件门都不会红 —— 但运行时 nginx 解析不到上游 → 所有 API 流量【静默 502】。
#
#   不变量 C-UPSTREAM:nginx.conf 每个 upstream 块内的 `server` 后端 host,必须 ∈
#   docker-compose.yml 的服务名集合。
#
#   与既有门严格正交、零重叠(关键:参照源不同)——
#     nginx-edge-hardening 的 E1 也抽 upstream 后端,但它比对的是【硬编码冻结白名单】
#       `UPSTREAM_TARGET_WL=$'api:8080\nadmin-web:8080\ncheckout-web:8080'`(该脚本
#       :68),**从不读 docker-compose.yml**。E1 守的是"nginx 侧不得改指到未批目标";
#       本门守的是"nginx 指向的目标在 compose 侧仍真实存在"。二者失败模式正交:
#         · 改 nginx.conf 指向非白名单目标 → E1 红、本门可能仍绿。
#         · 改 compose 删/改服务名而 nginx 不变 → E1 仍绿(白名单没动)、**本门红**。
#       故本门把 E1 的冻结名单升级为对 compose 的【活参照锁步】,独捕 compose 侧漂移。
#     其余 compose-*-lint / nginx-*-lint 均不做 nginx↔compose 的跨文件一致性核对。
#
# 用法 / usage
#   tests/ci/nginx-compose-upstream-consistency-lint.sh
#
# 退出码:任一 upstream 后端 host 不在 compose 服务名集合 → 非零(红);全闭合 → 0。
#   拒绝空洞:nginx.conf 抽到 0 个 upstream 后端、或 compose 抽到 0 个服务 → 大声 FAIL。
#
# 实现约束:纯 bash + awk,无需 docker,永远真跑(纯文本解析,不解析 DNS/网络成员)。
#   locale 安全(只用 grep -E/-F);tr -d '\r' 兼容 CRLF。upstream 后端抽取复用
#   nginx-edge-hardening 已实证的 awk(按 `{`/`}` 深度只在 upstream 块【内】截 server,
#   故块外的 `server { … }` / `server_name` 不会误捕)。compose 服务名抽取仅取
#   services: 区段下的 2 空格独占键(排除 x-* 锚与 volumes/networks/secrets)。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CONF="deploy/nginx/nginx.conf"
CF="docker-compose.yml"
echo "nginx-compose-upstream-consistency-lint: checking C-UPSTREAM (every nginx upstream backend host is a real compose service)"

rc=0

# 反真空:两文件存在且非空。
for req in "$CONF" "$CF"; do
  if [[ ! -s "$req" ]]; then
    echo "  FAIL required file missing/empty: $req (refusing to pass vacuously)" >&2
    echo "nginx-compose-upstream-consistency-lint: FAIL" >&2; exit 1
  fi
done

# (1) nginx.conf upstream 块内 server 后端 host(去 :port)。复用 edge-hardening 的
#     inblk/depth awk:仅在 upstream 块内截 `server <host:port>;`,块外 server 不误捕。
up_hosts="$(awk '
  function nb(s, ch,   k, i) { k = 0; for (i = 1; i <= length(s); i++) if (substr(s, i, 1) == ch) k++; return k }
  /^[[:space:]]*upstream[[:space:]]/ && inblk == 0 { inblk = 1; depth = 0 }
  inblk == 1 {
    depth += nb($0, "{") - nb($0, "}")
    if ($0 ~ /^[[:space:]]*server[[:space:]]/) {
      t = $0; sub(/^[[:space:]]*server[[:space:]]+/, "", t); sub(/[;[:space:]].*$/, "", t); sub(/:.*$/, "", t)
      if (t != "") print t
    }
    if (depth <= 0) inblk = 0
  }
' "$CONF" | tr -d '\r' | grep . | LC_ALL=C sort -u || true)"

n_hosts="$(printf '%s\n' "$up_hosts" | grep -c . || true)"

# (2) compose 服务名集合(services: 区段下 2 空格独占键)。
svc_set="$(tr -d '\r' < "$CF" | awk '
  /^services:[[:space:]]*$/ { insvc = 1; next }
  /^[a-zA-Z]/               { insvc = 0 }
  insvc && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { s = $0; sub(/^  /, "", s); sub(/:.*/, "", s); print s }
' | LC_ALL=C sort -u || true)"

n_svc="$(printf '%s\n' "$svc_set" | grep -c . || true)"

echo "-- C-UPSTREAM: nginx upstream backend host ∈ compose service names --"
echo "     nginx upstream backend host(s): $(printf '%s ' $up_hosts)"
echo "     compose defines $n_svc service(s)"

# 反真空:两侧都必须真解析到内容。
if [[ "${n_hosts:-0}" -eq 0 ]]; then
  echo "  FAIL extracted 0 upstream backend host(s) from $CONF (no upstream / parser broke — refusing to pass vacuously)" >&2
  rc=1
fi
if [[ "${n_svc:-0}" -eq 0 ]]; then
  echo "  FAIL extracted 0 service name(s) from $CF (parser broke — refusing to pass vacuously)" >&2
  rc=1
fi

if [[ "${n_hosts:-0}" -gt 0 && "${n_svc:-0}" -gt 0 ]]; then
  missing=""
  while IFS= read -r h; do
    [[ -z "$h" ]] && continue
    if ! printf '%s\n' "$svc_set" | grep -qxF "$h"; then
      missing="${missing}${h}"$'\n'
    fi
  done <<< "$up_hosts"
  if [[ -n "$missing" ]]; then
    echo "  FAIL C-UPSTREAM upstream backend host(s) are NOT compose services (nginx will 502 — compose rename/delete drift):" >&2
    printf '%s' "$missing" | sed -E '/^$/d; s/^/           orphan upstream host: /' >&2
    rc=1
  else
    echo "  PASS C-UPSTREAM all $n_hosts upstream backend host(s) map to a compose service"
  fi
fi

if [[ $rc -eq 0 ]]; then echo "nginx-compose-upstream-consistency-lint: PASS"; else echo "nginx-compose-upstream-consistency-lint: FAIL" >&2; fi
exit $rc
