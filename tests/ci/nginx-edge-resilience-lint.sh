#!/usr/bin/env bash
# =============================================================================
# tests/ci/nginx-edge-resilience-lint.sh — nginx 边缘弹性/抗滥用不变量 / lint
# =============================================================================
# 为什么存在 / why
#   deploy/nginx/nginx.conf(唯一对外反代)与 deploy/web/default.conf(静态资产)承载
#   另一组【与 nginx-edge-hardening 正交】的边缘姿态:它们不是"信任边界白名单/TLS
#   协议/安全头/敏感端点限流"(那四条由 nginx-edge-hardening 的 E1-E4 守),而是【抗
#   资源滥用 + 签名保真 + 版本隐藏】这一族 —— 每一条都在【覆盖一个不安全的 nginx 默认
#   值】,任何一条被无意删除都会静默回落到危险默认:
#
#     H1 merge_slashes off —— nginx 默认 merge_slashes ON,会把 `//` 归一化。商户 HMAC
#        对【原始未归一化的 request target】签名(见 nginx.conf 内注释);一旦归一化开启,
#        被代理到 API 的 URI 与签名对象不一致 → 签名校验假阴/被绕过。资金语义关键。
#
#     H2 server_tokens off(每个 server 块,两文件)—— 默认 ON 会在响应头/错误页泄露
#        nginx 版本,给攻击者版本指纹。本门逐 server 块校验(而非文件级 presence),其价值
#        正是抓"新增了一个 server 块却忘了关 server_tokens"。
#
#     H3 ssl_session_tickets off —— 默认 ON 的会话票据在密钥不轮换时会削弱前向保密(PFS)。
#        关闭票据以保 PFS。(nginx-edge-hardening E2 只钉协议下限 TLSv1.2/1.3,不涉票据。)
#
#     H4 limit_conn(并发连接帽)—— 声明 `limit_conn_zone ... zone=<名>` 并在某处 apply
#        `limit_conn <名> <N>`。这是【每 IP 并发连接数】上限(抗 slowloris/连接耗尽),
#        与 E4 的 `limit_req`(每秒【请求速率】)是两个不同指令、两种不同滥用面,不重叠。
#
#     H5 慢速攻击超时三件套 —— client_header_timeout / client_body_timeout / send_timeout
#        必须显式设置。nginx 默认三者皆 60s,足以被 slowloris/slow-read 拖住连接;显式
#        设置(本仓 10s/10s/15s)即"覆盖了危险默认"。本门只校验【显式设置】(directive
#        存在),不钉具体秒数(具体阈值属容量调参,钉死会误伤合法调整)。
#
#   本门纯文本静态判定(无需 nginx -t / 证书 / DNS),即时得出结论,不硬编码 zone 名
#   (H4 动态抽取声明的 conn-zone 名再验 apply)。与姊妹门分工清晰:
#     nginx-edge-hardening(E1-E4:白名单/TLS 协议/安全头/敏感限流)
#     nginx-metrics-isolation(/metrics 不被反代到外网)
#     compose-metrics-isolation(compose 侧宿主端口发布面)
#   本门守【抗滥用 + 签名保真 + 版本隐藏】,与上述四条正交、零重叠。
#
# 用法 / usage
#   tests/ci/nginx-edge-resilience-lint.sh
#
# 退出码:任一不变量失败 / 反真空触发 → 非零(红);全绿 → 0。
#   拒绝空洞通过:任一目标配置缺失/不可读 → FAIL;某文件枚举到 0 个 server 块(块解析
#   器坏)→ FAIL;H4 声明到 0 个 conn-zone → FAIL。
#
# 实现约束 / constraints(与 nginx-edge-hardening 同风格)
#   纯 bash + coreutils(grep/awk/sed),无需 nginx/docker/证书,永远真跑(hermetic)。
#   locale 安全:【绝不用 grep -P】(本机报 "supports only unibyte and UTF-8 locales"),
#   一律 grep -E / grep -F / [[:space:]]。server 块边界【按花括号深度】逐字符计数判定
#   (内嵌 location/if 的 `{ }` 不会提前截断)。读取以 tr -d '\r' 兼容 CRLF,管道 || true
#   兜底防 pipefail 误杀。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PROXY="deploy/nginx/nginx.conf"     # 唯一对外反代(H1/H3/H4/H5 + H2 的两块)
WEB="deploy/web/default.conf"       # 静态资产 server(仅参与 H2)

echo "nginx-edge-resilience-lint: checking edge resilience / anti-abuse invariants (H1-H5)"

# 反真空:两目标配置必须可读。
for f in "$PROXY" "$WEB"; do
  if [[ ! -r "$f" ]]; then
    echo "  FAIL $f is missing or unreadable (refusing to pass vacuously)" >&2
    echo "nginx-edge-resilience-lint: FAIL" >&2; exit 1
  fi
done

rc=0

# per_file_server_tokens <conf> —— 逐 server 块产出 "SRV <has_server_tokens_off>",
# 末行产出 "COUNT <n>"。块边界按花括号深度累计(server { 行使 depth=1,归 0 收尾)。
per_file_server_tokens() {
  awk '
    function nb(s, ch,   n, i) { n = 0; for (i = 1; i <= length(s); i++) if (substr(s, i, 1) == ch) n++; return n }
    $0 ~ /^[[:space:]]*server[[:space:]]*[{]/ && inblk == 0 { inblk = 1; depth = 0; has = 0 }
    inblk == 1 {
      if ($0 ~ /^[[:space:]]*server_tokens[[:space:]]+off[[:space:]]*;/) has = 1
      depth += nb($0, "{") - nb($0, "}")
      if (depth <= 0) { print "SRV " has; cnt++; inblk = 0 }
    }
    END { print "COUNT " cnt + 0 }
  ' "$1" | tr -d '\r'
}

# -----------------------------------------------------------------------------
# H1 — merge_slashes off(nginx.conf 内至少一处;签名保真所在的反代 server)。
# -----------------------------------------------------------------------------
echo "-- H1: merge_slashes off (HMAC-signed request target must not be normalized) --"
if grep -qE '^[[:space:]]*merge_slashes[[:space:]]+off[[:space:]]*;' "$PROXY"; then
  echo "  PASS H1 merge_slashes off present in $PROXY"
else
  echo "  FAIL H1 no 'merge_slashes off;' in $PROXY — nginx default ON would normalize signed URIs and break HMAC verification" >&2
  rc=1
fi

# -----------------------------------------------------------------------------
# H2 — server_tokens off 在【每个】server 块(两文件)。逐块校验 + 反真空(每文件 >0 块)。
# -----------------------------------------------------------------------------
echo "-- H2: server_tokens off in every server block (both configs) --"
h2_ok=1
for f in "$PROXY" "$WEB"; do
  summary="$(per_file_server_tokens "$f" || true)"
  cnt="$(printf '%s\n' "$summary" | sed -nE 's/^COUNT //p' | tail -n1)"
  if [[ "${cnt:-0}" -eq 0 ]]; then
    echo "  FAIL H2 enumerated 0 server block(s) in $f (block parser broke? refusing to pass vacuously)" >&2
    h2_ok=0; rc=1; continue
  fi
  missing="$(printf '%s\n' "$summary" | grep -c '^SRV 0' || true)"
  if [[ "${missing:-0}" -ne 0 ]]; then
    echo "  FAIL H2 $missing of $cnt server block(s) in $f lack 'server_tokens off;' (version disclosure)" >&2
    h2_ok=0; rc=1
  else
    echo "  ok   H2 all $cnt server block(s) in $f have server_tokens off"
  fi
done
[[ $h2_ok -eq 1 ]] && echo "  PASS H2 every server block (both configs) sets server_tokens off"

# -----------------------------------------------------------------------------
# H3 — ssl_session_tickets off(反代 server;PFS 保护)。
# -----------------------------------------------------------------------------
echo "-- H3: ssl_session_tickets off (protect forward secrecy) --"
if grep -qE '^[[:space:]]*ssl_session_tickets[[:space:]]+off[[:space:]]*;' "$PROXY"; then
  echo "  PASS H3 ssl_session_tickets off present in $PROXY"
else
  echo "  FAIL H3 no 'ssl_session_tickets off;' in $PROXY — default-ON tickets can undermine PFS" >&2
  rc=1
fi

# -----------------------------------------------------------------------------
# H4 — limit_conn 并发连接帽:动态抽取声明的 conn-zone 名,再验其被 apply。
#      与 E4 的 limit_req(请求速率)正交:limit_conn 限【并发连接数】。
# -----------------------------------------------------------------------------
echo "-- H4: a limit_conn_zone is declared and applied (per-IP concurrent-connection cap) --"
conn_zones="$(grep -E '^[[:space:]]*limit_conn_zone[[:space:]]' "$PROXY" | tr -d '\r' \
  | sed -E 's/.*zone=//; s/[[:space:]:;].*$//' | grep . || true)"
if [[ -z "$conn_zones" ]]; then
  echo "  FAIL H4 no 'limit_conn_zone ... zone=<name>' declared (connection-exhaustion cap undefined; refusing to pass vacuously)" >&2
  rc=1
else
  h4_applied=0
  while IFS= read -r z; do
    [[ -z "$z" ]] && continue
    if grep -qE "^[[:space:]]*limit_conn[[:space:]]+${z}[[:space:]]+[0-9]+" "$PROXY"; then
      h4_applied=1
      echo "  ok   H4 conn-zone '$z' declared and applied (limit_conn $z <N>)"
    fi
  done <<< "$conn_zones"
  if [[ $h4_applied -eq 1 ]]; then
    echo "  PASS H4 a declared limit_conn zone is applied with a numeric cap"
  else
    echo "  FAIL H4 declared conn-zone(s) [$(printf '%s' "$conn_zones" | tr '\n' ' ')] but none is applied via 'limit_conn <zone> <N>'" >&2
    rc=1
  fi
fi

# -----------------------------------------------------------------------------
# H5 — 慢速攻击超时三件套显式设置(覆盖 nginx 60s 危险默认)。
# -----------------------------------------------------------------------------
echo "-- H5: slow-attack timeouts explicitly set (client_header/body + send) --"
h5_ok=1
for d in client_header_timeout client_body_timeout send_timeout; do
  if grep -qE "^[[:space:]]*${d}[[:space:]]+[0-9]" "$PROXY"; then
    echo "  ok   H5 $d explicitly set"
  else
    echo "  FAIL H5 no '$d' directive in $PROXY — falls back to nginx's 60s default (slowloris/slow-read exposure)" >&2
    h5_ok=0; rc=1
  fi
done
[[ $h5_ok -eq 1 ]] && echo "  PASS H5 client_header_timeout + client_body_timeout + send_timeout all explicitly set"

if [[ $rc -eq 0 ]]; then
  echo "nginx-edge-resilience-lint: PASS"
else
  echo "nginx-edge-resilience-lint: FAIL" >&2
fi
exit $rc
