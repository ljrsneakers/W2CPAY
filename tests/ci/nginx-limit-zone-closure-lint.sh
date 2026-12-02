#!/usr/bin/env bash
# =============================================================================
# tests/ci/nginx-limit-zone-closure-lint.sh — nginx 限流 zone 引用→定义闭合 / lint
# =============================================================================
# 为什么存在 / why
#   nginx 的 `limit_req zone=X` 与 `limit_conn X N` 都【引用】一个由 `limit_req_zone
#   ...zone=X;` / `limit_conn_zone ...zone=X;` 在 `http{}` 上下文里定义的共享内存 zone。
#   若某引用的 zone 名未定义(定义端重命名/删除,或引用端拼错),nginx 启动即
#   `[emerg] unknown limit_req_zone "X"` / `unknown limit_conn_zone "X"` 并【拒绝启动】——
#   对本支付网关的唯一入口 = 整体入站中断(总停机)。这是经典 "asserted-but-unenforced"
#   的符号解析闭合:今日 3 定义 / 7 引用全闭合,却无门跨全 zone 强制。
#
#   不变量(两个独立命名空间,limit_req 与 limit_conn 各自成域,不跨引用):
#     Z-REQ :∀ `limit_req zone=X` 引用 ⇒ X ∈ 同文件 `limit_req_zone ...zone=X` 定义集。
#     Z-CONN:∀ `limit_conn X N` 引用(位置式,首参=zone)⇒ X ∈ 同文件 `limit_conn_zone
#             ...zone=X` 定义集。
#     反空洞:全文件累计 0 定义 或 0 引用 → FAIL(解析器崩 / 限流被整体移除,拒绝空过)。
#
#   零重叠(读毕 4 个既有 nginx 门,逐一确认互斥):
#     · nginx-edge-hardening E4 —— 只硬编码校验【一个】zone `api_sensitive`【存在】且某
#       location 同时挂它 + 16k body 帽;从不校验任意 `limit_req zone=X` 引用可解析,
#       故引用端拼错 `api_generl` 直接漏过 E4。
#     · nginx-edge-resilience H4 —— 只对 `limit_conn_zone` 做【定义→被用】存在("某个被
#       应用"),从不查反向(每个 `limit_conn X N` 引用 X 是否已定义),且【从不碰
#       limit_req】。
#     · nginx-compose-upstream-consistency —— 只查 upstream 后端主机 ∈ compose 服务(nginx→
#       compose),无 limit zone 逻辑。
#     · nginx-metrics-isolation —— 只查 /metrics exact-deny + 兜底 default-deny,无 limit 逻辑。
#     故 "全 zone 的引用→定义闭合(双命名空间、双向)" 此前零门覆盖。
#
#   本门静态读 nginx conf,不经 docker,永远真跑;不碰 55-57 / schema54。
#
# 用法 / usage
#   tests/ci/nginx-limit-zone-closure-lint.sh
#
# 退出码:任一 limit_req/limit_conn 引用未解析到同文件定义 → 非零(红);全闭合 → 0(绿)。
#
# 实现约束:纯 bash + grep -E/sed,无需 docker。locale 安全(绝不 grep -P);tr -d '\r'
#   兼容 CRLF。剥离注释(`#` 起,行首或前置空白);`limit_req[[:space:]]` / `limit_conn
#   [[:space:]]` 的强制空白把 `*_zone`(下划线)与 `*_status` 定向排除。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

echo "nginx-limit-zone-closure-lint: checking Z-REQ + Z-CONN (every limit_req/limit_conn zone reference resolves to a definition)"

rc=0

# ---- 枚举 nginx conf 文件(zone 命名空间是 per-文件/per-nginx-实例,故逐文件解析)----
mapfile -t confs < <(find deploy -type f -name '*.conf' 2>/dev/null | LC_ALL=C sort)
if [[ ${#confs[@]} -eq 0 ]]; then
  echo "  FAIL found 0 nginx *.conf under deploy/ (parser broke — refusing to pass vacuously)" >&2
  echo "nginx-limit-zone-closure-lint: FAIL" >&2; exit 1
fi
echo "  scanning ${#confs[@]} nginx conf file(s)"

# 剥注释 + 去 CR
strip() { tr -d '\r' < "$1" | sed -E 's/(^|[[:space:]])#.*$//'; }

total_defs=0
total_refs=0

for cf in "${confs[@]}"; do
  body="$(strip "$cf")"

  # 定义集(两命名空间)
  req_defs="$(printf '%s\n' "$body" | grep -E '^[[:space:]]*limit_req_zone[[:space:]]'  | grep -oE 'zone=[A-Za-z0-9_]+' | sed -E 's/^zone=//' | LC_ALL=C sort -u || true)"
  conn_defs="$(printf '%s\n' "$body" | grep -E '^[[:space:]]*limit_conn_zone[[:space:]]' | grep -oE 'zone=[A-Za-z0-9_]+' | sed -E 's/^zone=//' | LC_ALL=C sort -u || true)"

  # 引用集(req: zone= 形;conn: 位置式首参 + 数值 count)
  req_refs="$(printf '%s\n' "$body"  | grep -oE 'limit_req[[:space:]]+zone=[A-Za-z0-9_]+'                 | sed -E 's/.*zone=//' | LC_ALL=C sort -u || true)"
  conn_refs="$(printf '%s\n' "$body" | grep -oE 'limit_conn[[:space:]]+[A-Za-z0-9_]+[[:space:]]+[0-9]+'   | sed -E 's/limit_conn[[:space:]]+([A-Za-z0-9_]+).*/\1/' | LC_ALL=C sort -u || true)"

  nd=0; [[ -n "$req_defs" ]]  && nd=$((nd+$(printf '%s\n' "$req_defs"  | grep -c .)))
  [[ -n "$conn_defs" ]] && nd=$((nd+$(printf '%s\n' "$conn_defs" | grep -c .)))
  nr=0; [[ -n "$req_refs" ]]  && nr=$((nr+$(printf '%s\n' "$req_refs"  | grep -c .)))
  [[ -n "$conn_refs" ]] && nr=$((nr+$(printf '%s\n' "$conn_refs" | grep -c .)))
  total_defs=$((total_defs+nd)); total_refs=$((total_refs+nr))
  [[ $nd -eq 0 && $nr -eq 0 ]] && continue   # 该文件无限流指令,跳过
  echo "  -- $cf: $nd definition(s), $nr reference(s) --"

  # Z-REQ
  if [[ -n "$req_refs" ]]; then
    while IFS= read -r r; do
      [[ -z "$r" ]] && continue
      if ! printf '%s\n' "$req_defs" | grep -qxF "$r"; then
        echo "  FAIL Z-REQ '$cf': 'limit_req zone=$r' references an undefined req-zone (no matching 'limit_req_zone ...zone=$r')" >&2
        rc=1
      else
        echo "     ok  limit_req zone=$r -> defined"
      fi
    done <<< "$req_refs"
  fi

  # Z-CONN
  if [[ -n "$conn_refs" ]]; then
    while IFS= read -r r; do
      [[ -z "$r" ]] && continue
      if ! printf '%s\n' "$conn_defs" | grep -qxF "$r"; then
        echo "  FAIL Z-CONN '$cf': 'limit_conn $r <N>' references an undefined conn-zone (no matching 'limit_conn_zone ...zone=$r')" >&2
        rc=1
      else
        echo "     ok  limit_conn $r -> defined"
      fi
    done <<< "$conn_refs"
  fi
done

echo "  totals: $total_defs zone definition(s), $total_refs zone reference(s)"

# ---- 反空洞 ----
if [[ $total_refs -eq 0 || $total_defs -eq 0 ]]; then
  echo "  FAIL extracted $total_defs definition(s) / $total_refs reference(s) across ${#confs[@]} conf(s) (parser broke or rate-limiting removed — refusing to pass vacuously)" >&2
  echo "nginx-limit-zone-closure-lint: FAIL" >&2; exit 1
fi

[[ $rc -eq 0 ]] && echo "  PASS all $total_refs zone reference(s) resolve to a same-file definition"

if [[ $rc -eq 0 ]]; then echo "nginx-limit-zone-closure-lint: PASS"; else echo "nginx-limit-zone-closure-lint: FAIL" >&2; fi
exit $rc
