#!/usr/bin/env bash
# =============================================================================
# tests/ci/compose-healthcheck-dependency-lint.sh — service_healthy 依赖闭合 / lint
# =============================================================================
# 为什么存在 / why
#   docker-compose.yml 用 `depends_on: { <svc>: { condition: service_healthy } }`
#   把"依赖已【健康】"钉进启动图(compose-orchestration 的 O-DEPCOND 已强制每个
#   depends_on 都用条件形式)。但【条件形式本身】并不保证被依赖的服务【真的定义了
#   healthcheck:】—— 若某服务被 `condition: service_healthy` 引用、自己却没有
#   healthcheck 块,docker compose 会【永久等待一个永不到来的健康状态】:依赖方
#   永远不启动,整栈静默挂起。这不是解析期错误(compose 语法合法),而是运行时
#   死锁 —— 对资金栈是灾难(api 等 redis、nginx 等 api/admin-web/checkout-web、
#   migrate 等 postgres,任一目标丢了 healthcheck 就是整个部署起不来)。
#
#   不变量 HC-DEP:docker-compose.yml 中,凡被任一 depends_on 以
#   `condition: service_healthy` 引用的服务,其自身服务块必须定义 `healthcheck:`
#   (无论是内联块还是 `healthcheck: *anchor` 别名)。今日 5 个被引用目标
#   (postgres/redis/api/admin-web/checkout-web)全部定义了 healthcheck。
#
#   与既有 compose-*-lint 严格正交、零重叠:
#     compose-orchestration(O-DEPCOND 查 depends_on 是否【条件形式】/ O-ESCAPE 逃逸键)
#       —— 它【从不校验 service_healthy 目标是否真有 healthcheck】,只看 depends_on
#       的语法形态。本门补上【健康依赖的闭合性】这条被其漏掉的运行时不变量。
#     compose-hardening(网络 / 锚 / schema 钉)、compose-metrics-isolation(ports)、
#     compose-secret-hygiene(env 值明文)—— 无一读 healthcheck / service_healthy。
#
# 用法 / usage
#   tests/ci/compose-healthcheck-dependency-lint.sh
#
# 退出码:任一 service_healthy 目标缺 healthcheck → 非零(红);全闭合 → 0(绿)。
#   拒绝空洞:文件缺失/空、或解析到 0 个 service_healthy 引用(解析子失效/格式漂移)
#   → 大声 FAIL。
#
# 实现约束:纯 bash + awk,无需 docker,永远真跑(纯文本解析)。locale 安全(只用
#   grep -E,绝不用 grep -P);tr -d '\r' 兼容 CRLF;|| true 兜底 pipefail。awk 按
#   缩进跟踪 services: 区段与 depends_on 子块,把 healthcheck 归属到其所在 2 空格
#   服务、把 service_healthy 归属到其所在 depends_on 子键(块式与内联 {} 两形式)。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CF="docker-compose.yml"
echo "compose-healthcheck-dependency-lint: checking HC-DEP (every service_healthy target defines a healthcheck) in $CF"

rc=0

# 反真空:文件存在且非空。
if [[ ! -f "$CF" ]]; then
  echo "  FAIL required file missing: $CF (refusing to pass vacuously)" >&2
  echo "compose-healthcheck-dependency-lint: FAIL" >&2; exit 1
fi
if [[ ! -s "$CF" ]]; then
  echo "  FAIL $CF is empty (refusing to pass vacuously)" >&2
  echo "compose-healthcheck-dependency-lint: FAIL" >&2; exit 1
fi

# awk 一趟扫描,产出两类记录:
#   HC   <svc>   —— 服务 <svc> 在其 2 空格服务块内定义了 healthcheck:(块或 *alias)
#   NEED <svc>   —— 服务 <svc> 被某 depends_on 以 condition: service_healthy 引用
# 仅统计 services: 区段内的 2 空格服务键(排除 volumes:/networks:/secrets: 下的 2
# 空格键与顶层 x-* 锚)。depends_on 子块按缩进跟踪:块式 `svc:\n condition: ...`
# 与内联 `svc: {condition: service_healthy}` 均支持。
out="$(tr -d '\r' < "$CF" | awk '
  function indent(s,   i){ i=0; while (substr(s,i+1,1)==" ") i++; return i }
  BEGIN { insvc=0; cursvc=""; indep=0; depind=0; curdep="" }
  {
    line=$0
    if (line ~ /^[[:space:]]*#/) next          # 整行注释
    if (line ~ /^[[:space:]]*$/) next          # 空行
    ind = indent(line)

    # 0 缩进:顶层区段边界。仅 services: 开启服务区段;任何其它 0 缩进键关闭之。
    if (ind == 0) {
      if (line ~ /^services:[[:space:]]*$/) insvc=1; else insvc=0
      cursvc=""; indep=0; curdep=""
      next
    }
    if (!insvc) next

    # 若身处 depends_on 子块且缩进回退到 <= 块键缩进,则关闭子块(继续处理本行)。
    if (indep && ind <= depind) { indep=0; curdep="" }

    # 2 空格服务键(独占一行、以冒号结尾)。
    if (ind == 2 && line ~ /^  [A-Za-z0-9_-]+:[[:space:]]*$/) {
      cursvc=line; sub(/^[[:space:]]+/,"",cursvc); sub(/:.*$/,"",cursvc)
      indep=0; curdep=""
      next
    }

    # 身处 depends_on 子块内(缩进 > 块键缩进)。
    if (indep && ind > depind) {
      if (line ~ /condition:[[:space:]]*service_healthy/) {
        if (line ~ /\{/) {                          # 内联 svc: {condition: service_healthy}
          k=line; sub(/^[[:space:]]+/,"",k); sub(/:.*$/,"",k)
          if (k != "") print "NEED " k
        } else if (curdep != "") {                  # 块式 svc: 后独立的 condition 行
          print "NEED " curdep
        }
        next
      }
      # 块式依赖子键 `svc:`(独占一行)记为当前 curdep。
      if (line ~ /^[[:space:]]+[A-Za-z0-9_-]+:[[:space:]]*$/) {
        k=line; sub(/^[[:space:]]+/,"",k); sub(/:.*$/,"",k); curdep=k; next
      }
      # 内联其它 condition(service_started/completed):记 curdep 但不产 NEED。
      if (line ~ /^[[:space:]]+[A-Za-z0-9_-]+:[[:space:]]*\{/) {
        k=line; sub(/^[[:space:]]+/,"",k); sub(/:.*$/,"",k); curdep=k; next
      }
      next
    }

    # healthcheck 声明(块或 *alias),归属当前 2 空格服务。
    if (line ~ /^[[:space:]]+healthcheck:/) {
      if (cursvc != "") print "HC " cursvc
      next
    }

    # depends_on 块起始(键独占一行)。
    if (line ~ /^[[:space:]]+depends_on:[[:space:]]*$/) {
      indep=1; depind=ind; curdep=""
      next
    }
    # depends_on 内联整映射(整块写在一行):逐个抽取 service_healthy 目标。
    if (line ~ /^[[:space:]]+depends_on:.*condition:[[:space:]]*service_healthy/) {
      tmp=line
      while (match(tmp, /[A-Za-z0-9_-]+:[[:space:]]*\{[[:space:]]*condition:[[:space:]]*service_healthy/)) {
        seg=substr(tmp, RSTART, RLENGTH); k=seg; sub(/:.*$/,"",k)
        if (k != "") print "NEED " k
        tmp=substr(tmp, RSTART+RLENGTH)
      }
      next
    }
  }
')"

# 去重收集 HC 集与 NEED 集。
hc_set="$(printf '%s\n' "$out" | sed -nE 's/^HC (.+)$/\1/p' | sort -u || true)"
need_set="$(printf '%s\n' "$out" | sed -nE 's/^NEED (.+)$/\1/p' | sort -u || true)"

n_hc="$(printf '%s\n' "$hc_set" | grep -c . || true)"
n_need="$(printf '%s\n' "$need_set" | grep -c . || true)"

echo "-- HC-DEP: services referenced by 'condition: service_healthy' must define a healthcheck --"
echo "     parsed $n_need service_healthy target(s); $n_hc service(s) define a healthcheck"

# 反真空:必须真解析到 service_healthy 引用(否则解析子失效 / 格式漂移)。
if [[ "${n_need:-0}" -eq 0 ]]; then
  echo "  FAIL parsed 0 'condition: service_healthy' references — parser broke / format drift (refusing to pass vacuously)" >&2
  rc=1
else
  missing=""
  while IFS= read -r svc; do
    [[ -z "$svc" ]] && continue
    if ! printf '%s\n' "$hc_set" | grep -qxF "$svc"; then
      missing="${missing}${svc}"$'\n'
    fi
  done <<< "$need_set"
  if [[ -n "$missing" ]]; then
    echo "  FAIL HC-DEP some service_healthy target defines no healthcheck (docker compose will hang forever waiting on health):" >&2
    printf '%s' "$missing" | sed -E '/^$/d; s/^/           depends-on target without healthcheck: /' >&2
    rc=1
  else
    echo "  PASS HC-DEP all $n_need service_healthy target(s) define a healthcheck"
  fi
fi

if [[ $rc -eq 0 ]]; then echo "compose-healthcheck-dependency-lint: PASS"; else echo "compose-healthcheck-dependency-lint: FAIL" >&2; fi
exit $rc
