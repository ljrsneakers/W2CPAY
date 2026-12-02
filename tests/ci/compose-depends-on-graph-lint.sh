#!/usr/bin/env bash
# =============================================================================
# tests/ci/compose-depends-on-graph-lint.sh — compose depends_on 依赖图 / lint
# =============================================================================
# 为什么存在 / why
#   docker-compose.yml 里 39 个 `depends_on:` 块构成一张服务依赖图(今日 50 条边)。
#   两个必须成立的图性质,今日皆真却【零门强制】:
#     · DEP-EXIST:每个 `depends_on:` 目标都是 `services:` 里真实定义的服务。若某服务
#       被重命名/删除而某处 depends_on 仍指旧名 → `docker compose up <profile>` 报
#       "depends on undefined service" 而失败。
#     · DEP-ACYCLIC:依赖图无环。一个环 → compose 无法确定启动顺序 → 死锁/拒绝启动。
#
#   现状缺口(本门补齐)—— `docker compose config` 【profile 盲】:run.sh:108 的
#     `docker compose --env-file .env.example config --quiet` 只渲染默认/活动 profile
#     的服务,本仓 43 服务中 32 个带 `profiles:` 被整体排除 → 其 depends_on 指向被删/
#     改名服务、或纯落在 profiled 服务间的环,config 一律视而不见(绿),直到真正
#     `compose up --profile <x>` 才炸。finality-exact-paid-cutover 链(repair→foundation
#     →exact-paid-logins→authority→cutover→coordinator)全在 profiled 服务里,正是此类
#     盲区。既有 compose 门无一构建/检查依赖图:
#     · compose-orchestration-lint.sh —— 只判每个 depends_on 块的【条件形式】(map 且带
#       condition),从不记录目标名、从不关联块与块之间 → 不查存在性、不查环。
#     · compose-healthcheck-dependency-lint.sh —— 只对 `condition: service_healthy` 的目标
#       查其自身是否定义 healthcheck;33 条 `service_completed_successfully` 边(7 个不同
#       目标 migrate / provision-runtime-logins / migrate-foundation / ...)从不被检查存在性,
#       且从不判环。
#     · reference-closure / build-path / metrics-isolation / hardening / secret-hygiene ——
#       从不解析 depends_on 图结构。
#   故 "depends_on 指向不存在服务" 与 "依赖图有环" 此前零门覆盖。
#
#   不变量:
#     DEP-EXIST:∀ depends_on 目标 ∈ 服务集。
#     DEP-ACYCLIC:边集(a 依赖 b ⇒ a→b)经 Kahn sink-peel 后无残留(DAG)。
#     反空洞:0 服务 → FAIL;0 边 → FAIL(解析器崩,拒绝空过)。
#
#   本门 profile-无关(静态读全文件,不经 docker),不校验条件形式(orchestration 已覆盖)、
#   不碰 55-57 / schema54。
#
# 用法 / usage
#   tests/ci/compose-depends-on-graph-lint.sh
#
# 退出码:任一目标未定义 或 存在环 → 非零(红);全定义且无环 → 0(绿)。
#
# 实现约束:纯 bash + awk,无需 docker,永远真跑。locale 安全(只用 grep -E/-F,绝不
#   grep -P);tr -d '\r' 兼容 CRLF。depends_on 支持块式(`- name` / `name:`)、内联 map
#   `{a: {...}}`、内联 list `[a, b]`。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

COMPOSE="docker-compose.yml"
echo "compose-depends-on-graph-lint: checking DEP-EXIST + DEP-ACYCLIC on $COMPOSE depends_on graph"

rc=0

if [[ ! -s "$COMPOSE" ]]; then
  echo "  FAIL required file missing/empty: $COMPOSE (refusing to pass vacuously)" >&2
  echo "compose-depends-on-graph-lint: FAIL" >&2; exit 1
fi

# ---- 服务集(services: 下 2 空格裸键)----
mapfile -t svcs < <(tr -d '\r' < "$COMPOSE" | awk '
  /^services:[[:space:]]*$/{ins=1;next}
  /^[^[:space:]#]/{ if($0 !~ /^services:/) ins=0 }
  ins && /^  [A-Za-z0-9_.-]+:[[:space:]]*$/ { s=$0; sub(/^  /,"",s); sub(/:.*/,"",s); print s }
' | LC_ALL=C sort -u)
nsvc=${#svcs[@]}
if [[ $nsvc -eq 0 ]]; then
  echo "  FAIL parsed 0 services under services: (parser broke — refusing to pass vacuously)" >&2
  echo "compose-depends-on-graph-lint: FAIL" >&2; exit 1
fi
echo "  discovered $nsvc service(s)"

# 服务集 → 关联数组
declare -A SVC=()
for s in "${svcs[@]}"; do SVC["$s"]=1; done

# ---- 边集(a 依赖 b ⇒ 输出 "a b")----
mapfile -t edges < <(tr -d '\r' < "$COMPOSE" | awk '
  function ind(s,  i,n){n=0;for(i=1;i<=length(s);i++){if(substr(s,i,1)==" ")n++;else break}return n}
  /^services:[[:space:]]*$/{insvc=1;next}
  /^[^[:space:]#]/{ if($0 !~ /^services:/) insvc=0 }
  {
    raw=$0; t=raw; sub(/^[[:space:]]+/,"",t); sub(/[[:space:]]+$/,"",t)
    if(t=="" || t ~ /^#/) next
    if(!insvc) next
    n=ind(raw)
    # 2 空格裸服务键:切换当前服务,结束 depends_on
    if(n==2 && t ~ /^[A-Za-z0-9_.-]+:[[:space:]]*$/){ cur=t; sub(/:.*/,"",cur); indep=0; next }
    if(t ~ /^depends_on:/){
      indep=1; dind=n
      rest=t; sub(/^depends_on:[[:space:]]*/,"",rest)
      if(rest ~ /^[[{]/){                         # 内联 map / list
        g=rest; gsub(/[][{}]/,"",g); m=split(g,a,",")
        for(i=1;i<=m;i++){x=a[i]; sub(/:.*/,"",x); gsub(/[[:space:]]/,"",x); if(x!="" && cur!="") print cur" "x}
        indep=0
      }
      next
    }
    if(indep){
      if(n<=dind){ indep=0
        if(n==2 && t ~ /^[A-Za-z0-9_.-]+:[[:space:]]*$/){ cur=t; sub(/:.*/,"",cur) }
      } else {
        x=t; if(x ~ /^- /) sub(/^- /,"",x)
        sub(/:.*/,"",x); gsub(/[[:space:]]/,"",x)
        if(x!="" && x!="condition" && x!="restart" && x!="required" && cur!="") print cur" "x
      }
    }
  }
' | LC_ALL=C sort -u)
nedge=${#edges[@]}
if [[ $nedge -eq 0 ]]; then
  echo "  FAIL parsed 0 depends_on edges (parser broke — refusing to pass vacuously)" >&2
  echo "compose-depends-on-graph-lint: FAIL" >&2; exit 1
fi
echo "  parsed $nedge depends_on edge(s)"

# ---- DEP-EXIST:每个目标 ∈ 服务集 ----
echo "-- DEP-EXIST: every depends_on target is a defined service --"
exist_bad=0
for e in "${edges[@]}"; do
  to="${e##* }"
  if [[ -z "${SVC[$to]:-}" ]]; then
    from="${e%% *}"
    echo "  FAIL '$from' depends_on '$to' but '$to' is not a defined service under services:" >&2
    exist_bad=$((exist_bad+1)); rc=1
  fi
done
[[ $exist_bad -eq 0 ]] && echo "  PASS all $nedge edge target(s) resolve to a defined service"

# ---- DEP-ACYCLIC:Kahn sink-peel(仅当存在性通过才有意义,但独立执行也安全)----
echo "-- DEP-ACYCLIC: depends_on graph is a DAG (no cycle) --"
cyc_verdict="$(printf '%s\n' "${edges[@]}" | awk '
  { a[NR]=$1; b[NR]=$2; ne=NR; nodes[$1]=1; nodes[$2]=1 }
  END{
    total=0; for(x in nodes)total++
    removed=0; changed=1
    while(changed){
      changed=0
      for(x in nodes){ if(!gone[x]) outdeg[x]=0 }
      for(i=1;i<=ne;i++){ if(!edel[i] && !gone[a[i]] && !gone[b[i]]) outdeg[a[i]]++ }
      for(x in nodes){ if(!gone[x] && outdeg[x]==0){ gone[x]=1; removed++; changed=1 } }
      for(i=1;i<=ne;i++){ if(!edel[i] && gone[b[i]]) edel[i]=1 }
    }
    rem=0; for(i=1;i<=ne;i++) if(!edel[i]) rem++
    if(removed==total && rem==0) print "DAG"
    else{
      msg="CYCLE"
      for(i=1;i<=ne;i++) if(!edel[i]) msg=msg " " a[i] "->" b[i]
      print msg
    }
  }
')"
if [[ "$cyc_verdict" == DAG ]]; then
  echo "  PASS depends_on graph is acyclic"
else
  echo "  FAIL depends_on graph has a cycle; edges still in cycle: ${cyc_verdict#CYCLE }" >&2
  rc=1
fi

if [[ $rc -eq 0 ]]; then echo "compose-depends-on-graph-lint: PASS"; else echo "compose-depends-on-graph-lint: FAIL" >&2; fi
exit $rc
