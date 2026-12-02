#!/usr/bin/env bash
# =============================================================================
# tests/ci/compose-reference-closure-lint.sh — compose 引用闭合性 / lint
# =============================================================================
# 为什么存在 / why
#   docker-compose.yml 里每个服务对 secret / network / (named) volume 的引用,必须
#   在文件【顶层】的 `secrets:` / `networks:` / `volumes:` 段有对应定义。一个指向
#   未定义 secret/network/named-volume 的服务引用,会让 `docker compose up` 直接报
#   "service X refers to undefined secret/network/volume Y" 而拒启。今日全闭合:
#     顶层定义 SECDEF=40 / NETDEF=16 / VOLDEF=2(postgres_data, redis_data);
#     service 级引用全部 resolve(named volume 今日仅 postgres_data / redis_data,
#     其余卷条目皆 bind `/…`|`./…` 或 `type: bind` = 不需定义,跳过)。
#
#   现状缺口(本门补齐)—— 权威校验器【profile 盲区】:
#     · run.sh:108 `docker compose --env-file .env.example config --quiet` 确会对
#       【未定义引用】报错,但它只渲染【默认 / 活动 profile】的服务;本仓 32 个服务带
#       `profiles:`(仅 opt-in 时激活),config 把它们【整体排除】出渲染 →这些服务里
#       悬空的 secret/network/volume 引用 config 视而不见(本窗口已 Docker 实证:
#       inactive-profile 服务的 dangling ref 令 config 仍 exit 0)。故 34+ 个 profiled
#       服务的引用闭合性【零权威覆盖】。
#     · 5 个既有 compose 门(hardening/orchestration/secret-hygiene/healthcheck-
#       dependency/metrics-isolation)—— 各自读【定义段】或【引用形态】,但无一把
#       service 级 ref【回指】到顶层 def 做闭合。
#   即 "某服务引用一个顶层未定义的 secret/network/named-volume(尤其在 profiled 服务
#   里)" 今日【零门覆盖】—— 删/改一个顶层定义而某 profiled 服务仍引用它、或反过来
#   服务引用处拼错名字 → 各文件语法皆合法、`config`(默认 profile)绿 → opt-in 上线时
#   `compose up` 拒启。本门对【全部】服务(含 profiled)做静态闭合,补上这个盲区。
#
#   三条不变量(今日全仓零违规):
#     R-SEC  每个 service 级 secret 引用 ∈ 顶层 secrets: 定义集。
#     R-NET  每个 service 级 network 引用 ∈ 顶层 networks: 定义集。
#     R-VOL  每个 service 级【named】volume 引用 ∈ 顶层 volumes: 定义集
#            (bind `/…`|`./…`|`~…`|`$…` 与 `type: bind` 不是命名卷,不需定义 → 跳过)。
#     反空洞:三定义集全空 → FAIL(def 解析崩);service 引用总数为 0 → FAIL(ref 解析崩)。
#
# 用法 / usage
#   tests/ci/compose-reference-closure-lint.sh
#
# 退出码:任一 ref 无对应 def → 非零(红);全闭合 → 0(绿)。
#
# 实现约束:纯 bash + awk,无需 docker,永远真跑(纯文本解析,对全部 profile 一视同仁)。
#   locale 安全(只用 grep -E/-F,绝不 grep -P);tr -d '\r' 兼容 CRLF。
#   支持形态:networks list(`- name`)+ inline(`[a, b]`);secrets short(`- name`)
#   + long(`- source: name`);volumes short named(`- name:/tgt`)+ long `type: volume`
#   + source:(前向兼容,今日 0 例)。`${VAR}` 名跳过(静态不可解,防假阳)。
#   4 个顶层 anchor(x-app-*)体内均无 networks/secrets/volumes 子键(已实证)→ 32 处
#   `<<: *anchor` 合并不隐藏这三类引用,service 级引用可直接静态解析,无假阴。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CF="docker-compose.yml"
echo "compose-reference-closure-lint: checking R-SEC/R-NET/R-VOL (every service secret/network/named-volume ref resolves to a top-level definition)"

rc=0

if [[ ! -s "$CF" ]]; then
  echo "  FAIL required file missing/empty: $CF (refusing to pass vacuously)" >&2
  echo "compose-reference-closure-lint: FAIL" >&2; exit 1
fi

recs="$(tr -d '\r' < "$CF" | awk '
  function ind(s,   i,n){ n=0; for(i=1;i<=length(s);i++){ if(substr(s,i,1)==" ") n++; else break } return n }
  function parse_vol_token(x,   name){
    sub(/[[:space:]]+#.*$/,"",x); sub(/[[:space:]]+$/,"",x)
    if (x=="") return
    if (x ~ /^[\/.~$]/) return                       # bind / tmpfs / abs / ${VAR}
    name=x; sub(/:.*$/,"",name)
    if (name ~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/) print "VOLREF|" NR "|" name
  }
  function split_inline(s, kind,   g,m,a,i,x){
    g=s; gsub(/[][]/,"",g); m=split(g,a,",")
    for(i=1;i<=m;i++){ x=a[i]; gsub(/^[[:space:]]+|[[:space:]]+$/,"",x); if(x=="") continue
      if(kind=="net") print "NETREF|" NR "|" x
      else if(kind=="sec") print "SECREF|" NR "|" x
      else parse_vol_token(x) }
  }
  {
    line=$0; n=ind(line); t=line; sub(/^[[:space:]]+/,"",t); sub(/[[:space:]]+$/,"",t)
    if (t=="" || t ~ /^#/) next

    # ---- 0 缩进:顶层分派 ----
    if (n==0) {
      in_services = (t ~ /^services:/) ? 1 : 0
      if      (t ~ /^secrets:/)  def_section="secrets"
      else if (t ~ /^networks:/) def_section="networks"
      else if (t ~ /^volumes:/)  def_section="volumes"
      else def_section=""
      cur_svc=""; sub_kind=""; vpend=0
      next
    }

    # ---- 顶层定义成员(def_section 段内的 2 缩进键)----
    if (def_section!="") {
      if (n==2 && t ~ /^[A-Za-z0-9_.-]+:/) {
        dn=t; sub(/:.*$/,"",dn)
        if      (def_section=="secrets")  print "SECDEF|" NR "|" dn
        else if (def_section=="networks") print "NETDEF|" NR "|" dn
        else                              print "VOLDEF|" NR "|" dn
      }
      next                                            # def 段内不含 service ref
    }

    # ---- 仅 services 段内提取引用 ----
    if (in_services!=1) next

    # 服务边界(缩进 2)
    if (n==2 && t ~ /^[A-Za-z0-9_.-]+:/) { cur_svc=t; sub(/:.*$/,"",cur_svc); sub_kind=""; vpend=0; next }

    # 子键头(缩进 4):networks/secrets/volumes 开子块;其它键清 sub_kind
    if (n==4) {
      vpend=0
      if (t ~ /^networks:/) {
        rest=t; sub(/^networks:[[:space:]]*/,"",rest)
        if (rest ~ /^\[/) { split_inline(rest,"net"); sub_kind="" } else sub_kind="networks"
        next
      }
      if (t ~ /^secrets:/) {
        rest=t; sub(/^secrets:[[:space:]]*/,"",rest)
        if (rest ~ /^\[/) { split_inline(rest,"sec"); sub_kind="" } else sub_kind="secrets"
        next
      }
      if (t ~ /^volumes:/) {
        rest=t; sub(/^volumes:[[:space:]]*/,"",rest)
        if (rest ~ /^\[/) { split_inline(rest,"vol"); sub_kind="" } else sub_kind="volumes"
        next
      }
      sub_kind=""; next                               # environment:/build:/<<:/image:/… 清子块
    }

    # ---- 子块内(缩进 >=6)的列表/映射项 ----
    if (sub_kind=="networks" && n>=6) {
      if (t ~ /^-[[:space:]]/) { x=t; sub(/^-[[:space:]]*/,"",x); sub(/[[:space:]]+#.*$/,"",x); if(x!="") print "NETREF|" NR "|" x }
      else if (t ~ /^[A-Za-z0-9_.-]+:/) { x=t; sub(/:.*$/,"",x); print "NETREF|" NR "|" x }   # map-form
      next
    }
    if (sub_kind=="secrets" && n>=6) {
      if (t ~ /^-[[:space:]]/) {
        x=t; sub(/^-[[:space:]]*/,"",x)
        if (x ~ /^source:/) { v=x; sub(/^source:[[:space:]]*/,"",v); sub(/[[:space:]].*$/,"",v); if(v!="") print "SECREF|" NR "|" v }
        else { v=x; sub(/[[:space:]].*$/,"",v); sub(/:.*$/,"",v); if(v!="") print "SECREF|" NR "|" v }
      }
      next                                            # 8 缩进 target:/uid:/mode: 忽略
    }
    if (sub_kind=="volumes" && n>=6) {
      if (t ~ /^-[[:space:]]/) {
        x=t; sub(/^-[[:space:]]*/,"",x); vpend=0
        if (x ~ /^type:/) { ty=x; sub(/^type:[[:space:]]*/,"",ty); sub(/[[:space:]].*$/,"",ty); if(ty=="volume") vpend=1 }
        else parse_vol_token(x)
      } else if (vpend==1 && t ~ /^source:/) {
        v=t; sub(/^source:[[:space:]]*/,"",v); sub(/[[:space:]].*$/,"",v); if(v!="") print "VOLREF|" NR "|" v; vpend=0
      }
      next
    }
  }
' || true)"

# ---- 收集定义集 / 引用 ----
declare -A SEC NET VOL
nsecdef=0; nnetdef=0; nvoldef=0
while IFS='|' read -r tag ln name; do
  case "$tag" in
    SECDEF) SEC[$name]=1; nsecdef=$((nsecdef+1));;
    NETDEF) NET[$name]=1; nnetdef=$((nnetdef+1));;
    VOLDEF) VOL[$name]=1; nvoldef=$((nvoldef+1));;
  esac
done <<< "$recs"

nsecref="$(printf '%s\n' "$recs" | grep -c '^SECREF|' || true)"
nnetref="$(printf '%s\n' "$recs" | grep -c '^NETREF|' || true)"
nvolref="$(printf '%s\n' "$recs" | grep -c '^VOLREF|' || true)"
totref=$(( nsecref + nnetref + nvolref ))

echo "  parsed defs: secrets=$nsecdef networks=$nnetdef volumes=$nvoldef | refs: secrets=$nsecref networks=$nnetref named-volumes=$nvolref"

# ---- 反空洞 ----
if [[ $(( nsecdef + nnetdef + nvoldef )) -eq 0 ]]; then
  echo "  FAIL parsed 0 top-level definitions across secrets/networks/volumes (parser broke — refusing to pass vacuously)" >&2
  echo "compose-reference-closure-lint: FAIL" >&2; exit 1
fi
if [[ $totref -eq 0 ]]; then
  echo "  FAIL parsed 0 service-level secret/network/named-volume references (parser broke — refusing to pass vacuously)" >&2
  echo "compose-reference-closure-lint: FAIL" >&2; exit 1
fi

# ---- 闭合校验 ----
check() {
  local kind="$1" set_name="$2"; local tag ln name
  while IFS='|' read -r tag ln name; do
    [[ "$tag" == "$3" ]] || continue
    local -n S="$set_name"
    if [[ -z "${S[$name]:-}" ]]; then
      echo "  FAIL R-$kind: service ref '$name' at $CF:$ln has NO top-level $4 definition (dangling)" >&2
      rc=1
    fi
  done <<< "$recs"
}
echo "-- R-SEC: every service secret ref ∈ top-level secrets: --"
check SEC SEC SECREF secrets
echo "-- R-NET: every service network ref ∈ top-level networks: --"
check NET NET NETREF networks
echo "-- R-VOL: every service named-volume ref ∈ top-level volumes: --"
check VOL VOL VOLREF volumes

[[ $rc -eq 0 ]] && echo "  PASS all $totref service ref(s) resolve to a top-level definition"

if [[ $rc -eq 0 ]]; then echo "compose-reference-closure-lint: PASS"; else echo "compose-reference-closure-lint: FAIL" >&2; fi
exit $rc
