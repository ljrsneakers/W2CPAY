#!/usr/bin/env bash
# =============================================================================
# tests/ci/compose-build-path-existence-lint.sh — compose build 路径存在性 / lint
# =============================================================================
# 为什么存在 / why
#   docker-compose.yml 里每个服务的镜像都靠 `build:` 现场构建。build 引用的
#   【context 目录】与其中的【dockerfile】必须在仓库磁盘上真实存在,否则 owner 在
#   部署时 `docker compose build` 直接失败。今日引用(全部可 resolve):
#     · x-app-build 锚点(:33-35 context `.` + `Dockerfile`)被 30 个服务 `build: *app-build`
#       复用 → ./Dockerfile
#     · redis 块式(:107-109)→ ./deploy/redis/Dockerfile
#     · admin-web(:1252-1254)/ checkout-web(:1281-1283)块式 → ./Dockerfile.web
#     · nginx 块式(:1472-1474)→ ./deploy/nginx/Dockerfile
#   去重 = 4 个 distinct dockerfile,连同 context `.`,今日全部存在。env_file:今日 0 个。
#
#   现状缺口(本门补齐)—— 权威校验器有【延迟盲区】:
#     · run.sh:108 的 `docker compose --env-file .env.example config --quiet` 是权威解析器,
#       但 `docker compose config` 只做 YAML 解析 + 变量插值 + schema 校验,**不 stat
#       build context 目录、不 stat dockerfile** —— build 路径存在性被延迟到
#       `docker compose build`。故 config 通过 ≠ dockerfile 存在。(env_file 缺失 config
#       会报,但本仓 env_file=0。)
#     · dockerfile-hardening-lint —— 只校验仓根 ./Dockerfile 的【内容】,不读 compose 引用。
#     · dockerfile-fleet-hardening-lint —— `find` 从磁盘【独立发现】Dockerfile 查内容,
#       方向相反、从不读 compose 的 dockerfile: 引用;compose 指向一个不存在的路径它看不见。
#     · compose-hardening / -orchestration / -secret-hygiene / -healthcheck-dependency /
#       -metrics-isolation —— 无一 stat build/env_file 路径。
#   即 "compose 引用一个不存在的 Dockerfile / env_file" 今日【零门覆盖】—— 改目录结构 /
#   重命名 / 删 Dockerfile 而 compose 未跟 → 各文件语法皆合法、config 绿 → 部署 build 炸。
#
#   不变量 B-BUILDPATH:每个 compose `build:` 的 (context, dockerfile) 与每个 `env_file:`
#     引用,今日都能在仓库磁盘 resolve。dockerfile 相对 context 解析、context 相对仓根解析、
#     dockerfile 缺省 `Dockerfile`;`${VAR:-default}` 取 default;无 default 的裸 `${VAR}`
#     静态不可解 → skip + NOTE(不 FAIL,避免假阳)。
#
# 用法 / usage
#   tests/ci/compose-build-path-existence-lint.sh
#
# 退出码:任一 build context/dockerfile 或 env_file 引用悬空 → 非零(红);全 resolve → 0。
#   反空洞:解析到 0 个 build 引用 → 大声 FAIL(解析崩)。env_file=0 属今日合法,不单独 FAIL。
#
# 实现约束:纯 bash + awk,无需 docker,永远真跑(纯文本解析 + `test -e/-f`,不启构建)。
#   locale 安全(只用 grep -E/-F,绝不 grep -P);tr -d '\r' 兼容 CRLF。仅仓根 compose;
#   tests/e2e/** 与 integrations/**/tests/** 的 compose 是测试夹具,不在本门范围。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CF="docker-compose.yml"
echo "compose-build-path-existence-lint: checking B-BUILDPATH (every build context/dockerfile + env_file reference resolves on disk)"

rc=0

if [[ ! -s "$CF" ]]; then
  echo "  FAIL required file missing/empty: $CF (refusing to pass vacuously)" >&2
  echo "compose-build-path-existence-lint: FAIL" >&2; exit 1
fi

# ---- 抽取 build/env_file 引用记录(awk 缩进跟踪:锚点 + 别名 + 块式 + 短式)----
recs="$(tr -d '\r' < "$CF" | awk '
  function ind(s,   i,n){ n=0; for(i=1;i<=length(s);i++){ if(substr(s,i,1)==" ") n++; else break } return n }
  {
    line=$0; n=ind(line); t=line; sub(/^[[:space:]]+/,"",t)
    if (t=="" || t ~ /^#/) next

    # 关闭 pending 块式 build(遇到 <= build 缩进的实义行)
    if (pend==1 && n <= pind) {
      print "REF|" pline "|" (pctx=="" ? "." : pctx) "|" (pdf=="" ? "Dockerfile" : pdf)
      pend=0
    }
    # 关闭 pending env_file 列表
    if (envpend==1 && n <= envind) envpend=0

    # 顶层键(0 缩进):切换 services 段 / 捕获锚点定义
    if (n==0) {
      insvc = (t ~ /^services:/) ? 1 : 0
      if (line ~ /^[A-Za-z0-9_.-]+:[[:space:]]*&[A-Za-z0-9_-]+/) {
        anc=line; sub(/^[^&]*&/,"",anc); sub(/[^A-Za-z0-9_-].*$/,"",anc); anc_active=1
      } else { anc_active=0; anc="" }
      next
    }

    # 活动锚点体内:捕获 context/dockerfile(缩进 2)
    if (anc_active==1 && anc!="") {
      if (t ~ /^context:/)    { v=t; sub(/^context:[[:space:]]*/,"",v);    sub(/[[:space:]]+#.*$/,"",v); anc_ctx[anc]=v }
      else if (t ~ /^dockerfile:/){ v=t; sub(/^dockerfile:[[:space:]]*/,"",v); sub(/[[:space:]]+#.*$/,"",v); anc_df[anc]=v }
    }

    # pending 块式 build 体内:捕获 context/dockerfile
    if (pend==1 && n > pind) {
      if (t ~ /^context:/)    { v=t; sub(/^context:[[:space:]]*/,"",v);    sub(/[[:space:]]+#.*$/,"",v); pctx=v }
      else if (t ~ /^dockerfile:/){ v=t; sub(/^dockerfile:[[:space:]]*/,"",v); sub(/[[:space:]]+#.*$/,"",v); pdf=v }
      next
    }

    # pending env_file 列表项
    if (envpend==1 && n > envind && t ~ /^-[[:space:]]*/) {
      e=t; sub(/^-[[:space:]]*/,"",e); sub(/[[:space:]]+#.*$/,"",e); if (e!="") print "ENV|" NR "|" e
      next
    }

    if (insvc!=1) next

    # build: 行
    if (t ~ /^build:/) {
      val=t; sub(/^build:[[:space:]]*/,"",val); sub(/[[:space:]]+#.*$/,"",val)
      if (val ~ /^\*/) {                       # 别名 build: *app-build
        a=val; sub(/^\*/,"",a); sub(/[^A-Za-z0-9_-].*$/,"",a)
        c=(a in anc_ctx)? anc_ctx[a] : "."
        d=(a in anc_df) ? anc_df[a]  : "Dockerfile"
        print "REF|" NR "|" (c=="" ? "." : c) "|" (d=="" ? "Dockerfile" : d)
      } else if (val != "") {                  # 短式 build: ./path
        print "REF|" NR "|" val "|Dockerfile"
      } else {                                 # 块式
        pend=1; pind=n; pctx=""; pdf=""; pline=NR
      }
      next
    }

    # env_file: 行
    if (t ~ /^env_file:/) {
      val=t; sub(/^env_file:[[:space:]]*/,"",val); sub(/[[:space:]]+#.*$/,"",val)
      if (val ~ /^\[/) {                        # 行内列表 [a, b]
        g=val; gsub(/[][]/,"",g); m=split(g,arr,","); for(i=1;i<=m;i++){ e=arr[i]; gsub(/^[[:space:]]+|[[:space:]]+$/,"",e); if(e!="") print "ENV|" NR "|" e }
      } else if (val != "") {                   # 单值
        print "ENV|" NR "|" val
      } else {                                  # 块式列表
        envpend=1; envind=n
      }
      next
    }
  }
  END {
    if (pend==1) print "REF|" pline "|" (pctx=="" ? "." : pctx) "|" (pdf=="" ? "Dockerfile" : pdf)
  }
' || true)"

nref="$(printf '%s\n' "$recs" | grep -c '^REF|' || true)"
nenv="$(printf '%s\n' "$recs" | grep -c '^ENV|' || true)"

# 反空洞:必须解析到 build 引用(env_file=0 属今日合法)。
if [[ "${nref:-0}" -eq 0 ]]; then
  echo "  FAIL extracted 0 build reference(s) from $CF (parser broke — refusing to pass vacuously)" >&2
  echo "compose-build-path-existence-lint: FAIL" >&2; exit 1
fi
echo "  parsed $nref build reference(s) and $nenv env_file reference(s) from $CF"

# ${VAR:-def} → def;裸 ${VAR}(无 :-)→ 不可解。
expand_default() { printf '%s' "$1" | sed -E 's/\$\{[^}:]+:-([^}]*)\}/\1/g'; }

# ---- 校验 build 引用(去重后 stat)----
echo "-- B-BUILDPATH build: context dir + dockerfile exist --"
declare -A seen
while IFS='|' read -r tag ln ctx df; do
  [[ "$tag" == "REF" ]] || continue
  ctxe="$(expand_default "$ctx")"; dfe="$(expand_default "$df")"
  if printf '%s%s' "$ctxe" "$dfe" | grep -qF '${'; then
    echo "  NOTE build ref at $CF:$ln has unresolved \${VAR} (context='$ctx' dockerfile='$df') — skipping stat (not statically resolvable)"
    continue
  fi
  key="$ctxe|$dfe"
  [[ -n "${seen[$key]:-}" ]] && continue
  seen[$key]=1
  if [[ ! -d "$ctxe" ]]; then
    echo "  FAIL build context dir does not exist: '$ctxe' (referenced at $CF:$ln)" >&2; rc=1; continue
  fi
  path="$ctxe/$dfe"
  if [[ ! -f "$path" ]]; then
    echo "  FAIL dockerfile does not exist: '$path' (context='$ctxe' dockerfile='$dfe' at $CF:$ln)" >&2; rc=1
  else
    echo "  ok   $path"
  fi
done <<< "$recs"

# ---- 校验 env_file 引用(相对仓根)----
if [[ "${nenv:-0}" -gt 0 ]]; then
  echo "-- B-BUILDPATH env_file: referenced files exist --"
  while IFS='|' read -r tag ln ef; do
    [[ "$tag" == "ENV" ]] || continue
    efe="$(expand_default "$ef")"
    if printf '%s' "$efe" | grep -qF '${'; then
      echo "  NOTE env_file ref at $CF:$ln has unresolved \${VAR} ('$ef') — skipping stat" ; continue
    fi
    if [[ ! -f "$efe" ]]; then
      echo "  FAIL env_file does not exist: '$efe' (referenced at $CF:$ln)" >&2; rc=1
    else
      echo "  ok   env_file $efe"
    fi
  done <<< "$recs"
fi

if [[ $rc -eq 0 ]]; then echo "compose-build-path-existence-lint: PASS"; else echo "compose-build-path-existence-lint: FAIL" >&2; fi
exit $rc
