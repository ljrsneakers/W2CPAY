#!/usr/bin/env bash
# =============================================================================
# tests/ci/compose-volume-bind-source-existence-lint.sh — compose 卷 bind 源存在性 / lint
# =============================================================================
# 为什么存在 / why
#   docker-compose.yml 里服务级 `volumes:` 的每个 long-form bind 挂载
#   (`- type: bind` / `source: <host路径>`)若其 host 源是一个【已提交的配置文件】
#   (脚本/SQL/env 模板,通常 `read_only: true`),该文件必须真实存在;否则
#   `docker compose up` 把一个不存在的路径 bind 进容器(Docker 视情形创建空目录或
#   报错)→ 配置静默错乱。若这类被挂载的 config 文件被重命名/移动/删除(如
#   deploy/postgres/provision-*.sh、db/provision-*.sql、deploy/finality/*.sh、
#   tests/sql/*.sql),而 CI 未对每条挂载做真 up,断裂静默潜伏——典型
#   "asserted-but-unenforced"。
#
#   context = repo root:compose bind 源以 `./` 开头,相对 compose 文件(仓根)解析。
#
#   关键【零假阳】分类(仅按【扩展名白名单】判 config,不靠 `:ro`、不靠 `在 deploy/ 下`):
#     今日 16 个 `${...:-./deploy/secrets/*_dsn|*_api_key_*}` 与 1 个 `./deploy/nginx/certs`
#     TLS 目录,全部 `read_only: true` 且在 deploy/ 下,却【合法地磁盘不存在】(由运维/
#     `make secrets` 运行时提供;deploy/secrets/ 仅含 README)。故 "`:ro` / `在 deploy/ 下`"
#     的朴素规则会在干净检出上假阳。唯有扩展名白名单能把【已提交 config 文本】与【运维
#     秘密/证书目录】干净分开:secret/DSN 的 basename 无点(no ext)、certs 无扩展 → 自然
#     排除;只有 .sh/.sql/.conf/.yml/.yaml/.json/.example 才校验存在。
#
#   跳过项(非违规):
#     · named 卷(短式 `- name:/tgt`,无 `source:` 行)—— reference-closure 的 R-VOL 已闭合。
#     · tmpfs(独立 `tmpfs:` 键,短式 `- /path:opts`,无 `source:` 行)。
#     · 扩展名不在白名单的 bind 源(secret/DSN/证书目录)—— NOTE 跳过,不校验。
#     · 裸 `${VAR}` 无默认值 —— NOTE 跳过(静态不可解析)。
#
#   不变量 V-BINDSRC:每个服务级卷 long-form `source:`,展开 `${VAR:-def}` 后,若其
#     basename 命中 config 扩展名白名单,则对仓根 `test -e` 存在。
#     反空洞:0 个 `source:` 行 → FAIL;0 个白名单 config 候选 → FAIL(解析器崩/异常)。
#
#   零重叠:reference-closure-lint 的 parse_vol_token 显式跳过 bind 源(`^[\/.~$]` 开头
#     即 return,type!=volume 不读 source:)、只闭合 named 卷→def;build-path-existence 只
#     stat build context/dockerfile + env_file、从不进 volumes: 读 source:;hardening /
#     orchestration / secret-hygiene 均不 stat 卷 bind 源。故本门独占 "卷 bind 的 config
#     源是否在磁盘"。不碰 55-57 / schema54。
#
# 用法 / usage
#   tests/ci/compose-volume-bind-source-existence-lint.sh
#
# 退出码:任一白名单 config bind 源磁盘缺失 → 非零(红);全存在 → 0(绿)。
#
# 实现约束:纯 bash + awk,无需 docker,永远真跑。locale 安全(只用 grep -E/-F,绝不
#   grep -P);tr -d '\r' 兼容 CRLF。只取 services: 区内非 dash 的 `source:` 行(卷 long-form;
#   secret long-form 用 `- source:` dash 形,自然不匹配)。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

COMPOSE="docker-compose.yml"
echo "compose-volume-bind-source-existence-lint: checking V-BINDSRC (every whitelisted-config volume bind source exists at repo root)"

rc=0

if [[ ! -s "$COMPOSE" ]]; then
  echo "  FAIL required file missing/empty: $COMPOSE (refusing to pass vacuously)" >&2
  echo "compose-volume-bind-source-existence-lint: FAIL" >&2; exit 1
fi

expand_default() { printf '%s' "$1" | sed -E 's/\$\{[^}:]+:-([^}]*)\}/\1/g'; }

# ---- 提取 services: 区内卷 long-form 的 source: 值(非 dash 行)----
mapfile -t srcs < <(tr -d '\r' < "$COMPOSE" | awk '
  /^services:[[:space:]]*$/{ins=1;next}
  /^[^[:space:]#]/{ if($0 !~ /^services:/) ins=0 }
  ins && /^[[:space:]]+source:[[:space:]]+/ {
    v=$0; sub(/^[[:space:]]+source:[[:space:]]+/,"",v)
    sub(/[[:space:]]+#.*$/,"",v); sub(/[[:space:]]+$/,"",v)
    gsub(/^["'\'']|["'\'']$/,"",v)
    if(v!="") print v
  }
')
nsrc=${#srcs[@]}
if [[ $nsrc -eq 0 ]]; then
  echo "  FAIL parsed 0 volume 'source:' lines in services: (parser broke — refusing to pass vacuously)" >&2
  echo "compose-volume-bind-source-existence-lint: FAIL" >&2; exit 1
fi
echo "  parsed $nsrc volume long-form source line(s) in services:"

# ---- 分类 + 校验 ----
echo "-- V-BINDSRC: every whitelisted-config bind source resolves on disk --"
declare -A CHECKED=()
cfg_cand=0     # 白名单 config 候选(去重)
skipped=0      # 非白名单跳过(secret/DSN/证书目录等)
notevar=0      # 裸 ${VAR} 无默认,跳过
miss=0

for raw in "${srcs[@]}"; do
  # 裸 ${VAR}(无 :-默认)→ NOTE 跳过
  if [[ "$raw" == *'${'* ]]; then
    tmp="$(expand_default "$raw")"
    if [[ "$tmp" == *'${'* ]]; then
      echo "  NOTE skip bare \${VAR} (no default, unresolvable): $raw"
      notevar=$((notevar+1)); continue
    fi
    src="$tmp"
  else
    src="$raw"
  fi

  base="${src##*/}"
  case "$base" in
    *.sh|*.sql|*.conf|*.yml|*.yaml|*.json|*.example)
      # 去重
      [[ -n "${CHECKED[$src]:-}" ]] && continue
      CHECKED["$src"]=1
      cfg_cand=$((cfg_cand+1))
      if [[ -e "$src" ]]; then
        echo "  ok   $src"
      else
        echo "  FAIL volume bind config source does not exist at repo root: '$src'" >&2
        miss=$((miss+1)); rc=1
      fi
      ;;
    *)
      skipped=$((skipped+1))
      ;;
  esac
done

echo "  checked $cfg_cand distinct config source(s); skipped $skipped non-whitelisted bind source(s); $notevar bare-\${VAR} note(s)"

# ---- 反空洞:必须至少有 1 个白名单 config 候选 ----
if [[ $cfg_cand -eq 0 ]]; then
  echo "  FAIL 0 whitelisted-config bind sources found among $nsrc source line(s) (parser broke or all excluded — refusing to pass vacuously)" >&2
  echo "compose-volume-bind-source-existence-lint: FAIL" >&2; exit 1
fi

[[ $miss -eq 0 ]] && echo "  PASS all $cfg_cand config bind source(s) exist on disk"

if [[ $rc -eq 0 ]]; then echo "compose-volume-bind-source-existence-lint: PASS"; else echo "compose-volume-bind-source-existence-lint: FAIL" >&2; fi
exit $rc
