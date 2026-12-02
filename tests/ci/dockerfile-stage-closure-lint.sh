#!/usr/bin/env bash
# =============================================================================
# tests/ci/dockerfile-stage-closure-lint.sh — Dockerfile 多阶段 --from 闭合 / lint
# =============================================================================
# 为什么存在 / why
#   多阶段 Dockerfile 里 `COPY --from=X ...` / `ADD --from=X ...` 的 X 若是【阶段名】,
#   必须由本文件更早的 `FROM <image> AS X` 定义。Docker 的解析规则:`--from=X` 当 X
#   命中某阶段名 → 取该阶段;否则把 X 当【镜像】拉取。于是一个裸标识符 `--from=buildr`
#   (`builder` 的笔误)既非阶段又非可拉镜像 → `docker build` 硬失败(stage not found /
#   pull access denied)。而 CI 并不对【每个】镜像跑真 build(见 copy-source 门头注),
#   该断裂静默潜伏到某次部署构建才炸——典型 "asserted-but-unenforced / silent-until-build"。
#
#   不变量 S-FROM:每个 Dockerfile 的每条 `COPY/ADD --from=X`,当 X 是【裸标识符】
#     (非纯数字位置索引、不含 `:`/`/`/`@` 的镜像引用、非 `$`-模板)时,X 必须匹配
#     本文件某 `FROM ... AS X` 阶段(大小写不敏感)。
#     语义:裸非阶段 X 恰是两种缺陷之一——(a) 悬空阶段笔误(build 断)或
#     (b) 未打 tag 的裸外部镜像(本仓 pin 纪律禁止的反模式,hardening/fleet 对 FROM 强制
#     pin 但对 `--from` 镜像无覆盖)。二者皆缺陷,故 flag 非假阳。
#     排除(合法,非违规):
#       · 纯数字 `--from=0` —— 位置式阶段索引。
#       · 含 `:`/`/`/`@` —— 外部镜像/registry:port/repo 路径/@digest(Docker 阶段名语法
#         禁 `:`『/』,故此判别精确无假阴)。
#       · `${VAR}`/`$VAR` —— 模板化,静态不可解析,SKIP。
#     反空洞:磁盘 0 Dockerfile → FAIL;0 条 `--from` 引用(解析器崩 / 多阶段被整体移除,
#       本仓今日用多阶段)→ FAIL;裸阶段引用实检数 0(全被判别器排除→可能过度排除)→ FAIL。
#
#   零重叠(读毕 3 个既有 Dockerfile 门,逐一确认互斥):
#     · dockerfile-copy-source-existence —— 对每条含 `--from` 的 COPY 整体 `SKIP from-stage`
#       (:115),从不校验阶段名可解析;只 test -e 本地 context 源。
#     · dockerfile-hardening —— 仅 ./Dockerfile;A1 schema54 / A2 迁移 sha / A3a 非root /
#       A3b pin 基镜像。抽 `AS <name>` 阶段名(:264)【仅为在 pin 校验里排除阶段引用】
#       (:280),从不解析 `COPY --from`。
#     · dockerfile-fleet-hardening —— edge/sidecar 舰队(web/nginx/redis);F1 非root/F2 pin。
#       同款 `stage_names`(:172)仅用于跳 pin(:188),从不解析 `--from`。
#     故 "`COPY --from` 阶段名是否解析到定义" 此前零门覆盖。本门不跑 docker、不碰 55-57/schema54。
#
# 用法 / usage
#   tests/ci/dockerfile-stage-closure-lint.sh
#
# 退出码:任一裸阶段 `--from` 未匹配本文件 AS 定义 → 非零(红);全闭合 → 0(绿)。
#
# 实现约束:纯 bash + awk,无需 docker,永远真跑。locale 安全(只 grep -E/-F 与 bash [[ =~ ]],
#   绝不 grep -P);tr -d '\r' 兼容 CRLF;折叠反斜杠续行;COPY flag 顺序无关(--from= 在
#   任意前导 flag 位置皆捕获);阶段名匹配大小写不敏感。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

echo "dockerfile-stage-closure-lint: checking S-FROM (every COPY/ADD --from=<stage> resolves to a same-file FROM..AS stage)"

rc=0

# ---- 枚举 Dockerfile(仓内,排除 vendor/node_modules)----
mapfile -t dfs < <(find . \( -path './node_modules' -o -path './vendor' -o -path '*/node_modules' \) -prune -o \
  -type f \( -name 'Dockerfile' -o -name 'Dockerfile.*' \) -print 2>/dev/null | LC_ALL=C sort)
ndf=${#dfs[@]}
if [[ $ndf -eq 0 ]]; then
  echo "  FAIL found 0 Dockerfile(s) in repo (detector broke — refusing to pass vacuously)" >&2
  echo "dockerfile-stage-closure-lint: FAIL" >&2; exit 1
fi
echo "  discovered $ndf Dockerfile(s)"

total_stages=0    # FROM..AS 阶段定义总数
total_refs=0      # COPY/ADD --from= 引用总数(含被排除)
total_checked=0   # 裸阶段名引用(实际做闭合校验)总数
total_excluded=0  # 排除(image/numeric/templated)

for df in "${dfs[@]}"; do
  stages=(); refs=()
  # 单 awk:折续行后,FROM..AS → STAGE\t<lower-name>;COPY/ADD 前导 flag 里每个 --from= → FROMREF\t<value>
  while IFS=$'\t' read -r kind val; do
    case "$kind" in
      STAGE)   stages+=("$val") ;;
      FROMREF) refs+=("$val") ;;
    esac
  done < <(tr -d '\r' < "$df" | awk '
    { line=$0
      if (cont) { buf = buf " " line } else { buf = line }
      if (buf ~ /\\[[:space:]]*$/) { sub(/\\[[:space:]]*$/,"",buf); cont=1; next }
      cont=0; process(buf); buf=""
    }
    END { if (buf!="") process(buf) }

    function process(s,   t,n,a,i,val) {
      t=s; sub(/^[[:space:]]+/,"",t)
      if (t ~ /^[Ff][Rr][Oo][Mm][[:space:]]/) {
        n=split(t,a,/[[:space:]]+/)
        for (i=2; i<n; i++) { if (tolower(a[i])=="as") { print "STAGE\t" tolower(a[i+1]); break } }
        return
      }
      if (t ~ /^([Cc][Oo][Pp][Yy]|[Aa][Dd][Dd])[[:space:]]/) {
        n=split(t,a,/[[:space:]]+/)
        for (i=2; i<=n; i++) {
          if (a[i] ~ /^--/) {
            if (a[i] ~ /^--from=/) { val=a[i]; sub(/^--from=/,"",val); print "FROMREF\t" val }
            continue
          }
          break   # 首个非 flag token = 源起始,flag 区结束
        }
        return
      }
    }
  ' || true)

  total_stages=$((total_stages+${#stages[@]}))
  [[ ${#refs[@]} -eq 0 ]] && continue

  echo "  -- $df: ${#stages[@]} stage(s) [$(printf '%s ' "${stages[@]}")], ${#refs[@]} --from ref(s) --"
  for r in "${refs[@]}"; do
    total_refs=$((total_refs+1))
    if [[ "$r" =~ ^[0-9]+$ ]]; then
      echo "     skip $r (positional stage index)"; total_excluded=$((total_excluded+1)); continue
    fi
    if [[ "$r" == *:* || "$r" == */* || "$r" == *@* ]]; then
      echo "     skip $r (external image ref)"; total_excluded=$((total_excluded+1)); continue
    fi
    if [[ "$r" == *'$'* ]]; then
      echo "     skip $r (templated \${VAR})"; total_excluded=$((total_excluded+1)); continue
    fi
    # 裸标识符 → 阶段引用,做闭合校验(大小写不敏感)
    total_checked=$((total_checked+1))
    rl="$(printf '%s' "$r" | tr '[:upper:]' '[:lower:]')"
    found=0
    for s in "${stages[@]}"; do [[ "$s" == "$rl" ]] && { found=1; break; }; done
    if [[ $found -eq 1 ]]; then
      echo "     ok   --from=$r -> defined stage"
    else
      echo "  FAIL S-FROM '$df': 'COPY/ADD --from=$r' references no 'FROM ... AS $r' stage in this file (dangling stage typo, or unpinned bare image)" >&2
      rc=1
    fi
  done
done

echo "  totals: $total_stages stage def(s), $total_refs --from ref(s), $total_checked stage-name ref(s) checked, $total_excluded excluded"

# ---- 反空洞 ----
if [[ $total_refs -eq 0 ]]; then
  echo "  FAIL parsed 0 'COPY/ADD --from=' references across $ndf Dockerfile(s) (parser broke or all multi-stage builds removed — this repo uses multi-stage builds; refusing to pass vacuously)" >&2
  echo "dockerfile-stage-closure-lint: FAIL" >&2; exit 1
fi
if [[ $total_checked -eq 0 ]]; then
  echo "  FAIL 0 bare stage-name --from references checked (all $total_refs refs excluded as image/numeric/templated — discriminator may be over-excluding; refusing to pass vacuously)" >&2
  echo "dockerfile-stage-closure-lint: FAIL" >&2; exit 1
fi

[[ $rc -eq 0 ]] && echo "  PASS all $total_checked stage-name --from reference(s) resolve to a same-file stage"

if [[ $rc -eq 0 ]]; then echo "dockerfile-stage-closure-lint: PASS"; else echo "dockerfile-stage-closure-lint: FAIL" >&2; fi
exit $rc
