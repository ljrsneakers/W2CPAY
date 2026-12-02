#!/usr/bin/env bash
# =============================================================================
# tests/ci/dockerfile-copy-source-existence-lint.sh — Dockerfile COPY/ADD 源存在性 / lint
# =============================================================================
# 为什么存在 / why
#   Dockerfile 里每条 `COPY <src>... <dest>` / `ADD <src>... <dest>` 的【本地源】
#   (相对 build context 的路径)必须真实存在,否则 `docker build` 在该层报
#   "COPY failed: ... no such file or directory" 而失败。若某个被 COPY 的文件被
#   重命名 / 移动 / 删除(如 deploy/nginx/entrypoint.sh、deploy/web/default.conf、
#   cmd/migrate 等),而 CI 并未对【每个】镜像跑一次真 build,这个断裂就静默潜伏,
#   直到某次部署构建才炸——最典型的 "asserted-but-unenforced"。本门静态断言:每条
#   COPY/ADD 的可静态解析的本地源都在磁盘存在。
#
#   context = repo root(本仓已实证):四个生产镜像(./Dockerfile / ./Dockerfile.web /
#     deploy/nginx/Dockerfile / deploy/redis/Dockerfile)在 docker-compose.yml 里
#     build context 全为 `.`;三个测试镜像(tests/docker|deploy|approved/Dockerfile.*)
#     由 ps1 以 `-f <df> $root` 构建(context=仓根),tests/approved 虽用快照但快照
#     逐文件复制自 $root(go.mod/go.sum/. 皆取自根)→ 全部源最终对仓根解析。Docker
#     语义上 COPY 源恒相对 context 且禁 `../` 逃逸 context,故对仓根解析在本仓精确无偏。
#
#   跳过项(无法静态解析,非违规):
#     · `--from=<stage|image>` —— 源来自另一构建阶段/镜像,不在 context 磁盘上(今日 5)。
#     · `${VAR}` / `$VAR` —— ARG/ENV 模板化路径(今日 1:web/${WEB_APP}/)。
#     · glob(`*` `?` `[`)—— 通配,静态不判具体命中。
#     · 远程 URL(http(s)://)—— ADD 远程源。
#     · JSON 数组式 `COPY ["a","b"]` —— 罕见,NOTE 跳过。
#   `COPY . .` 的源 `.` = context 根,恒存在,仍走 test -e 校验(不特判)。
#
#   不变量 F-COPYSRC:每个 Dockerfile 的每条 COPY/ADD 的每个【可静态解析的本地源】,
#     对仓根 `test -e` 存在。
#     反空洞:磁盘 0 个 Dockerfile → FAIL;0 条 COPY/ADD → FAIL;0 个可校验源(全被
#     跳过)→ FAIL(解析器崩 / 全模板化异常)。
#
#   零重叠:compose-build-path-existence-lint 只查 build 的 (context,dockerfile)
#     与 env_file 路径存在(即 Dockerfile 文件本身 + env 文件),从不打开 Dockerfile
#     读其 COPY 源;dockerfile-hardening / dockerfile-fleet 只查镜像内容(非 root/pin
#     基镜像),从不校验 COPY 源在磁盘。故 "Dockerfile 内 COPY 的本地源是否存在" 此前
#     零门覆盖。本门不校验 build 内容、不跑 docker、不碰 55-57 / schema54。
#
# 用法 / usage
#   tests/ci/dockerfile-copy-source-existence-lint.sh
#
# 退出码:任一可解析本地源在磁盘缺失 → 非零(红);全存在 → 0(绿)。
#
# 实现约束:纯 bash + awk,无需 docker,永远真跑。locale 安全(只用 grep -E/-F,绝不
#   grep -P);tr -d '\r' 兼容 CRLF;折叠反斜杠续行。COPY 多源:末 token 为 dest,余为源。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

echo "dockerfile-copy-source-existence-lint: checking F-COPYSRC (every statically-resolvable local COPY/ADD source exists at repo root)"

rc=0

# ---- 枚举 Dockerfile(仓内,排除 vendor/node_modules)----
mapfile -t dfs < <(find . \( -path './node_modules' -o -path './vendor' -o -path '*/node_modules' \) -prune -o \
  -type f \( -name 'Dockerfile' -o -name 'Dockerfile.*' \) -print 2>/dev/null | LC_ALL=C sort)
ndf=${#dfs[@]}
if [[ $ndf -eq 0 ]]; then
  echo "  FAIL found 0 Dockerfile(s) in repo (detector broke — refusing to pass vacuously)" >&2
  echo "dockerfile-copy-source-existence-lint: FAIL" >&2; exit 1
fi
echo "  discovered $ndf Dockerfile(s)"

total_instr=0     # COPY/ADD 指令总数
total_checked=0   # 实际 test -e 的本地源总数
total_skipped=0   # 跳过源(--from/var/glob/url/json)

for df in "${dfs[@]}"; do
  # 折叠续行(行尾 \ )后,发射每条 COPY/ADD 的规范化记录。
  # 记录格式(制表符分隔):
  #   INSTR
  #   SKIP <reason> <raw>
  #   SRC  <path>
  while IFS=$'\t' read -r kind a b; do
    case "$kind" in
      INSTR) total_instr=$((total_instr+1)) ;;
      SKIP)  total_skipped=$((total_skipped+1)) ;;
      SRC)
        total_checked=$((total_checked+1))
        if [[ -e "$a" ]]; then
          :
        else
          echo "  FAIL $df: COPY/ADD source does not exist at repo root: '$a'" >&2
          rc=1
        fi
        ;;
    esac
  done < <(tr -d '\r' < "$df" | awk '
    # 折叠反斜杠续行
    { line=$0
      if (cont) { buf = buf " " line } else { buf = line }
      if (buf ~ /\\[[:space:]]*$/) { sub(/\\[[:space:]]*$/,"",buf); cont=1; next }
      cont=0
      process(buf); buf=""
    }
    END { if (buf!="") process(buf) }

    function process(s,   t,i,n,arr,ntok,fi,kw,src,dst,reason) {
      t=s; sub(/^[[:space:]]+/,"",t)
      if (t !~ /^(COPY|ADD)[[:space:]]/) return
      print "INSTR"
      # 分词
      ntok=split(t,arr,/[[:space:]]+/)
      kw=arr[1]
      fi=2
      hasfrom=0
      # 消费前导 flag(--xxx / --xxx=yyy)
      while (fi<=ntok && arr[fi] ~ /^--/) {
        if (arr[fi] ~ /^--from(=|$)/) hasfrom=1
        fi++
      }
      if (hasfrom) { print "SKIP\tfrom-stage\t" s; return }
      # JSON 数组式
      if (fi<=ntok && substr(arr[fi],1,1)=="[") { print "SKIP\tjson-array\t" s; return }
      # 需 >=2 个非 flag token(至少 1 源 + 1 dest)
      if (ntok-fi < 1) { print "SKIP\tmalformed\t" s; return }
      # 末 token 为 dest,余为源
      for (i=fi; i<=ntok-1; i++) {
        src=arr[i]
        if (src ~ /^(https?|ftp):\/\//)      { print "SKIP\turl\t" src; continue }
        if (src ~ /\$\{/ || src ~ /\$[A-Za-z_]/) { print "SKIP\tvar\t" src; continue }
        if (src ~ /[*?[]/)                   { print "SKIP\tglob\t" src; continue }
        print "SRC\t" src
      }
    }
  ' || true)
done

echo "  parsed $total_instr COPY/ADD instruction(s); checked $total_checked local source(s); skipped $total_skipped (--from/var/glob/url/json)"

# ---- 反空洞 ----
if [[ $total_instr -eq 0 ]]; then
  echo "  FAIL parsed 0 COPY/ADD instructions across $ndf Dockerfile(s) (parser broke — refusing to pass vacuously)" >&2
  echo "dockerfile-copy-source-existence-lint: FAIL" >&2; exit 1
fi
if [[ $total_checked -eq 0 ]]; then
  echo "  FAIL 0 statically-resolvable local sources checked (all sources skipped — parser broke or everything is templated; refusing to pass vacuously)" >&2
  echo "dockerfile-copy-source-existence-lint: FAIL" >&2; exit 1
fi

if [[ $rc -eq 0 ]]; then echo "dockerfile-copy-source-existence-lint: PASS"; else echo "dockerfile-copy-source-existence-lint: FAIL" >&2; fi
exit $rc
