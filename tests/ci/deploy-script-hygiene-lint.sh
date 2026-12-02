#!/usr/bin/env bash
# =============================================================================
# tests/ci/deploy-script-hygiene-lint.sh — deploy/ shell 脚本卫生 / lint
# =============================================================================
# 为什么存在 / why
#   deploy/ 下有 43 个 shell 脚本(discovery 上线激活 / finality 独立槽 / postgres
#   provision / restore / backup 等),其中不少直接触碰【资金上线关键路径】
#   (production-activation、payment-matcher-compatibility、finality-slot)。它们
#   的基本卫生 —— 合法 shebang、无 CRLF、语法可解析、开启 nounset —— 决定了一个手滑
#   写坏的脚本会不会【在生产部署时才炸】。
#
#   现状缺口(本门补齐):run.sh 的 job_validate 仅对【硬编码子集】做语法检查:
#     `bash -n deploy/scripts/*.sh`(17 个)+ `sh -n` 显式列举 nginx/redis/postgres
#     的 12 个 —— 共 29/43。剩下 **14 个 deploy/discovery(12)+ deploy/finality(2)
#     脚本没有任何语法门**(恰是上线激活/独立性核验脚本)。而 gate-selfcheck 只扫
#     tests/ci/*.sh、绝不看 deploy/。故 deploy 脚本的 shebang/CRLF/nounset 今日【零门】。
#
#   四条不变量(今日全仓零违规,以文件:行实证):
#     H1  shebang:每个 deploy/**/*.sh 首行 ∈ 白名单
#         { #!/bin/sh, #!/bin/bash, #!/usr/bin/env bash, #!/usr/bin/env sh }
#         今日分布 26 `#!/bin/sh` / 15 `#!/usr/bin/env bash` / 2 `#!/usr/bin/env sh`。
#     H2  无 CRLF:任何脚本不得含 \r(CRLF 会让 `#!/bin/sh\r` 解释器名带 \r → 运行时
#         "bad interpreter";在 sh/bash 里 `\r` 亦污染变量与 heredoc)。今日 0。
#     H3  语法:按 shebang 选 `bash -n`(bash 系)/`sh -n`(sh 系)静态解析,零报错。
#         **超集覆盖 run.sh 的 29 个硬编码 + 补上被漏的 14 个**。今日 0 语法错。
#     H4  nounset:每个【非库】脚本(basename 不以 `-lib.sh` 结尾)必须开启 nounset
#         (`set -u` / `set -euo …` / `set -o nounset`)—— 防 typo 变量名静默展开为空
#         在资金脚本里造成误删/误跳。今日 41/41 非库脚本合规;2 个 `*-lib.sh`
#         (evidence-kv-lib.sh / restore-snapshot-lib.sh)被 source、继承调用方 set -u,
#         故豁免。注:errexit(set -e)刻意【不】纳入 —— provider-acceptance-preflight.sh
#         有意仅 `set -u`(其逐步探测需容忍非零返回),故 errexit 非全仓不变量、不设门。
#
#   与既有门严格正交、零重叠:
#     run.sh job_validate 的内联 `bash -n`/`sh -n` —— 仅硬编码 29 个,无 shebang/CRLF/
#       nounset 检查;本门是其【发现式全量超集】并补三条它没有的维度。
#     gate-selfcheck-lint(H1-H4)—— 只扫 tests/ci/*.sh(CI_DIR="tests/ci"),从不看
#       deploy/;本门是 deploy/ 侧的对应卫生门,面互斥。
#
# 用法 / usage
#   tests/ci/deploy-script-hygiene-lint.sh
#
# 退出码:任一脚本违反 H1/H2/H3/H4 → 非零(红);全合规 → 0(绿)。拒绝空洞:
#   deploy/ 下解析到 0 个 *.sh → 大声 FAIL(树被移动 / 检测子失效)。
#
# 实现约束:纯 bash,无需 docker,永远真跑。locale 安全(只用 grep -E/-F,绝不用
#   grep -P);tr -d '\r' 兼容 CRLF 读取;shebang 判 bash/sh 走对应 `-n`(sh 与 bash 在
#   本机 Git Bash、golang 容器、ubuntu CI 均可用 —— run.sh:112 已依赖 `sh -n`)。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

SDIR="deploy"
echo "deploy-script-hygiene-lint: checking H1(shebang) H2(no-CRLF) H3(syntax) H4(nounset) across $SDIR/**/*.sh"

rc=0

mapfile -t scripts < <(find "$SDIR" -type f -name '*.sh' | LC_ALL=C sort)
n=${#scripts[@]}

# 反真空:必须找到脚本(否则树被移动 / 检测子失效)。
if [[ $n -eq 0 ]]; then
  echo "  FAIL found 0 shell scripts under $SDIR/ (tree moved / detector broke — refusing to pass vacuously)" >&2
  echo "deploy-script-hygiene-lint: FAIL" >&2; exit 1
fi
echo "  discovered $n shell script(s) under $SDIR/"

# ---- H1: shebang 白名单 ----
echo "-- H1: first line is an approved shebang --"
h1_bad=0
for f in "${scripts[@]}"; do
  first="$(head -n1 "$f" | tr -d '\r')"
  case "$first" in
    '#!/bin/sh'|'#!/bin/bash'|'#!/usr/bin/env bash'|'#!/usr/bin/env sh') : ;;
    *) echo "  FAIL H1 $f has non-whitelisted shebang: '$first'" >&2; h1_bad=$((h1_bad+1)); rc=1 ;;
  esac
done
[[ $h1_bad -eq 0 ]] && echo "  PASS H1 all $n script(s) start with an approved shebang"

# ---- H2: 无 CRLF ----
echo "-- H2: no CRLF (\\r) line endings --"
h2_bad=0
for f in "${scripts[@]}"; do
  if LC_ALL=C grep -qU $'\r' "$f"; then
    echo "  FAIL H2 $f contains CRLF (\\r) — would corrupt shebang interpreter name / heredocs / vars" >&2
    h2_bad=$((h2_bad+1)); rc=1
  fi
done
[[ $h2_bad -eq 0 ]] && echo "  PASS H2 no script contains CRLF"

# ---- H3: 语法(按 shebang 选 bash -n / sh -n)----
echo "-- H3: parses under its interpreter (bash -n for bash-shebang; sh -n otherwise) --"
h3_bad=0
for f in "${scripts[@]}"; do
  first="$(head -n1 "$f" | tr -d '\r')"
  case "$first" in
    *bash*) chk=(bash -n) ;;
    *)      chk=(sh -n)   ;;
  esac
  if ! "${chk[@]}" "$f" 2>/dev/null; then
    echo "  FAIL H3 $f fails '${chk[*]}' syntax check" >&2
    h3_bad=$((h3_bad+1)); rc=1
  fi
done
[[ $h3_bad -eq 0 ]] && echo "  PASS H3 all $n script(s) parse (bash -n for bash-shebang, sh -n otherwise)"

# ---- H4: nounset(set -u)于非 *-lib.sh ----
echo "-- H4: non-library scripts enable nounset (set -u) --"
h4_bad=0; h4_checked=0; h4_lib=0
for f in "${scripts[@]}"; do
  b="$(basename "$f")"
  case "$b" in
    *-lib.sh) h4_lib=$((h4_lib+1)); continue ;;   # 被 source 的库,继承调用方 set -u
  esac
  h4_checked=$((h4_checked+1))
  if tr -d '\r' < "$f" | grep -qE '^[[:space:]]*set[[:space:]]+(-[A-Za-z]*u|-o[[:space:]]+nounset)'; then
    :
  else
    echo "  FAIL H4 $f (non-lib) does not enable nounset (expected 'set -u' / 'set -euo …' / 'set -o nounset')" >&2
    h4_bad=$((h4_bad+1)); rc=1
  fi
done
[[ $h4_bad -eq 0 ]] && echo "  PASS H4 all $h4_checked non-lib script(s) enable nounset ($h4_lib *-lib.sh excluded — sourced, inherit caller)"

if [[ $rc -eq 0 ]]; then echo "deploy-script-hygiene-lint: PASS"; else echo "deploy-script-hygiene-lint: FAIL" >&2; fi
exit $rc
