#!/usr/bin/env bash
# =============================================================================
# tests/ci/gate-selfcheck-lint.sh — 门禁自体卫生(守卫门禁的门禁·元卫生层)/ lint
# =============================================================================
# 为什么存在 / why
#   本仓的每一道 CI 门禁都是一个 tests/ci/*.sh 脚本。别的门禁校验的是"业务不变量"
#   (接线是否同步、规则是否有测试、值是否锁步……);本门校验的是【门禁脚本自己】
#   是否健全 —— 这是"守卫门禁"运动最底下的一层元卫生。一道门禁脚本若自身失格,
#   它守护的一切都建在流沙上:
#
#     (1) 缺 `set -euo pipefail`(严格模式缺失)
#         没有 `set -u`,门禁里一个拼错的变量名会静默展开成空串,判定逻辑走偏却
#         无人知晓;没有 `set -e`/`pipefail`,提取管道中途失败会被吞掉,门禁照旧
#         `exit 0`。这【正是】"假绿"最原始的温床:门在跑,却对失败视而不见。
#         本仓所有门禁都以严格模式开篇,本门把这条约定钉成不变量。
#
#     (2) 语法错误(哪怕在一条永不被走到的分支上)
#         `bash -n` 只做解析、不执行。一处 stray `fi`/未闭合 `if`/引号失衡,会让整
#         个脚本在真跑时于意想不到处崩溃或行为异常;而若该错误藏在一条平时不被触发
#         的分支里,它可能长期潜伏,直到某天那条分支被走到才暴雷。静态期即以 `bash -n`
#         把它抓出,远比运行期撞见廉价。
#
#     (3) shebang 不规范
#         本仓门禁统一以 `#!/usr/bin/env bash` 起首(而非 `#!/bin/sh` —— 后者在多数
#         系统上是 dash/POSIX sh,不支持本仓门禁普遍使用的 `[[ ]]`、数组、`shopt`
#         等 bash 扩展)。首行 shebang 不对 → 直接 `bash tests/ci/x.sh` 尚能跑,但任何
#         按可执行位直接调用 `./x.sh` 的路径会落到错误的解释器上,行为诡异且难查。
#
#   本门只做纯文本/静态解析、即时得出结论(绝不硬编码任何门禁脚本名),这样未来增删
#   改门禁时,本门会跟着 tests/ci/*.sh 一起演进 —— 它的价值正是发现"新写的门禁忘了
#   加严格模式""某次编辑手滑引入语法错误""shebang 写歪了"这三类自体失格。
#
#   自包含(刻意):本脚本自己也是一道 tests/ci/*.sh 门禁,因而【同样在自己的校验集合
#   里】—— 它必须自证严格模式、语法无误、shebang 规范。我们不为自己开白名单。这正是
#   "守卫门禁的门禁"应有的诚实:连元卫生门自己也受元卫生约束。
#
# 四条不变量 / the four invariants(对 tests/ci/*.sh 逐文件校验,含 run.sh 与本文件自身)
#   H1(语法 / syntax)
#       `bash -n "$f"` 必须成功。失败 → H1 FAIL,打印该文件与 bash -n 的 stderr。
#   H2(严格模式 / strict mode)
#       文件中必须存在一行【行首锚定】匹配 `^set -euo pipefail`。缺失 → H2 FAIL,打印该文件。
#   H3(shebang)
#       第 1 行必须恰为 `#!/usr/bin/env bash`。否则 → H3 FAIL,打印该文件及其实际首行。
#   H4(禁 PCRE / no locale-unsafe PCRE grep)
#       可执行(非注释)行中【绝不出现】PCRE 版 grep —— 即 `grep -P`(含 `-vP`/`-oP`
#       等 flag 簇)与 `grep --perl-regexp`。为什么:本机/CI 的 grep 只支持 "unibyte
#       and UTF-8 locales",一旦落到 PCRE 分支便会静默误动作(报错或行为诡异),是典型
#       的 locale 脚枪。这条禁令已在约 17 个门禁脚本的头注释里【写着】,却长期【无门强制】;
#       今日全仓零违规,故 H4 是一道"绿着上锁"的回归护栏(将来谁手滑写下 grep -P 即变红)。
#       违反 → H4 FAIL,打印该文件。两处微妙(务必照做,否则本门会误伤/自伤):
#         (a) 匹配前【必须先剥掉整行注释】(`grep -vE '^[[:space:]]*#'`)—— 因为本仓
#             约 31 行头注释(【包括本文件这段头注释自己】)在【文档化】此禁令时字面写有
#             "grep -P" 三字;不剥注释就会把这些"讲解文字"误报成违规。
#         (b) H4 的检测正则刻意写成 `grep[[:space:]]+-[[:alnum:]]*P[[:alnum:]]*|...--perl[-]regexp`,
#             用 `[-]`/`[[:alnum:]]` 字符组把字面量拆开,使【H4 自身那行检测代码】不匹配
#             自己(自匹配安全);且检测所用的 `grep -vE`/`grep -Eq` flag 簇里不含大写 P,
#             故只命中真正的 -P/--perl-regexp,而放过 -E/-F/-vE/-Eq/-oE/-rnE/-qE/-cE。
#
# 用法 / usage
#   tests/ci/gate-selfcheck-lint.sh
#
# 退出码 / exit:任一文件在 H1/H2/H3/H4 上失格 → 非零(红);全部健全 → 0(绿)。
#   拒绝空洞通过:glob 必须至少命中 1 个文件。若 tests/ci/*.sh 枚举为空(glob 坏了 / ROOT
#   算错)→ 大声失败 "refusing to pass vacuously — found 0 tests/ci/*.sh",绝不让"无可校验"
#   变成一片绿。PASS 时打印实际校验的文件数(新门陆续落地后约 18 个)。
#
# 实现约束 / constraints(与仓内其它 lint 同风格)
#   纯 bash + coreutils(bash -n / grep / head / tr),无需 docker/promtool,永远真跑
#   (纯静态解析)。locale 安全:本机 grep -P 会报 "supports only unibyte and UTF-8
#   locales",故【绝不使用 grep -P】,一律用 grep -E / [[:space:]]。所有提取/读取管道
#   以 `| tr -d '\r'` 兼容 CRLF(H3 首行、H2 逐行皆先剥 CR),并以 `|| true` 兜底防
#   pipefail 误杀。glob 以 `shopt -s nullglob` 守护,未展开的 glob 字面量绝不会被当成文件名。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CI_DIR="tests/ci"

echo "gate-selfcheck-lint: checking every $CI_DIR/*.sh guard is well-formed & strict-mode"

rc=0

# -----------------------------------------------------------------------------
# 收集校验集合 = 全部 tests/ci/*.sh(刻意【包含】编排器 run.sh 与本文件自身:
# 严格模式/语法/shebang 是对每一个 .sh 都成立的自体卫生不变量,无谁豁免)。
# nullglob 守护:目录里一个 .sh 都没有时,数组为空而非留下未展开的字面量 "tests/ci/*.sh"。
# -----------------------------------------------------------------------------
shopt -s nullglob
sh_files=( "$CI_DIR"/*.sh )
shopt -u nullglob

# 拒绝空洞通过:glob 必须至少命中 1 个文件(否则 glob 坏了 / ROOT 算错)→ 大声失败。
if [[ ${#sh_files[@]} -eq 0 ]]; then
  echo "  WARN enumerated 0 files under $CI_DIR/*.sh (ROOT=$ROOT)" >&2
  echo "       refusing to pass vacuously — found 0 tests/ci/*.sh (glob broken or wrong ROOT)" >&2
  echo "gate-selfcheck-lint: FAIL" >&2
  exit 1
fi

n_total=${#sh_files[@]}
echo "  enumerated $n_total $CI_DIR/*.sh file(s) to self-check"

# -----------------------------------------------------------------------------
# H1 — bash -n:逐文件解析校验。失败打印文件与 bash -n 的 stderr。
# -----------------------------------------------------------------------------
echo "-- H1: bash -n --"
h1_ok=0
for f in "${sh_files[@]}"; do
  if err="$(bash -n "$f" 2>&1)"; then
    echo "  ok   H1 $f"
    h1_ok=$((h1_ok + 1))
  else
    echo "  FAIL H1 $f — bash -n reported syntax error(s):" >&2
    printf '%s\n' "$err" | sed 's/^/           | /' >&2
    rc=1
  fi
done
echo "  H1 $h1_ok/$n_total ok"

# -----------------------------------------------------------------------------
# H2 — 严格模式:文件中存在一行【行首锚定】匹配 `^set -euo pipefail`。
#      先 `tr -d '\r'` 剥 CR 兼容 CRLF,再 grep -E 行首匹配(注释行以 '#' 起首,天然
#      不会误命中 `^set`;故只有真正的严格模式指令行会被认作满足)。
# -----------------------------------------------------------------------------
echo "-- H2: set -euo pipefail --"
h2_ok=0
for f in "${sh_files[@]}"; do
  if tr -d '\r' < "$f" | grep -Eq '^set -euo pipefail'; then
    echo "  ok   H2 $f"
    h2_ok=$((h2_ok + 1))
  else
    echo "  FAIL H2 $f — no line matching '^set -euo pipefail' (missing strict mode; unset-var/pipe failures would be swallowed)" >&2
    rc=1
  fi
done
echo "  H2 $h2_ok/$n_total ok"

# -----------------------------------------------------------------------------
# H3 — shebang:第 1 行恰为 `#!/usr/bin/env bash`。读首行后 `tr -d '\r'` 剥 CR。
#      失败时打印文件与其【实际】首行,便于一眼看出写歪成了什么。
# -----------------------------------------------------------------------------
echo "-- H3: shebang --"
h3_ok=0
for f in "${sh_files[@]}"; do
  line1="$(head -n 1 "$f" | tr -d '\r' || true)"
  if [[ "$line1" == '#!/usr/bin/env bash' ]]; then
    echo "  ok   H3 $f"
    h3_ok=$((h3_ok + 1))
  else
    echo "  FAIL H3 $f — line 1 must be '#!/usr/bin/env bash' but is: '$line1'" >&2
    rc=1
  fi
done
echo "  H3 $h3_ok/$n_total ok"

# -----------------------------------------------------------------------------
# H4 — 禁 locale-unsafe PCRE grep:可执行(非注释)行中不得出现 `grep -P` / `grep
#      --perl-regexp`。先 `grep -vE '^[[:space:]]*#'` 剥掉整行注释(约 31 行头注释在
#      文档化本禁令时字面含 "grep -P",不剥就会自伤);再以自匹配安全的正则检测(见头注释
#      的两处微妙 (a)/(b))。命中 → 该文件 H4 FAIL。
# -----------------------------------------------------------------------------
echo "-- H4: no locale-unsafe PCRE grep (-P / --perl-regexp) --"
h4_ok=0
for f in "${sh_files[@]}"; do
  if grep -vE '^[[:space:]]*#' "$f" | grep -Eq 'grep[[:space:]]+-[[:alnum:]]*P[[:alnum:]]*|grep[[:space:]]+--perl[-]regexp'; then
    echo "  FAIL H4 $f (executable line uses a banned PCRE grep, i.e. the -P / --perl-regexp family; use grep -E/-F/[[:space:]])" >&2
    rc=1
  else
    echo "  ok   H4 $f"
    h4_ok=$((h4_ok + 1))
  fi
done
echo "  H4 $h4_ok/$n_total ok"

# -----------------------------------------------------------------------------
# 终判 / verdict
# -----------------------------------------------------------------------------
if [[ $rc -eq 0 ]]; then
  echo "gate-selfcheck-lint: PASS ($n_total file(s): H1 $h1_ok/$n_total, H2 $h2_ok/$n_total, H3 $h3_ok/$n_total, H4 $h4_ok/$n_total)"
else
  echo "gate-selfcheck-lint: FAIL" >&2
fi
exit $rc
