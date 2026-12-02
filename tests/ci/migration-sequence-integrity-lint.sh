#!/usr/bin/env bash
# =============================================================================
# tests/ci/migration-sequence-integrity-lint.sh — 迁移文件序列完整性 / lint
# =============================================================================
# 为什么存在 / why
#   migrations/ 下是编号 SQL 迁移(今日 000001..000057,每号一 up + 一 down,共 114
#   文件)。它们的【文件系统层结构】—— 编号连续无缺口、无重号、每号 up/down 成对、
#   命名格式统一 —— 是 Runner 行为可预测、部署不漂移的前提。一个漏号 / 重号 / 缺对
#   的迁移会让 up-to-N 的行为未定义、或让某次回滚找不到对应 down。
#
#   现状缺口(本门补齐,严格【版本无关】):
#     · pg-migration-runner.sh —— 运行时门,只把空库自迁移到 54(ReleaseSchemaMax),
#       且 up-to 只 apply *up* 文件;不做 down 全量配对断言、不看 55-57 段。
#     · pg-live-catalog-audit.sql —— Glob migrations/*.up.sql 断言 [1,54] 内【恰 54 个】
#       + 6 位前缀;局限:①仅计数(缺号+重号相互抵消仍 =54,漏)②仅 up(不查 down)
#       ③上限 54(不看 55-57)④版本相关(硬断言 ==54)。
#     · dockerfile-hardening A2 —— 校验的是【Dockerfile 烤进的 sha256 清单】(制品不同),
#       且版本相关(ends-at-54)。
#     · grep tests/ci `.down.sql` = 零命中 —— **up/down 配对完全无门覆盖**。
#   故本门补三块盲区:down 配对 + 55-57 段连续/无重号 + [1,54] 的缺号↔重号抵消 + 全格式。
#
#   四条不变量(今日全仓零违规,版本无关):
#     S1  连续性:distinct 编号从 1 起、max == distinct 数(⟺ 无缺口)。
#     S2  无重号 / S3 up/down 配对:每个编号【恰 1 个 up + 恰 1 个 down】。
#     S4  命名一致:每个文件名匹配 ^[0-9]{6}_[a-z0-9_]+\.(up|down)\.sql$。
#     S5  反空洞:migrations/ 下解析到 0 个 *.sql → 大声 FAIL。
#
#   红线相容:本门【从不】断言 ==54,【不】触碰/改/apply 55-57(只把其文件名当数据读),
#   owner 日后加 000058 会自动适配 —— 与 schema54 天花板 / 55-57 cutover 决策零纠缠。
#
# 用法 / usage
#   tests/ci/migration-sequence-integrity-lint.sh
#
# 退出码:任一 S1/S2/S3/S4/S5 违规 → 非零(红);全合规 → 0(绿)。
#
# 实现约束:纯 bash,无需 docker,永远真跑。locale 安全(只用 grep -E,绝不 grep -P;
#   编号一律 `10#` 十进制求值以规避八进制/locale);tr 不涉字符集。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

MDIR="migrations"
echo "migration-sequence-integrity-lint: checking S1(contiguous) S2(no-dup) S3(up/down pairing) S4(naming) across $MDIR/*.sql"

rc=0

# ---- 收集(全路径,与 deploy-script-hygiene 同式;locale 排序)----
mapfile -t files < <(find "$MDIR" -maxdepth 1 -type f -name '*.sql' 2>/dev/null | LC_ALL=C sort)
n=${#files[@]}

# ---- S5: 反空洞 ----
if [[ $n -eq 0 ]]; then
  echo "  FAIL S5 found 0 *.sql migration files under $MDIR/ (dir moved / detector broke — refusing to pass vacuously)" >&2
  echo "migration-sequence-integrity-lint: FAIL" >&2; exit 1
fi
echo "  discovered $n migration file(s) under $MDIR/"

# ---- S4 + 计数(每编号 up/down 计数)----
declare -A upc dnc
re='^[0-9]{6}_[a-z0-9_]+\.(up|down)\.sql$'
s4_bad=0
for f in "${files[@]}"; do
  b="$(basename "$f")"
  if [[ ! "$b" =~ $re ]]; then
    echo "  FAIL S4 $b does not match strict naming ^[0-9]{6}_[a-z0-9_]+.(up|down).sql\$" >&2
    s4_bad=$((s4_bad+1)); rc=1; continue
  fi
  num6="${b:0:6}"
  num=$((10#$num6))
  kind="${b%.sql}"; kind="${kind##*.}"   # up | down
  if [[ "$kind" == "up" ]]; then
    upc[$num]=$(( ${upc[$num]:-0} + 1 ))
  else
    dnc[$num]=$(( ${dnc[$num]:-0} + 1 ))
  fi
done
[[ $s4_bad -eq 0 ]] && echo "  PASS S4 all $n file(s) match ^[0-9]{6}_[a-z0-9_]+.(up|down).sql\$"

# ---- distinct 编号集 ----
mapfile -t distinct < <(printf '%s\n' "${!upc[@]}" "${!dnc[@]}" | LC_ALL=C sort -n -u | grep . || true)
dcount=${#distinct[@]}

if [[ $dcount -eq 0 ]]; then
  echo "  FAIL parsed 0 well-formed numbered migration (all failed S4?) — refusing to pass vacuously" >&2
  rc=1
else
  mn=${distinct[0]}
  mx=${distinct[$((dcount-1))]}
  # ---- S1: 连续性 ----
  echo "-- S1: numbering contiguous 1..max (min=$mn max=$mx distinct=$dcount) --"
  if [[ $mn -eq 1 && $mx -eq $dcount ]]; then
    echo "  PASS S1 numbers form a contiguous 1..$mx range (no gaps)"
  else
    echo "  FAIL S1 numbering NOT contiguous: min=$mn max=$mx distinct=$dcount (expect min=1 and max==distinct)" >&2
    k=1
    while [[ $k -le $mx ]]; do
      if [[ -z "${upc[$k]:-}" && -z "${dnc[$k]:-}" ]]; then
        echo "         gap: no migration numbered $(printf '%06d' "$k")" >&2
      fi
      k=$((k+1))
    done
    rc=1
  fi
  # ---- S2/S3: 每号恰 1 up + 1 down ----
  echo "-- S2/S3: each number has exactly 1 up + 1 down --"
  pair_bad=0
  for k in "${distinct[@]}"; do
    u=${upc[$k]:-0}; d=${dnc[$k]:-0}
    if [[ $u -ne 1 || $d -ne 1 ]]; then
      echo "  FAIL S2/S3 $(printf '%06d' "$k") has up=$u down=$d (expect up=1 down=1 — dup number or missing pair)" >&2
      pair_bad=$((pair_bad+1)); rc=1
    fi
  done
  [[ $pair_bad -eq 0 ]] && echo "  PASS S2/S3 all $dcount number(s) have exactly 1 up + 1 down"
fi

if [[ $rc -eq 0 ]]; then echo "migration-sequence-integrity-lint: PASS"; else echo "migration-sequence-integrity-lint: FAIL" >&2; fi
exit $rc
