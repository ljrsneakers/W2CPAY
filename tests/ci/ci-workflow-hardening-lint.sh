#!/usr/bin/env bash
# =============================================================================
# tests/ci/ci-workflow-hardening-lint.sh — GitHub Actions workflow 加固 / lint
# =============================================================================
# 为什么存在 / why
#   本仓所有回归门禁都由 .github/workflows/ci.yml 在托管 runner 上编排执行。这份
#   workflow 文件自身有两类【今日为真、却无任何门强制】的供应链/权限不变量,一旦被
#   无意改动会静默削弱整条发布链的信任边界 —— 恰是"asserted-but-unenforced"空白:
#
#     P1 顶层 permissions: 块存在(GITHUB_TOKEN 最小权限声明)
#        ci.yml 触发面含 push / pull_request / workflow_dispatch。若顶层
#        `permissions:`(当前 `contents: read`)整块被删,GITHUB_TOKEN 会回落到仓库
#        默认作用域(常为宽松/可写)—— 一次两行删除即把只读 token 提权成可推代码/发
#        release 的写 token。对非托管加密支付后端,这是实打实的供应链护栏。
#
#     P2 任何 permissions 块(顶层或 job 级)都不得授予 write 作用域
#        P1 只保证"块存在";P2 保证"块是只读的"。二者互补:防止有人保留 permissions:
#        壳、却把某个 scope 提成 write(如 contents: write / id-token: write / write-all)。
#
#     P3 每个 uses: 固定到版本 tag 或 40-hex SHA(禁浮动 @branch / 缺 @)
#        `uses: some/action@main` 这类浮动 ref 会在第三方改动时静默改变 CI 行为(供应链
#        投毒经典面)。本仓 7 处 uses 今日全 pin 到版本 tag,故 P3 是"绿着上锁"的护栏。
#
#   本门只读扫描 .github/workflows/ci.yml(不扫自身,故本文件头注释里的 `uses:` 讲解
#   文字无自匹配问题),即时得出结论,不硬编码任何具体 job/action 名 —— workflow 演进时
#   本门随之演进。与现存四道元门正交、零重叠:
#     ci-wiring(门名双接线)/ ci-consistency(GO_VERSION、golang tag、PG 正则、超时的值锁步)
#     / ci-gate-teeth(continue-on-error 牙齿)/ gate-selfcheck(.sh 卫生)——无一触及 ci.yml
#     的 permissions 存在性/只读性 与 uses pin。
#
# 用法 / usage
#   tests/ci/ci-workflow-hardening-lint.sh
#
# 退出码:P1/P2/P3 任一违规 → 非零(红);全部满足 → 0(绿)。
#   拒绝空洞通过:缺文件 / 空文件 / P2 扫到 0 个 permissions 块 / P3 扫到 0 个 uses →
#   大声 FAIL,绝不静默绿。
#
# 实现约束 / constraints(与仓内其它 lint 同风格)
#   纯 bash + coreutils(grep/sed/awk),无需 docker,永远真跑(纯文本解析)。locale 安全:
#   本机 grep -P 会报 "supports only unibyte and UTF-8 locales",故【绝不使用 grep -P】,
#   一律 grep -E / [[:space:]]。所有读取以 tr -d '\r' 兼容 CRLF,并以 || true 兜底防
#   pipefail 误杀。P2 以 awk 按缩进跟踪 permissions 块边界(而非脆弱行内 grep)。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CIYML=".github/workflows/ci.yml"
echo "ci-workflow-hardening-lint: checking least-privilege + action-pinning invariants in $CIYML"

rc=0

count_lines() { if [[ -z "$1" ]]; then echo 0; else printf '%s\n' "$1" | grep -c . || true; fi; }

# 反真空:文件必须存在且非空。
if [[ ! -f "$CIYML" ]]; then
  echo "  FAIL required file missing: $CIYML (refusing to pass vacuously)" >&2
  echo "ci-workflow-hardening-lint: FAIL" >&2; exit 1
fi
if [[ ! -s "$CIYML" ]]; then
  echo "  FAIL $CIYML is empty (refusing to pass vacuously)" >&2
  echo "ci-workflow-hardening-lint: FAIL" >&2; exit 1
fi

CONTENT="$(tr -d '\r' < "$CIYML")"

# -----------------------------------------------------------------------------
# P1 — 顶层 permissions: 键(列 0)必须存在。整行注释以 '#' 起首不被 ^permissions: 命中;
#      job 级缩进的 permissions: 亦不命中(P1 只认顶层)。缺失 → FAIL(核心回归:整块被删)。
# -----------------------------------------------------------------------------
echo "-- P1: top-level 'permissions:' block present (GITHUB_TOKEN least-privilege declared) --"
if printf '%s\n' "$CONTENT" | grep -qE '^permissions:'; then
  echo "  PASS P1 top-level permissions: present"
else
  echo "  FAIL P1 no top-level 'permissions:' key — GITHUB_TOKEN would default to the broad/write repo scope" >&2
  rc=1
fi

# -----------------------------------------------------------------------------
# P2 — 任何 permissions 块(顶层或 job 级)都不得含 write 作用域。awk 按缩进跟踪:
#      先剥行内/整行注释;permissions: 若带行内值(如 write-all)直接判;否则其更深缩进的
#      子行 <scope>: <value> 逐条判;遇 <= 键缩进的非空行即出块。SEEN 计数用于反真空。
#      GitHub 权限值仅 read/write/none 及 read-all/write-all,故 "含 write" 精确命中写授予。
# -----------------------------------------------------------------------------
echo "-- P2: no permissions scope (top-level or job-level) grants write / write-all --"
p2_out="$(printf '%s\n' "$CONTENT" | awk '
  function indent(s,   i){ i=0; while (substr(s,i+1,1)==" ") i++; return i }
  {
    line=$0
    sub(/[[:space:]]*#.*$/, "", line)                 # 剥行内/整行注释
    if (line ~ /^[[:space:]]*$/) next                 # 跳空行
    ind = indent(line)
    if (inperm && ind <= permind) inperm=0            # 缩进回退 → 出块(本行继续判是否新键)
    if (line ~ /^[[:space:]]*permissions:[[:space:]]*/) {
      seen++; permind = ind
      val=line; sub(/^[[:space:]]*permissions:[[:space:]]*/, "", val); gsub(/[[:space:]]+$/,"",val)
      if (val != "") { if (val ~ /write/) print "WRITE@"NR": "$0; inperm=0 }  # 行内值形式
      else inperm=1
      next
    }
    if (inperm && ind > permind) {                    # 块内 scope 条目
      v=line; sub(/^[[:space:]]*[A-Za-z0-9_-]+:[[:space:]]*/, "", v); gsub(/[[:space:]]+$/,"",v)
      if (v ~ /write/) print "WRITE@"NR": "$0
    }
  }
  END { print "SEEN="seen+0 }
')"
p2_seen="$(printf '%s\n' "$p2_out" | sed -nE 's/^SEEN=//p' | tail -n1)"
p2_viol="$(printf '%s\n' "$p2_out" | grep -E '^WRITE@' || true)"
if [[ "${p2_seen:-0}" -eq 0 ]]; then
  echo "  FAIL P2 scanned 0 permissions block(s) — sweep vacuous / format drift (refusing to pass vacuously)" >&2
  rc=1
elif [[ -n "$p2_viol" ]]; then
  echo "  FAIL P2 a permissions block grants a write scope (privilege escalation):" >&2
  printf '%s\n' "$p2_viol" | sed -E "s#^WRITE@([0-9]+): #  $CIYML:\1  #" >&2
  rc=1
else
  echo "  PASS P2 all $p2_seen permissions block(s) are read-only (no write scope)"
fi

# -----------------------------------------------------------------------------
# P3 — 每个 uses: 固定到版本 tag(v?<数字>…)或 40-hex SHA;本地复合 action(./…)豁免。
#      反真空:uses: 命中 0 → FAIL。
# -----------------------------------------------------------------------------
echo "-- P3: every 'uses:' pinned to a version tag or SHA (no floating @branch / missing @) --"
uses_lines="$(printf '%s\n' "$CONTENT" | grep -nE '^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*[^[:space:]]' || true)"
n_uses="$(count_lines "$uses_lines")"
if [[ "${n_uses:-0}" -eq 0 ]]; then
  echo "  FAIL P3 found 0 'uses:' entries — sweep vacuous / format drift (refusing to pass vacuously)" >&2
  rc=1
else
  p3_bad=0
  while IFS= read -r hit; do
    [[ -z "$hit" ]] && continue
    lineno="${hit%%:*}"; body="${hit#*:}"
    ref="$(printf '%s' "$body" | sed -E "s/^[[:space:]]*(-[[:space:]]+)?uses:[[:space:]]*//; s/[[:space:]].*$//; s/[\"']//g")"
    case "$ref" in ./*|.\\*) continue ;; esac      # 本地 action 无 @ref,豁免
    if [[ "$ref" != *@* ]]; then
      echo "  FAIL P3 $CIYML:$lineno 'uses: $ref' has no '@<ref>' pin (floating)" >&2
      p3_bad=$((p3_bad+1)); rc=1; continue
    fi
    after="${ref##*@}"
    if printf '%s' "$after" | grep -qE '^v?[0-9]+(\.[0-9]+)*([.-][A-Za-z0-9.]+)?$' \
       || printf '%s' "$after" | grep -qE '^[0-9a-f]{40}$'; then
      :
    else
      echo "  FAIL P3 $CIYML:$lineno 'uses: $ref' pinned to a floating ref '@$after' (not a version tag or SHA)" >&2
      p3_bad=$((p3_bad+1)); rc=1
    fi
  done <<< "$uses_lines"
  [[ $p3_bad -eq 0 ]] && echo "  PASS P3 all $n_uses 'uses:' entries pinned to a version tag or SHA"
fi

if [[ $rc -eq 0 ]]; then echo "ci-workflow-hardening-lint: PASS"; else echo "ci-workflow-hardening-lint: FAIL" >&2; fi
exit $rc
