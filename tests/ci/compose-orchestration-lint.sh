#!/usr/bin/env bash
# =============================================================================
# tests/ci/compose-orchestration-lint.sh — compose 编排正确性 + 逃逸防护 / lint
# =============================================================================
# 为什么存在 / why
#   docker-compose.yml 编排整个非托管资金栈。它有两条【今日为真、却无任何门强制】的
#   正交不变量 —— 一条关乎【启动顺序正确性】,一条关乎【容器逃逸防护】—— 恰是
#   "asserted-but-unenforced" 空白:
#
#     O-DEPCOND  每个 depends_on 都用【条件形式】(service_healthy/started/completed),
#                绝不用裸列表(`depends_on: [a,b]` 或 `- a` 短横列表)。
#                为什么:裸列表只等容器【被创建】就放行,不等它【健康】。资金栈里 API/
#                worker 若在 postgres/redis 尚未 ready 时就启动,会撞早期连接失败、迁移
#                竞态、甚至以为依赖缺席而降级 —— 条件形式(condition: service_healthy)才
#                真正把"依赖已就绪"钉进启动图。本仓今日 39 个 depends_on 全为条件形式。
#
#     O-ESCAPE   没有任何服务声明容器逃逸键:privileged: true / cap_add / network_mode /
#                pid / ipc。为什么:x-app-security 锚(由 compose-hardening 的 H-SEC 钉其
#                cap_drop:ALL / no-new-privileges 等)是在【锚定义处】加固;但某个服务完全
#                可以【继承锚、又用 cap_add:[SYS_ADMIN] / privileged:true / network_mode:host
#                覆盖】把加固架空 —— 那是 H-SEC 在锚级检查【抓不到】的 per-service 逃逸旁路。
#                本门正交闭合它:全仓零逃逸键 = 锚的最小权限/网络隔离无法被单服务覆盖击穿。
#
#   本门只读扫描 docker-compose.yml,即时得出结论,不硬编码任何服务名 —— 服务增删时本门
#   随之演进。与姊妹 compose 门正交、零重叠:
#     compose-hardening(H-NET 数据面 internal / H-SEC 锚四钉 / H-SCHEMA / H-MIGRATE)
#     compose-metrics-isolation(M1 api 无 host 端口 / M2 nginx 唯一发布者)
#     compose-pids/H-SEC-COVERAGE(锚被服务消费)—— 无一校验 depends_on 条件形式,亦无
#     一校验 per-service 逃逸键的【缺席】。
#
# 两条不变量 / the invariants
#   O-DEPCOND  无内联裸列表 `depends_on: [`;无块式短横列表(depends_on: 下首个子行以 `-`
#              起首);且每个块式 depends_on 的子区域含至少一个 `condition:`。反真空:
#              depends_on 总数须 >0。
#   O-ESCAPE   全仓无 `privileged: true` / `cap_add:` / `network_mode:` / `pid:` / `ipc:`
#              服务级键(缩进行首匹配;`pids_limit:` 因 `pid` 后紧跟 `s` 而不被 `pid:` 误命中,
#              `cap_drop:` 因是 drop 非 add 而不被 `cap_add:` 误命中,`networks:` 因非
#              `network_mode:` 而不被误命中)。
#
# 用法 / usage
#   tests/ci/compose-orchestration-lint.sh
#
# 退出码:任一不变量失败 / 反真空触发 → 非零(红);全绿 → 0。
#   拒绝空洞通过:compose 文件缺失/空 → FAIL;O-DEPCOND 解析到 0 个 depends_on → FAIL。
#
# 实现约束 / constraints(与仓内其它 compose lint 同风格)
#   纯 bash + coreutils(grep/awk/sed),无需 docker,永远真跑(纯文本解析)。locale 安全:
#   【绝不用 grep -P】(本机报 "supports only unibyte and UTF-8 locales"),一律 grep -E /
#   [[:space:]]。读取以 tr -d '\r' 兼容 CRLF,管道 || true 兜底防 pipefail 误杀。O-DEPCOND
#   以 awk 按缩进跟踪 depends_on 子区域(而非脆弱行内 grep)。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

CF="docker-compose.yml"

echo "compose-orchestration-lint: checking depends_on condition-form + no container-escape keys in $CF"

# 反真空:文件必须存在且非空。
if [[ ! -f "$CF" ]]; then
  echo "  FAIL required file missing: $CF (refusing to pass vacuously)" >&2
  echo "compose-orchestration-lint: FAIL" >&2; exit 1
fi
if [[ ! -s "$CF" ]]; then
  echo "  FAIL $CF is empty (refusing to pass vacuously)" >&2
  echo "compose-orchestration-lint: FAIL" >&2; exit 1
fi

rc=0
CONTENT="$(tr -d '\r' < "$CF")"

# -----------------------------------------------------------------------------
# O-DEPCOND — depends_on 全用条件形式。awk 逐 depends_on 产出:
#   DEP <line> <kind>,kind ∈ {inline-list-BAD, inline-ok, inline-no-condition,
#                             block-bad-dashlist, block-no-condition, block-ok}
#   末行 TOTAL <n>。裸列表(inline-list-BAD / block-bad-dashlist)与缺 condition
#   (inline-no-condition / block-no-condition)均判违规。
# -----------------------------------------------------------------------------
echo "-- O-DEPCOND: every depends_on uses the condition form (no bare list) --"
dep_out="$(printf '%s\n' "$CONTENT" | awk '
  function indent(s,   i){ i=0; while (substr(s,i+1,1)==" ") i++; return i }
  function close_block() {
    if (region == 1) {
      if (bad) print "DEP " depline " block-bad-dashlist"
      else if (hascond) print "DEP " depline " block-ok"
      else print "DEP " depline " block-no-condition"
      region = 0
    }
  }
  function open_if_depends(line) {
    if (line ~ /^[[:space:]]*depends_on:[[:space:]]*\[/) { total++; print "DEP " NR " inline-list-BAD"; return 1 }
    if (line ~ /^[[:space:]]*depends_on:[[:space:]]*[{]/) {
      total++
      if (line ~ /condition/) print "DEP " NR " inline-ok"; else print "DEP " NR " inline-no-condition"
      return 1
    }
    if (line ~ /^[[:space:]]*depends_on:[[:space:]]*$/) {
      total++; region = 1; depind = indent(line); firstchild = 1; hascond = 0; bad = 0; depline = NR
      return 1
    }
    return 0
  }
  {
    if (region == 1) {
      if ($0 ~ /^[[:space:]]*$/) next
      ind = indent($0)
      if (ind <= depind) {                       # 子区域结束
        close_block()
        open_if_depends($0)                       # 本行可能又是新的 depends_on
        next
      }
      t = $0; sub(/^[[:space:]]+/, "", t)
      if (firstchild == 1) { if (substr(t, 1, 1) == "-") bad = 1; firstchild = 0 }
      if ($0 ~ /condition/) hascond = 1
      next
    }
    open_if_depends($0)
  }
  END { close_block(); print "TOTAL " total + 0 }
')"

dep_total="$(printf '%s\n' "$dep_out" | sed -nE 's/^TOTAL //p' | tail -n1)"
if [[ "${dep_total:-0}" -eq 0 ]]; then
  echo "  FAIL O-DEPCOND parsed 0 depends_on blocks (parser broke? refusing to pass vacuously)" >&2
  rc=1
else
  dep_bad="$(printf '%s\n' "$dep_out" | grep -E '^DEP [0-9]+ (inline-list-BAD|block-bad-dashlist|inline-no-condition|block-no-condition)$' || true)"
  if [[ -n "$dep_bad" ]]; then
    echo "  FAIL O-DEPCOND some depends_on is a bare list or lacks a condition (startup-ordering not gated on readiness):" >&2
    printf '%s\n' "$dep_bad" | sed -E "s#^DEP ([0-9]+) (.*)#           $CF:\1  \2#" >&2
    rc=1
  else
    echo "  PASS O-DEPCOND all $dep_total depends_on block(s) use the condition form"
  fi
fi

# -----------------------------------------------------------------------------
# O-ESCAPE — 全仓无容器逃逸键(服务级、缩进行首)。
# -----------------------------------------------------------------------------
echo "-- O-ESCAPE: no service declares a container-escape key (privileged/cap_add/network_mode/pid/ipc) --"
escape_hits="$(printf '%s\n' "$CONTENT" | grep -nE '^[[:space:]]+(privileged:[[:space:]]*true|cap_add:|network_mode:|pid:[[:space:]]|ipc:[[:space:]])' || true)"
if [[ -n "$escape_hits" ]]; then
  echo "  FAIL O-ESCAPE container-escape key(s) present — a service can override the x-app-security anchor's hardening:" >&2
  printf '%s\n' "$escape_hits" | sed -E "s#^([0-9]+):#           $CF:\1  #" >&2
  rc=1
else
  echo "  PASS O-ESCAPE no service declares privileged/cap_add/network_mode/pid/ipc"
fi

if [[ $rc -eq 0 ]]; then
  echo "compose-orchestration-lint: PASS"
else
  echo "compose-orchestration-lint: FAIL" >&2
fi
exit $rc
