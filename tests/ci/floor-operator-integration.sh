#!/usr/bin/env bash
# =============================================================================
# tests/ci/floor-operator-integration.sh — floor-operator↔candidate 集成门 / gate
# =============================================================================
# 为什么存在 / why  —— 关闭最后一个"可闭合却长期跳过"的集成测试
#   cmd/finality-anchor-recovery-candidate 的 TestCandidateCommandWithReleaseBuiltFloorOperator
#   会在 W2CPAY_RELEASE_FLOOR_OPERATOR 未设时 t.Skip("release operator missing")。它是唯一
#   需要【外部 floor-operator 可执行文件】的用例:候选恢复命令通过 mTLS + 子进程握手调用该
#   operator,是端到端信任地板(trust floor)推进的真集成。
#
#   关键事实:该 operator 就是【本仓的 cmd/finality-trust-floor-operator】。因此这个 skip
#   完全可由"构建仓内该 cmd → 用其二进制路径设 W2CPAY_RELEASE_FLOOR_OPERATOR → 跑该测试"
#   来闭合。若放任其永远 t.Skip,便是一处假覆盖(测试写了、却从不真跑)。本门在普通 unit 层
#   之外(unit 无法提供该二进制)专门把它真跑起来,并【断言 RAN+PASS(非跳过)】。
#
#   本门也顺带守护:未来若有人改坏 cmd/finality-trust-floor-operator 的构建或其 CLI 契约,
#   本门会变红,而不是让该集成测试静默退回 t.Skip。
#
# 平台 / platform
#   该 cmd 与该测试均为 Linux(*_linux.go / //go:build linux),故在 golang:1.26.5 容器
#   (Linux)内构建 + 运行;无需任何数据库。
#
# 用法 / usage
#   tests/ci/floor-operator-integration.sh
#
# 环境变量 / env(与 run.sh 同约定)
#   W2CPAY_GO_IMAGE     golang 镜像,默认 golang:1.26.5(匹配 go.mod)
#   W2CPAY_GO_MODCACHE  主机 module 缓存,默认 $HOME/go/pkg/mod
#
# 退出码:该测试 RAN+PASS → 0(绿);SKIP/ABSENT/FAIL 或构建失败 → 非零(红)。
#   拒绝空洞通过:operator 构建失败 / 测试没真跑 → 大声 FAIL。
#
# 实现约束 / constraints
#   纯 Docker(本机无原生 Go),本地与 CI 行为一致。Windows 下 MSYS 路径转换以
#   MSYS_NO_PATHCONV=1 + cygpath -am 规避。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

GO_IMAGE="${W2CPAY_GO_IMAGE:-golang:1.26.5}"
MODCACHE_HOST="${W2CPAY_GO_MODCACHE:-${HOME}/go/pkg/mod}"

echo "floor-operator-integration: build cmd/finality-trust-floor-operator + run candidate↔operator integration"

if ! command -v docker >/dev/null 2>&1; then
  echo "  FAIL docker not found — cannot build operator / run integration" >&2
  echo "floor-operator-integration: FAIL" >&2
  exit 1
fi

host_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -am "$1"; else printf '%s\n' "$1"; fi; }
mkdir -p "$MODCACHE_HOST" 2>/dev/null || true

TEST=TestCandidateCommandWithReleaseBuiltFloorOperator

MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' \
docker run --rm \
  --label 'w2cpay.test=true' \
  -v "$(host_path "$ROOT"):/src" \
  -v "$(host_path "$MODCACHE_HOST"):/go/pkg/mod" \
  -w /src "$GO_IMAGE" bash -c '
    set -e
    echo "-- go build ./cmd/finality-trust-floor-operator --"
    go build -o /tmp/floor-operator ./cmd/finality-trust-floor-operator
    test -x /tmp/floor-operator || { echo "  FAIL operator binary not built/executable"; exit 2; }
    echo "-- go test '"$TEST"' with W2CPAY_RELEASE_FLOOR_OPERATOR set --"
    W2CPAY_RELEASE_FLOOR_OPERATOR=/tmp/floor-operator \
      go test ./cmd/finality-anchor-recovery-candidate/ -count=1 -timeout=300s -v \
      -run "^'"$TEST"'\$" 2>&1 | tee /tmp/fo.txt | grep -E -- "^(=== RUN|--- (PASS|SKIP|FAIL)|ok |FAIL|PASS)" || true
    echo "----- verdict (non-skip gate) -----"
    if   grep -qE -- "--- PASS: '"$TEST"'\b" /tmp/fo.txt; then echo "  RAN+PASS  '"$TEST"'"; echo "VERDICT: PASS";
    elif grep -qE -- "--- SKIP: '"$TEST"'\b" /tmp/fo.txt; then echo "  SKIPPED   '"$TEST"'  (operator not wired — would be fake-green)"; echo "VERDICT: FAIL"; exit 4;
    elif grep -qE -- "--- FAIL: '"$TEST"'\b" /tmp/fo.txt; then echo "  FAILED    '"$TEST"'"; echo "VERDICT: FAIL"; exit 4;
    else echo "  ABSENT    '"$TEST"'  (test not found — renamed/removed?)"; echo "VERDICT: FAIL"; exit 5; fi
  '

echo "floor-operator-integration: PASS"