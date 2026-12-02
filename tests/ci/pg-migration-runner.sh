#!/usr/bin/env bash
# =============================================================================
# tests/ci/pg-migration-runner.sh — migration Runner up-to-54 真集成门禁 / gate
# =============================================================================
# 为什么存在 / why  —— 修复 pg 层"假覆盖"(fake green)
#   历史 pg job 向测试注入【通用】PGHOST/PGPORT/PGUSER/PGDATABASE,但 migration 包的
#   集成测试其 skip 门读取的是【专用】DSN 变量(W2CPAY_UP_TARGET_INTEGRATION_DATABASE_URL
#   等)。二者不匹配 → 每个测试 t.Skip 空转,pg job 却因 continue-on-error 记"绿"——
#   典型假覆盖:测试写了、门挂了、却从未真跑。
#
#   本门用【真正的 PostgreSQL 集群】把 migration 包的三道 up-to-54 Runner 集成测试
#   真跑起来,并【断言它们确实 RAN(非 SKIP/ABSENT)且 PASS】,从根上消除假绿。
#
# 为什么要【三个独立集群】/ why three isolated clusters
#   PostgreSQL 的角色(role)是【集群全局对象】,不隶属单个数据库。migration 000001
#   会创建 w2cpay_auth 等集群角色并在其迁移的库内授予对象权限。若三测试共用【同一集群】
#   仅各用不同 database,则第二个测试迁移时会命中"该角色在别的库存在残留依赖"的迁移安全
#   守卫而 RAISE(SQLSTATE P0001)。这是迁移的正当安全特性,不是缺陷。故每个测试各需一个
#   全新、空的集群。本门为三测试各起一个一次性 postgres:16 容器,由三个专用 DSN 变量分别
#   指向,再用【单个】golang 容器一次 go test 跑全部三测试(每测试各连自己的集群)。
#
# 覆盖范围与红线 / scope & red-line
#   本门只跑【空库自迁移到 v54 上限】的 Runner 测试(ReleaseSchemaMax=54),不触碰候选
#   schema 55/56/57。assemblyv2 的 35 个 *_ADMIN_DSN/_RUNTIME_DSN 集成测试与 migration
#   包的 schema56 用例需要候选迁移(runtime_bindings 表 + workflow-authority 角色仅存在于
#   000056/000057),那属于"发布路径 B / schema54 切换"的 release-owner 拓扑决策,【不在
#   本门范围】——它们保持 t.Skip 由 owner 决策后再接。assemblyv2 的 578 个纯内存单测已在
#   unit 层真跑;cmd/finality-anchor-recovery-candidate 无需 DB,亦已归入 unit 层。
#
# 三道被断言真跑的测试 / the three asserted tests
#   TestRunnerUpToBoundedIntegration            —— 1→54 全链迁移 + v54 上限 + 幂等 + 回退拒绝
#   TestRunnerUpToConcurrentRawMarkerAdvance    —— 并发下 raw marker 前进/租约纪律
#   TestRunnerReleaseSchemaLeaseBlocksRawMigration —— release-schema 租约阻塞 raw 迁移
#
# 用法 / usage
#   tests/ci/pg-migration-runner.sh
#
# 环境变量 / env(与 run.sh 同约定)
#   W2CPAY_GO_IMAGE     golang 镜像,默认 golang:1.26.5(匹配 go.mod)
#   W2CPAY_PG_IMAGE     postgres 镜像,默认 postgres:16
#   W2CPAY_GO_MODCACHE  主机 module 缓存,默认 $HOME/go/pkg/mod
#
# 退出码:三测试全 RAN+PASS → 0(绿);任一 SKIP/ABSENT/FAIL 或环境搭建失败 → 非零(红)。
#   拒绝空洞通过:docker 不可用 / postgres 起不来 / 测试没真跑 → 大声 FAIL。
#
# 实现约束 / constraints
#   纯 Docker(本机无原生 Go),本地(Windows Docker)与 CI(ubuntu Docker)行为一致。
#   容器/网络名带唯一后缀防并发碰撞;EXIT trap 保证清理;Windows 下 MSYS 路径转换以
#   MSYS_NO_PATHCONV=1 + cygpath -am 规避。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

GO_IMAGE="${W2CPAY_GO_IMAGE:-golang:1.26.5}"
PG_IMAGE="${W2CPAY_PG_IMAGE:-postgres:16}"
MODCACHE_HOST="${W2CPAY_GO_MODCACHE:-${HOME}/go/pkg/mod}"
PGPW="ci_disposable_pw_0123456789abcdef"

echo "pg-migration-runner: migration Runner up-to-54 integration (3 isolated postgres clusters)"

# docker 必备:缺则大声失败,绝不静默绿。
if ! command -v docker >/dev/null 2>&1; then
  echo "  FAIL docker not found — cannot stand up isolated postgres clusters" >&2
  echo "pg-migration-runner: FAIL" >&2
  exit 1
fi

host_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -am "$1"; else printf '%s\n' "$1"; fi; }

# 唯一后缀:PID + 秒级时间戳,避免并发/残留碰撞。
SUFFIX="$$_$(date +%s)"
NET="w2cpay-pgmig-net-${SUFFIX}"
PG_UP="w2cpay-pgmig-up-${SUFFIX}"
PG_RACE="w2cpay-pgmig-race-${SUFFIX}"
PG_LEASE="w2cpay-pgmig-lease-${SUFFIX}"

cleanup() {
  docker rm -f "$PG_UP" "$PG_RACE" "$PG_LEASE" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
cleanup
trap cleanup EXIT

echo "-- creating disposable docker network + 3 postgres:16 clusters --"
docker network create "$NET" >/dev/null

start_pg() {
  local name="$1"
  docker run -d --rm --name "$name" --network "$NET" \
    --label 'w2cpay.test=true' \
    -e POSTGRES_PASSWORD="$PGPW" -e POSTGRES_DB=appdb \
    "$PG_IMAGE" -c max_prepared_transactions=0 >/dev/null
}
start_pg "$PG_UP"
start_pg "$PG_RACE"
start_pg "$PG_LEASE"

wait_ready() {
  local name="$1" i
  for i in $(seq 1 60); do
    if docker exec "$name" pg_isready -U postgres -d appdb >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "  FAIL postgres cluster '$name' never became ready" >&2
  docker logs "$name" 2>&1 | tail -20 >&2 || true
  return 1
}
wait_ready "$PG_UP"
wait_ready "$PG_RACE"
wait_ready "$PG_LEASE"

mkdir -p "$MODCACHE_HOST" 2>/dev/null || true
base="postgres://postgres:${PGPW}@"

echo "-- running the 3 up-to-54 Runner tests (single go test, each test -> its own cluster) --"
# 每个测试各连自己的集群;共享 MIGRATIONS_DIR 指向 repo 内 migrations。
# 容器内以 verdict 循环断言三测试【真跑且 PASS】——SKIP/ABSENT/FAIL 皆非零退出。
MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' \
docker run --rm --network "$NET" \
  --label 'w2cpay.test=true' \
  -e W2CPAY_UP_TARGET_INTEGRATION_DATABASE_URL="${base}${PG_UP}:5432/appdb?sslmode=disable" \
  -e W2CPAY_UP_TARGET_RACE_INTEGRATION_DATABASE_URL="${base}${PG_RACE}:5432/appdb?sslmode=disable" \
  -e W2CPAY_RELEASE_SCHEMA_LEASE_INTEGRATION_DATABASE_URL="${base}${PG_LEASE}:5432/appdb?sslmode=disable" \
  -e W2CPAY_UP_TARGET_INTEGRATION_MIGRATIONS_DIR="/src/migrations" \
  -v "$(host_path "$ROOT"):/src" \
  -v "$(host_path "$MODCACHE_HOST"):/go/pkg/mod" \
  -w /src "$GO_IMAGE" bash -c '
    set -e
    go test ./internal/platform/migration/ -count=1 -timeout=600s -v \
      -run "TestRunnerUpToBoundedIntegration|TestRunnerUpToConcurrentRawMarkerAdvance|TestRunnerReleaseSchemaLeaseBlocksRawMigration" \
      2>&1 | tee /tmp/pgmig.txt | grep -E -- "^(=== RUN|--- (PASS|SKIP|FAIL)|ok |FAIL|PASS)" || true
    echo "----- verdict (non-skip gate) -----"
    bad=0
    for tn in TestRunnerUpToBoundedIntegration TestRunnerUpToConcurrentRawMarkerAdvance TestRunnerReleaseSchemaLeaseBlocksRawMigration; do
      if   grep -qE -- "--- PASS: ${tn}\b" /tmp/pgmig.txt; then echo "  RAN+PASS  $tn";
      elif grep -qE -- "--- SKIP: ${tn}\b" /tmp/pgmig.txt; then echo "  SKIPPED   $tn  (env not wired — this would be fake-green)"; bad=1;
      elif grep -qE -- "--- FAIL: ${tn}\b" /tmp/pgmig.txt; then echo "  FAILED    $tn"; bad=1;
      else echo "  ABSENT    $tn  (test not found — renamed/removed?)"; bad=1; fi
    done
    if [[ $bad -eq 0 ]]; then echo "VERDICT: PASS (all 3 RAN+PASS)"; else echo "VERDICT: FAIL"; exit 4; fi
  '

echo "pg-migration-runner: PASS"