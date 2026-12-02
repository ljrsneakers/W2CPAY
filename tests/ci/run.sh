#!/usr/bin/env bash
# =============================================================================
# tests/ci/run.sh — W2CPay 本地 CI 回归门禁 / local CI regression guard
# =============================================================================
# 为什么存在 / why
#   历史 CI 覆盖为零,唯一的 Go 检查(make test-go-unit)默认只编译测试两个包
#   (./internal/tenant ./cmd/api),整仓其余代码从不被 build/vet/test —— 典型
#   "假绿"。本脚本用一次性 --rm golang 容器(本机无原生 Go)对【整仓】做
#   编译 + 静态检查 + 纯内存单测,并把需要 PostgreSQL 的集成测试单列一层。
#
# Jobs
#   build     go build ./...            (硬门:整仓必须可编译)
#             + tests/ci/govet-check.sh (go vet ./... 对基线做差,仅新增即红)
#   validate  docker compose config + shell 语法 + hermetic 部署门禁子集
#             (完整 make validate 是 Linux/CI 层,见下方 NOTE)
#   unit      go test(无 PG,整仓,排除 2 个需 PG 的集成包)
#   pg        PG16 集成层(opt-in: W2CPAY_CI_WITH_PG=1);否则 SKIP
#
# 用法 / usage
#   tests/ci/run.sh [build|validate|unit|pg|all]     # 默认 all
#
# 环境变量 / env
#   W2CPAY_GO_IMAGE       容器镜像,默认 golang:1.26.5(匹配 go.mod)
#   W2CPAY_GO_MODCACHE    主机 module 缓存,默认 $HOME/go/pkg/mod
#   W2CPAY_CI_WITH_PG=1   连同 PGHOST/PGPORT/PGUSER/PGDATABASE/
#                         W2CPAY_TEST_POSTGRES_PASSWORD 启用 pg 层
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

IMAGE="${W2CPAY_GO_IMAGE:-golang:1.26.5}"
MODCACHE_HOST_RAW="${W2CPAY_GO_MODCACHE:-${HOME}/go/pkg/mod}"

# 无 PostgreSQL 时会失败的集成包 —— 从 unit 层排除,归入 pg 层。
# 复核实证(--rm golang:1.26.5 容器内 go test 无 PG 逐包实测):
#   internal/finalityanchorwitnessconsumptionassemblyv2  —— 【不排除】
#       无 PG 跑 = SKIP 35 / PASS 578 / FAIL 0 / exit 0,耗时约 129s。578 个资金装配
#       纯逻辑单测本不应被丢弃(红队线② F2 命中,已复核确认)。35 个 *_ADMIN_DSN/
#       _RUNTIME_DSN 集成测试需候选 schema 56/57(runtime_bindings 表 + workflow-authority
#       角色)= release-owner 拓扑决策,保持 t.Skip。
#   cmd/finality-anchor-recovery-candidate  —— 【已纠正,不再排除,纳入 unit】(2026-09-06)
#       无 PG、无 operator 二进制实测 = PASS 14 / SKIP 1 / FAIL 0 / exit 0,耗时约 37s。
#       它是 Linux 文件式 + mTLS,根本不需要 DB;此前"暂保留排除"属过度保守 → 假覆盖
#       (14 个真测从不在 CI 跑)。原唯一 SKIP=TestCandidateCommandWithReleaseBuiltFloorOperator
#       需 W2CPAY_RELEASE_FLOOR_OPERATOR 指向已构建的 floor operator 二进制 —— 现已由
#       tests/ci/floor-operator-integration.sh 仓内构建 cmd/finality-trust-floor-operator 并注入,
#       在 pg 层真跑 + 断言 RAN+PASS(闭合该假覆盖)。
#   internal/platform/migration  —— 【仍排除 unit】其 schema56 用例无 PG 失败(FAIL);
#       但其【空库自迁移到 v54 上限】的三道 Runner 集成测试已由【真 pg 门】跑起并断言
#       真跑(非跳过):见 tests/ci/pg-migration-runner.sh(每测试一个独立 postgres 集群)。
# 说明(修复"假覆盖"):历史 pg 层注入通用 PGHOST/...,而这些集成测试 skip 门读的是
#   bespoke DSN(W2CPAY_UP_TARGET_INTEGRATION_* 等)→ 全 t.Skip 空转成"绿"。现改由
#   tests/ci/pg-migration-runner.sh 用真集群把 migration Runner up-to-54 真跑起并【断言
#   RAN+PASS】。assemblyv2 的 35 DSN 用例与 migration 的 schema56 用例(需候选 55/56/57)
#   仍属 release-owner 拓扑决策,保持 surfaced-not-run。
PG_EXCLUDE_REGEX='internal/platform/migration$'

host_path() {
  if command -v cygpath >/dev/null 2>&1; then cygpath -am "$1"; else printf '%s\n' "$1"; fi
}

# go_container <command-string> —— 在一次性 golang 容器内跑 bash -c。
# 始终透传 5 个 PG 相关变量(未设时 docker 自动忽略,无害)。
go_container() {
  local run_id
  run_id="$( (command -v openssl >/dev/null 2>&1 && openssl rand -hex 8) || date +%s%N)"
  mkdir -p "$MODCACHE_HOST_RAW" 2>/dev/null || true
  MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' \
  docker run --rm \
    --label 'w2cpay.test=true' --label "w2cpay.test.run=${run_id}" \
    -e PGHOST -e PGPORT -e PGUSER -e PGDATABASE -e W2CPAY_TEST_POSTGRES_PASSWORD \
    -v "$(host_path "$ROOT"):/src" \
    -v "$(host_path "$MODCACHE_HOST_RAW"):/go/pkg/mod" \
    -w /src "$IMAGE" bash -c "$1"
}

hr() { printf '============================================================\n'; }
declare -a SUMMARY

record() { SUMMARY+=("$1"); }

job_build() {
  hr; echo "JOB build — go build ./...  +  go vet vs baseline"; hr
  if go_container 'set -e; echo "-- go build ./... --"; go build ./...; echo "-- go vet (baseline diff) --"; bash tests/ci/govet-check.sh'; then
    record "build     PASS"
  else
    record "build     FAIL"; return 1
  fi
}

job_unit() {
  hr; echo "JOB unit — go test (no-PG, PG-integration packages excluded)"; hr
  # -timeout is per test binary; heavy finality packages can run ~60-90s and
  # need generous margin under constrained local Docker CPU (600s ≫ observed).
  if go_container "set -e; pkgs=\$(go list ./... | grep -vE '${PG_EXCLUDE_REGEX}'); echo \"testing \$(printf '%s\n' \"\$pkgs\" | grep -c .) packages (1 PG package excluded)\"; go test \$pkgs -count=1 -timeout=600s"; then
    record "unit      PASS"
  else
    record "unit      FAIL"; return 1
  fi
}

job_validate() {
  hr; echo "JOB validate — compose config + shell syntax + hermetic deploy gates"; hr
  local rc=0
  echo "-- docker compose --env-file .env.example config --quiet --"
  MSYS_NO_PATHCONV=1 docker compose --env-file .env.example config --quiet && echo "  OK" || { echo "  FAIL"; rc=1; }
  echo "-- bash -n deploy/scripts/*.sh --"
  bash -n deploy/scripts/*.sh && echo "  OK" || { echo "  FAIL"; rc=1; }
  echo "-- sh -n entrypoints + postgres scripts --"
  sh -n deploy/nginx/entrypoint.sh deploy/redis/entrypoint.sh deploy/redis/healthcheck.sh deploy/postgres/*.sh && echo "  OK" || { echo "  FAIL"; rc=1; }
  echo "-- hermetic deploy gates --"
  for g in 008_v46_production_release_gate 010_v46_restore_candidate_ordering 011_v46_backup_metadata_authenticity; do
    if MSYS_NO_PATHCONV=1 bash "tests/deploy/$g.sh" >/dev/null 2>&1; then echo "  OK   $g"; else echo "  FAIL $g"; rc=1; fi
  done
  echo "-- promtool check rules (deploy/observability) --"
  if bash tests/ci/promtool-check.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- observability structural lint --"
  if bash tests/ci/observability-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- amtool check-config (alertmanager) --"
  if bash tests/ci/amtool-check.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- promtool check config (prometheus.yml) --"
  if bash tests/ci/prom-config-check.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- alerting consistency lint (alerts + alertmanager + RUNBOOK) --"
  if bash tests/ci/alerting-consistency-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- alert metadata completeness lint (every alert has severity + for + summary) --"
  if bash tests/ci/alert-metadata-completeness-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- amtool routes test (per-alert dispatch) --"
  if bash tests/ci/amtool-routes-test.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- alertmanager dead-receiver lint (every defined receiver is referenced by some route) --"
  if bash tests/ci/alertmanager-dead-receiver-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- recording-rule integrity lint (no dead rule / no dangling alert dep) --"
  if bash tests/ci/recording-rule-integrity-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- metric source-of-truth lint (every referenced base metric is emitted by internal/metrics/metrics.go) --"
  if bash tests/ci/metric-source-of-truth-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- rule/alert test-coverage lint (every rule & alert has >=1 unit test) --"
  if bash tests/ci/rule-test-coverage-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- RUNBOOK reference lint (no dangling RUNBOOK->record reference) --"
  if bash tests/ci/runbook-reference-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- observability orphan-rulefile lint (every deploy/observability/*.rules.yml is referenced by prometheus.yml rule_files) --"
  if bash tests/ci/observability-orphan-rulefile-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- CI wiring lint (every gate wired into both run.sh and ci.yml) --"
  if bash tests/ci/ci-wiring-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- CI consistency lint (Go toolchain + unit PG-exclude agree across run.sh/ci.yml/go.mod) --"
  if bash tests/ci/ci-consistency-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- CI workflow-hardening lint (ci.yml least-privilege permissions + pinned actions) --"
  if bash tests/ci/ci-workflow-hardening-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- nginx /metrics isolation lint (internal-only endpoint not reverse-proxied) --"
  if bash tests/ci/nginx-metrics-isolation-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- compose /metrics isolation lint (api publishes no host port; nginx is the sole publisher) --"
  if bash tests/ci/compose-metrics-isolation-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- compose deployment-hardening lint (internal networks; x-app-security anchor; funding-runtime + base-migrator schema pin) --"
  if bash tests/ci/compose-hardening-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- compose orchestration lint (depends_on condition-form; no container-escape keys) --"
  if bash tests/ci/compose-orchestration-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- compose secret-hygiene lint (no inline plaintext secret; every sensitive env is _FILE-path or \${...}) --"
  if bash tests/ci/compose-secret-hygiene-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- compose healthcheck-dependency lint (every 'condition: service_healthy' target defines a healthcheck) --"
  if bash tests/ci/compose-healthcheck-dependency-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- compose build-path existence lint (every build context/dockerfile + env_file reference resolves on disk) --"
  if bash tests/ci/compose-build-path-existence-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- compose reference-closure lint (every service secret/network/named-volume ref resolves to a top-level definition) --"
  if bash tests/ci/compose-reference-closure-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- compose depends_on graph lint (every depends_on target is a defined service; graph is a DAG) --"
  if bash tests/ci/compose-depends-on-graph-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- compose volume bind-source existence lint (every whitelisted-config volume bind source exists at repo root) --"
  if bash tests/ci/compose-volume-bind-source-existence-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- nginx edge-hardening lint (proxy_pass/upstream whitelist; TLS floor; security headers; sensitive rate-limit) --"
  if bash tests/ci/nginx-edge-hardening-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- nginx edge-resilience lint (merge_slashes; server_tokens; ssl_session_tickets; limit_conn; slow-attack timeouts) --"
  if bash tests/ci/nginx-edge-resilience-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- nginx<->compose upstream-consistency lint (every nginx upstream backend host is a real compose service) --"
  if bash tests/ci/nginx-compose-upstream-consistency-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- nginx limit-zone closure lint (every limit_req/limit_conn zone reference resolves to a definition) --"
  if bash tests/ci/nginx-limit-zone-closure-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- dockerfile image-layer hardening lint (baked release-compat schema-54 manifest; non-root USER; pinned base images) --"
  if bash tests/ci/dockerfile-hardening-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- dockerfile FLEET hardening lint (edge/sidecar production images: non-root USER; pinned base images) --"
  if bash tests/ci/dockerfile-fleet-hardening-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- dockerfile COPY-source existence lint (every statically-resolvable local COPY/ADD source exists at repo root) --"
  if bash tests/ci/dockerfile-copy-source-existence-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- deploy-script hygiene lint (deploy/**/*.sh: shebang whitelist; no CRLF; parses; nounset on non-lib) --"
  if bash tests/ci/deploy-script-hygiene-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- migration-sequence integrity lint (contiguous numbering; each number 1 up + 1 down; naming) --"
  if bash tests/ci/migration-sequence-integrity-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- dockerfile multi-stage --from closure lint (every COPY/ADD --from=stage resolves to a same-file FROM..AS stage) --"
  if bash tests/ci/dockerfile-stage-closure-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- compose healthcheck-var closure lint (every no-default W2CPAY container-env ref in a healthcheck/command is provided by its service env) --"
  if bash tests/ci/compose-healthcheck-var-closure-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- gate rc-propagation lint (every rc-accumulator gate ends with exit \$rc; callee-side of ci-gate-teeth) --"
  if bash tests/ci/gate-rc-propagation-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- CI gate-teeth lint (every wired gate's failure actually fails its lane) --"
  if bash tests/ci/ci-gate-teeth-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo "-- gate self-check lint (every tests/ci/*.sh guard is well-formed & strict-mode) --"
  if bash tests/ci/gate-selfcheck-lint.sh; then echo "  OK"; else echo "  FAIL"; rc=1; fi
  echo
  echo "NOTE: 部署门禁 001/002/003/006/007 是 Linux/CI 层检查(需 Linux 权限语义 + docker + python3),"
  echo "      本地 Windows 宿主不完整运行 —— 由 .github/workflows/ci.yml 在 ubuntu 上以 make validate 执行。"
  echo "      变量重命名漂移(previous_image → approved_image)已修复(006:214 / 007:172),回滚安全顺序"
  echo "      不变量(先探测 Matcher 再改镜像标签)恢复求值。006/007 仍【预期为红】,但归因已变:"
  echo "        006 断言 matcher 在默认部署,而 docker-compose.yml 已把 matcher 移入 profiles:[legacy-schema54](opt-in);"
  echo "        007 的 11 项 reconciler 环境白名单不含新增的 W2CPAY_PAYMENT_RUNTIME_SCHEMA_VERSION(资金运行时 schema 钉=54)。"
  echo "      二者是 schema54 切换 / 两条发布路径(A 留 legacy V1 / B 切 55-57)的 compose 体现 —— 属 release-owner"
  echo "      的资金运行时拓扑决策,不由 CI 单方改写门禁期望;待 owner 定拓扑后再对齐 006/007 断言。"
  [[ $rc -eq 0 ]] && record "validate  PASS (local subset)" || record "validate  FAIL"
  return $rc
}

job_pg() {
  hr; echo "JOB pg — 真集成层(migration Runner up-to-54 真集群 + floor-operator↔candidate + v54 活库 catalog 审计)"; hr
  # 三道真集成门(自管 Docker,不需外部 DB/DSN),消除历史假覆盖:
  #   tests/ci/pg-migration-runner.sh        —— 3 个一次性 postgres:16 集群,把 migration 包三道
  #       up-to-54 Runner 测试真跑起并断言 RAN+PASS(旧 pg 层因 DSN 不匹配全 t.Skip 空转成绿)。
  #   tests/ci/floor-operator-integration.sh —— 仓内构建 cmd/finality-trust-floor-operator 后,跑
  #       candidate↔operator mTLS 子进程集成测试并断言 RAN+PASS(该测试无 operator 二进制时永久 t.Skip)。
  #   tests/ci/pg-live-catalog-audit.sh      —— 1 个一次性 postgres:16 集群,bootstrap→迁移 1..54→10
  #       运行时 LOGIN,再跑 tests/ci/v54-live-catalog-audit.sql 的 13 条【版本无关、按 catalog 形状
  #       判定】不变量(A1-4/B1-5/C1-4),断言 exit 0 + GATE COMPLETE。补上仓内所有迁移内 sweep
  #       在 min(schema_version) 达标后即失活、v54 上无 always-run catalog 守卫的唯一诚实残留。
  # 约 7 分钟 Docker 重活,故本地默认 opt-in;CI(ci.yml pg job)无条件真跑作硬门。
  if [[ "${W2CPAY_CI_WITH_PG:-0}" != "1" ]]; then
    echo "SKIP: 设 W2CPAY_CI_WITH_PG=1 运行三道真集成门:"
    echo "        tests/ci/pg-migration-runner.sh(3 个一次性 postgres:16 集群,~6min)"
    echo "        tests/ci/floor-operator-integration.sh(构建 floor-operator + candidate↔operator 集成)"
    echo "        tests/ci/pg-live-catalog-audit.sh(1 个一次性 postgres:16 集群,v54 活库 catalog 13 不变量)"
    echo "      它们把 migration Runner up-to-54、operator 集成、v54 catalog 守卫【真跑起并断言】——修复假覆盖。"
    echo "      cmd/finality-anchor-recovery-candidate(14 无 DB 测)与 assemblyv2 的 578 纯内存单测已在 unit 真跑;"
    echo "      assemblyv2 的 35 DSN 用例 / migration 的 schema56 用例需候选 55/56/57 = release-owner 拓扑决策。"
    record "pg        SKIP (opt-in)"
    return 0
  fi
  local rc=0
  bash tests/ci/pg-migration-runner.sh || rc=1
  bash tests/ci/floor-operator-integration.sh || rc=1
  bash tests/ci/pg-live-catalog-audit.sh || rc=1
  [[ $rc -eq 0 ]] && record "pg        PASS" || { record "pg        FAIL"; return 1; }
}

main() {
  local target="${1:-all}" rc=0
  case "$target" in
    build)    job_build || rc=$? ;;
    validate) job_validate || rc=$? ;;
    unit)     job_unit || rc=$? ;;
    pg)       job_pg || rc=$? ;;
    all)
      job_build    || rc=$?
      job_validate || rc=$?
      job_unit     || rc=$?
      job_pg       || rc=$?
      ;;
    *) echo "usage: tests/ci/run.sh [build|validate|unit|pg|all]" >&2; exit 2 ;;
  esac
  hr; echo "SUMMARY"; hr
  printf '  %s\n' "${SUMMARY[@]}"
  [[ $rc -eq 0 ]] && echo "RESULT: PASS" || echo "RESULT: FAIL (rc=$rc)"
  return $rc
}

main "$@"
