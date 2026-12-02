#!/usr/bin/env bash
# =============================================================================
# tests/ci/pg-live-catalog-audit.sh — v54 活库 catalog 审计门 / gate runner
# =============================================================================
# 为什么存在 / why
#   仓内所有 catalog 审计此前都以【最小 schema_version 钉版】的迁移内 sweep 存在
#   (023/025/028/030/032/034/035 …),达标即失活。于是发布终局 schema=54 上,任何
#   post-v29 新引入的 SECURITY DEFINER 漏钉 search_path、密钥材料被 LOGIN 读到、资金
#   列丢非负 CHECK、audit_logs 被授可变权限…… 没有一道【始终运行、按 catalog 形状
#   (而非迁移号)判定】的守卫能在 v54 抓住。本门在【真 PostgreSQL 集群】上把已发布的
#   bootstrap→迁移 1..54→10 运行时 LOGIN 建起来,再跑 tests/ci/v54-live-catalog-audit.sql
#   的 13 条版本无关不变量(A1-4/B1-5/C1-4),【断言 exit 0 且打出 GATE COMPLETE】。
#
# 覆盖范围与红线 / scope & red-line
#   只把【空库自迁移到 v54 上限】建起(ReleaseSchemaMax=54),【绝不 apply 候选
#   55/56/57】——本脚本显式过滤迁移号 <=54,并回显被跳过的 55/56/57 作为证据。抬天花板
#   属"发布路径 B / schema54 切换"的 release-owner 拓扑决策,不在本门范围。
#
# 审计门只读 / read-only
#   v54-live-catalog-audit.sql 仅 SELECT pg_catalog/pg_roles/information_schema + DO 断言
#   块,零 DDL/DML/GRANT。经 TCP 127.0.0.1 以 postgres 连接运行(TCP 天然规避官方镜像
#   init 期临时 socket 服务器的竞态,见就绪门注释)。pg_authid->pg_roles 精炼使【角色能力
#   判定不再硬依赖 superuser】(pg_authid 仅超级用户可读,pg_roles 世界可读);惟脚本另有
#   若干 `::regclass` 证据查询需对应 schema 读权限,故端到端运行需一个可读 catalog+schema
#   的原则体(superuser 或 pg_read_all_data 类全读只读角色)。本 CI 门在自管的一次性集群上
#   以 postgres 运行——与同级 tests/ci/pg-migration-runner.sh 一致,亦是"审计一切"的自然视角。
#
# 用法 / usage
#   tests/ci/pg-live-catalog-audit.sh
#
# 环境变量 / env(与 run.sh / pg-migration-runner.sh 同约定)
#   W2CPAY_PG_IMAGE   postgres 镜像,默认 postgres:16
#
# 退出码:13 条不变量全过(exit 0 + GATE COMPLETE)→ 0(绿);任一 RAISE / 搭建失败 /
#   审计未跑到 GATE COMPLETE → 非零(红)。docker 不可用 / postgres 起不来 / 某迁移
#   apply 失败 → 大声 FAIL,绝不静默绿。
#
# 实现约束 / constraints
#   纯 Docker(本机无原生 Go;本门只需 postgres:16,连 golang 容器都不需要)。容器/网络
#   名带唯一后缀防并发碰撞;EXIT trap 保证清理;Windows 下 MSYS 路径转换以
#   MSYS_NO_PATHCONV=1 规避。密码全为一次性(容器随即销毁),绝不打印。
# =============================================================================
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

PG_IMAGE="${W2CPAY_PG_IMAGE:-postgres:16}"
PGDB="w2cpay"                          # 与部署 PGDATABASE 一致(bootstrap/迁移/provision 假定)
AUDIT_SQL="tests/ci/v54-live-catalog-audit.sql"
BOOTSTRAP_SQL="db/bootstrap-cluster-roles.sql"
PROVISION_SQL="db/provision-runtime-logins.sql"

echo "pg-live-catalog-audit: v54 always-run catalog audit (single disposable postgres:16)"

# docker 必备:缺则大声失败,绝不静默绿。
if ! command -v docker >/dev/null 2>&1; then
  echo "  FAIL docker not found — cannot stand up a disposable postgres cluster" >&2
  echo "pg-live-catalog-audit: FAIL" >&2
  exit 1
fi

# 必备制品:缺任一则大声失败。
for f in "$AUDIT_SQL" "$BOOTSTRAP_SQL" "$PROVISION_SQL"; do
  if [[ ! -f "$f" ]]; then
    echo "  FAIL required artifact missing: $f" >&2
    echo "pg-live-catalog-audit: FAIL" >&2
    exit 1
  fi
done

# 一次性密码(>=24 字符,provision-runtime-logins.sql 强制);随容器销毁,绝不打印。
PGPW="$(openssl rand -hex 20 2>/dev/null || echo 'ci_disposable_catalog_audit_pw_0123456789')"

# 唯一后缀:PID + 秒级时间戳,避免并发/残留碰撞。
SUFFIX="$$_$(date +%s)"
NET="w2cpay-catalog-net-${SUFFIX}"
PG="w2cpay-catalog-pg-${SUFFIX}"

cleanup() {
  docker rm -f "$PG" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
cleanup
trap cleanup EXIT

echo "-- creating disposable docker network + 1 postgres:16 cluster (db=$PGDB) --"
docker network create "$NET" >/dev/null
docker run -d --rm --name "$PG" --network "$NET" \
  --label 'w2cpay.test=true' \
  -e POSTGRES_PASSWORD="$PGPW" -e POSTGRES_DB="$PGDB" \
  "$PG_IMAGE" >/dev/null

# 就绪门:必须连到【最终服务器】而非官方镜像 init 期的临时 socket 服务器(后者仅监听
# unix socket、跑完 init 脚本即重启;此窗口内经 socket 连接会命中"database 不存在"或被
# 重启中断)。故【强制走 TCP 127.0.0.1】——临时服务器 listen_addresses='' 不监听 TCP,
# 只有最终服务器接受 TCP,天然规避 init 竞态。再以对目标库的【真查询】判就绪。
wait_ready() {
  local i
  for i in $(seq 1 90); do
    if docker exec -e PGPASSWORD="$PGPW" "$PG" \
         psql -tAqX -h 127.0.0.1 -p 5432 -U postgres -d "$PGDB" -c 'SELECT 1' >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "  FAIL postgres cluster '$PG' never became ready (final server, db=$PGDB)" >&2
  docker logs "$PG" 2>&1 | tail -20 >&2 || true
  return 1
}
wait_ready

# psql 应用一个【本机文件】到容器(经 docker exec -i 的 stdin);ON_ERROR_STOP=1 令任何
# 错误立刻非零退出。全程走 TCP 127.0.0.1(见就绪门注释)。可选的额外 -e 环境(provision
# 的 10 个 \getenv 密码)以数组透传。
apply_sql() {
  local label="$1" file="$2"; shift 2
  if ! MSYS_NO_PATHCONV=1 docker exec -i -e PGPASSWORD="$PGPW" "$@" "$PG" \
        psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -U postgres -d "$PGDB" >/tmp/w2cpay-catalog-apply.log 2>&1 < "$file"; then
    echo "  FAIL applying $label ($file):" >&2
    tail -30 /tmp/w2cpay-catalog-apply.log >&2 || true
    return 1
  fi
}

echo "-- [1/3] bootstrap cluster roles --"
apply_sql "bootstrap cluster roles" "$BOOTSTRAP_SQL"

echo "-- [2/3] applying migrations 1..54 (candidates 55/56/57 deliberately skipped) --"
mig_all=()
for f in migrations/*.up.sql; do
  [[ -e "$f" ]] || continue
  mig_all+=("$f")
done
# 数字序(零填充 6 位,字典序即数字序);过滤 <=54,记录被跳过的 55+。
IFS=$'\n' mig_all=($(printf '%s\n' "${mig_all[@]}" | sort)); unset IFS
mig_apply=(); mig_skip=()
for f in "${mig_all[@]}"; do
  num="$(basename -- "$f" | grep -oE '^[0-9]{6}' || true)"
  [[ -n "$num" ]] || { echo "  FAIL migration file without a 6-digit prefix: $f" >&2; exit 1; }
  n=$((10#$num))
  if (( n >= 1 && n <= 54 )); then mig_apply+=("$f"); else mig_skip+=("$f"); fi
done
if (( ${#mig_apply[@]} != 54 )); then
  echo "  FAIL expected exactly 54 migrations in [1,54], found ${#mig_apply[@]}" >&2
  exit 1
fi
for f in "${mig_apply[@]}"; do
  apply_sql "migration $(basename -- "$f")" "$f"
done
echo "     applied ${#mig_apply[@]} migrations (max = $(basename -- "${mig_apply[-1]}"))"
if (( ${#mig_skip[@]} > 0 )); then
  echo "     deliberately NOT applied (release-owner topology, red-line):"
  for f in "${mig_skip[@]}"; do echo "       - $(basename -- "$f")"; done
fi

echo "-- [3/3] provisioning 10 runtime LOGIN roles --"
PWENV=(
  -e "W2CPAY_DB_API_PASSWORD=$PGPW"
  -e "W2CPAY_DB_AUTH_PASSWORD=$PGPW"
  -e "W2CPAY_DB_BOOTSTRAP_PASSWORD=$PGPW"
  -e "W2CPAY_DB_WATCHER_PASSWORD=$PGPW"
  -e "W2CPAY_DB_WORKER_PASSWORD=$PGPW"
  -e "W2CPAY_DB_RATE_INGESTOR_PASSWORD=$PGPW"
  -e "W2CPAY_DB_MATCHER_PASSWORD=$PGPW"
  -e "W2CPAY_DB_RECONCILER_PASSWORD=$PGPW"
  -e "W2CPAY_DB_READONLY_PASSWORD=$PGPW"
  -e "W2CPAY_DB_BACKUP_PASSWORD=$PGPW"
)
apply_sql "runtime logins" "$PROVISION_SQL" "${PWENV[@]}"

# 就绪证据:10 个 *_login 到位。
login_count="$(docker exec -e PGPASSWORD="$PGPW" "$PG" psql -tAqX -h 127.0.0.1 -U postgres -d "$PGDB" \
  -c "SELECT count(*) FROM pg_roles WHERE rolcanlogin AND rolname LIKE 'w2cpay\_%\_login';" | tr -d '\r' || true)"
echo "     runtime LOGIN roles present: ${login_count}/10"
if [[ "$login_count" != "10" ]]; then
  echo "  FAIL expected 10 runtime LOGIN roles, found '${login_count}' (audit's C1/B4 would be vacuously green)" >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# 跑审计门:exit 0 + GATE COMPLETE 才算过。RAISE → 非零。捕获输出以便失败时全量打印。
# ---------------------------------------------------------------------------
run_audit() {
  local as_role="$1" out rc
  set +e
  out="$(MSYS_NO_PATHCONV=1 docker exec -i -e PGPASSWORD="$PGPW" "$PG" \
        psql -v ON_ERROR_STOP=1 -h 127.0.0.1 -U "$as_role" -d "$PGDB" 2>&1 < "$AUDIT_SQL")"
  rc=$?
  set -e
  if (( rc != 0 )) || ! grep -q "GATE COMPLETE" <<<"$out"; then
    echo "  FAIL audit did not pass cleanly as role '$as_role' (rc=$rc, GATE COMPLETE absent)" >&2
    printf '%s\n' "$out" >&2
    return 1
  fi
  # 成功:只回显 section/gate 关键行,保持输出简洁。
  grep -E "SECTION [AB] PASS|GATE COMPLETE|OK:" <<<"$out" | sed 's/^/     /' || true
}

echo "-- running v54 catalog audit as postgres (owns the disposable cluster; audit-everything vantage) --"
run_audit postgres
echo "     audit PASS (13/13 invariants: A1-4, B1-5, C1-4 — GATE COMPLETE)"

echo "pg-live-catalog-audit: PASS"
