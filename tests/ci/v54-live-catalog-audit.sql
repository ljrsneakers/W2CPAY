-- =============================================================================
-- tests/ci/v54-live-catalog-audit.sql
--   W2CPAY v54 活库 catalog 审计门 —— 版本无关、只读、always-run
--   version-independent, read-only, always-run live-catalog audit gate
-- =============================================================================
-- 为什么存在 / why
--   本仓所有 catalog 审计此前都以【最小 schema_version 钉版】的迁移内 sweep 形式存在
--   (023/025/028/030/032/034/035 等),它们在 min(schema_version) 达标后即【失活】。
--   于是发布终局 schema=54 上,任何 post-v29 新引入的 SECURITY DEFINER 漏钉 search_path、
--   密钥材料被 LOGIN 角色读到、资金列丢非负 CHECK、audit_logs 被授可变权限……都没有一道
--   【始终运行、按 catalog 形状(而非迁移号)判定】的守卫能在 v54 抓住。这就是整轮 v54
--   六轴审计反复引用的唯一诚实残留:"deploy-gate 对 catalog 零 live 检查、无 always-run
--   v54 catalog 守卫"。本文件即该守卫,由 tests/ci/pg-live-catalog-audit.sh 在真集群上跑。
--
-- 13 条不变量 / invariants(按 catalog 形状匹配,与迁移号解耦)
--   A1-A4  SECURITY DEFINER 信任模型:search_path 固定 / 无 PUBLIC EXECUTE / owner 非 LOGIN /
--          无 w2cpay_* 角色带 rolsuper|rolbypassrls
--   B1-B5  数据完整性:RLS 蓄意不用 / 触发器启用集正常 / 资金列非负 CHECK /
--          audit_logs append-only-by-grants / 防双分配唯一键
--   C1-C4  密钥 ACL/信封:无非-backup LOGIN 读密钥材料 / webhook 当前密钥偏唯一索引 /
--          AES-GCM 信封长度 CHECK(api_keys + webhook + mfa 三面) / 无原生私钥/KEK/DEK/wrapped-key/seed 列
--
-- 经验实证 / empirically validated
--   (a) 2026-09-05,隔离 postgres:16,mutation testing:干净 v54 库(bootstrap → 迁移 1..54
--       → 10 运行时 LOGIN)真跑 exit 0 + GATE COMPLETE;13/13 不变量各以阳性故障注入 rc=3
--       抓到、回滚后干净复跑 3 次全 exit 0;探测器无假绿/假警逻辑 bug。红队覆盖矩阵见
--       c:\tmp\v54-catalog-audit-coverage-redteam.md。
--   (b) 2026-09-07,同隔离 postgres:16:上述"唯一变更②"(C3 扩至 mfa)后,干净 v54 仍
--       exit 0 + GATE COMPLETE;破坏性亲验 drop 掉 auth.user_mfa_methods 的 nonce / ciphertext
--       信封 CHECK 任一 → C3 rc=3 指名放行(闭合 BS-C3-mfa);"唯一变更①"(pg_roles)经 C1
--       阳性注入 rc=3 独立复证。
--
-- 与 scratch 源相比的变更 / changes vs scratch source(两处,均只令守卫更严或去超级用户依赖)
--   ① `pg_catalog.pg_authid` → `pg_catalog.pg_roles`(恰 5 处:本段之下的 context 查询 + C1
--   的 3 处证据/断言 + C1 ASSERT DO 块)。本审计从不读 rolpassword,仅读
--   {oid, rolname, rolcanlogin, rolsuper} —— 全部由世界可读的 pg_roles 视图暴露(本文件
--   A3/A4/B4 段本就已 JOIN pg_catalog.pg_roles r ON r.oid=... 为证)。故语义完全等价,
--   且使【角色能力判定不再硬依赖 superuser】(pg_authid 仅超级用户可读,pg_roles 世界可读)。
--   ② C3 增第四布尔 v_m:把 AES-GCM 信封长度 CHECK 的覆盖从 {api_keys, webhook} 扩到也含
--   auth.user_mfa_methods(其 CHECK 在 000010:45-49 拆成 nonce=12 / ciphertext 两条独立约束,
--   故分别 EXISTS 后合取)。闭合红队 CONFIRMED 覆盖缺口 BS-C3-mfa —— 该表本就持 KEK 密文/nonce,
--   与前两表同属信封面,此前却不在 C3 射程,drop 其 CHECK 可被放过。此为【收紧】,净库不误报。
--   注:脚本另有若干 `::regclass` 证据查询需对应 schema 的读权限,故端到端运行需一个可读
--   catalog+schema 的原则体(superuser 或 pg_read_all_data 类全读只读角色);窄只读角色
--   (如 w2cpay_readonly_login)会在 schema USAGE 处受阻,全读 LOGIN 角色又会被 C1/C4 正确
--   抓为读密钥材料——故本审计设计上从超级用户/全读审计视角运行。CI 门在一次性集群以 postgres 跑。
--
-- 定位 / scope
--   仅覆盖 catalog STATE(本就是其职责)。运行时行为不变量(并发行锁/CAS、函数体内
--   fail-closed、信封在 Go 内解密)被迁移字节 SHA256 钉在函数体,不在本门射程内。
--   本门只读:仅 SELECT pg_catalog/pg_roles/information_schema + DO 断言块,零 DDL/DML/GRANT。
-- =============================================================================

-- =====================================================================
-- v54-live-catalog-audit.sql
-- W2CPAY hardening DRAFT (scratch; not wired into the repo).
--
-- A single, VERSION-INDEPENDENT, ALWAYS-RUN catalog audit that merges the
-- three catalog-shaped dimensions of the six-axis review into one gate:
--
--   SECTION A  -- dimension (3)  SECURITY DEFINER trust model      (N1)
--   SECTION B  -- dimension (4)  data-integrity enforcement layer  (N2)
--   SECTION C  -- dimension (6)  key / ACL / envelope integrity     (N3)
--
-- WHY THIS FILE EXISTS
--   production-release-gate.sh proves migration-BYTES identical (SHA256) but
--   runs ZERO live-catalog assertions. The repo's own catalog-wide sweeps
--   (023/025/028/030/032/034/035) are each pinned via a min(schema_version)
--   guard to v25..v29, so NONE of them RAISE on a defect introduced AFTER
--   v29 -- at v54 they are inert. This file deliberately does NOT gate on
--   schema_version, so it also fires on post-v29 regressions of the axis
--   (3)/(4)/(6) catalog invariants. Axes (5) concurrency and (6) crypto are
--   additionally pinned in the migration function BODIES (SHA256-locked), so
--   this catalog guard is the missing always-on complement for the parts of
--   the trust model that live in catalog STATE (grants, search_path, owners,
--   triggers, CHECKs, unique keys, secret-material ACLs).
--
-- PROPERTIES
--   * Read-only: SELECT / DO only. No DDL, DML, or GRANT. Zero writes.
--   * Version-independent: matches by catalog SHAPE (role capability, column
--     name, index / constraint predicate, proconfig), never by migration no.
--   * Self-contained: every invariant RAISEs EXCEPTION and names each offender.
--
-- RUN AS A GATE (fail-fast):  psql -X -v ON_ERROR_STOP=1 -f v54-live-catalog-audit.sql
-- RUN FOR EVIDENCE (no abort): psql -X -v ON_ERROR_STOP=0 -f v54-live-catalog-audit.sql
--   (ON_ERROR_STOP is controlled from the CLI, not \set here, so the same
--    file either fails fast as a deploy gate or prints every section for an
--    evidence capture.)
--
-- ONE DOCUMENTED EXCEPTION (owner decision, 2026-09-03):
--   The DR logical-backup principal w2cpay_backup (and its login member
--   w2cpay_backup_login) is GRANTed broad SELECT on encrypted-at-rest values
--   by design -- migrations/000004_runtime_grants.up.sql:145 comment:
--     "Backup has read access to encrypted-at-rest values, but no write or
--      owner membership. The backup job should connect only from the private
--      network."
--   The ciphertext is an AES-256-GCM envelope whose KEK is injected from the
--   deploy environment and is NEVER stored in the database (see N3.4 = 0
--   native key columns), so a leaked backup credential cannot decrypt it;
--   password_hash is a one-way hash inherent to any DB backup. Owner chose
--   "accept + whitelist": N3.1 exempts backup-role members as the SINGLE
--   documented exception and still RAISEs for ANY OTHER login role reading
--   secret material. A tightening (column-list the backup grant to exclude
--   the 6 key-material columns) was recorded as an honest hardening backlog
--   item, NOT applied -- it would degrade logical-backup recoverability and
--   requires a migration window.
-- =====================================================================

\pset pager off
\timing off

\echo '################################################################'
\echo '# W2CPAY v54 LIVE-CATALOG AUDIT  (dimensions 3/4/6, always-run)'
\echo '################################################################'
SELECT current_setting('server_version') AS server_version,
       current_database()                AS database,
       now()                             AS run_at;

\echo ''
\echo '--- context: non-superuser LOGIN principals (production connection roles) ---'
SELECT rolname
FROM pg_catalog.pg_roles
WHERE rolcanlogin AND NOT rolsuper
ORDER BY 1;


-- #####################################################################
-- ##  SECTION A -- dimension (3): SECURITY DEFINER trust model  (N1)
-- ##
-- ##  A "w2cpay-related SECURITY DEFINER function" = every prosecdef
-- ##  function that is EITHER in a namespace owned by a w2cpay_* role OR
-- ##  is itself owned by a w2cpay_* role (owner-name match auto-covers any
-- ##  future app schema, and the OR-owner arm catches a definer function
-- ##  smuggled into a non-w2cpay schema but owned by an app role).
-- #####################################################################
\echo ''
\echo '=== SECTION A -- SECURITY DEFINER trust model (4 invariants) ==='

DO $audit_a$
DECLARE
    v_total_definer    int;
    v_missing_sp_cnt   int;
    v_missing_sp_list  text;
    v_public_exec_cnt  int;
    v_public_exec_list text;
    v_login_owner_cnt  int;
    v_login_owner_list text;
    v_super_role_cnt   int;
    v_super_role_list  text;
BEGIN
    SELECT count(*) INTO v_total_definer
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    WHERE p.prosecdef
      AND ( pg_catalog.pg_get_userbyid(n.nspowner) LIKE 'w2cpay\_%'
         OR pg_catalog.pg_get_userbyid(p.proowner)  LIKE 'w2cpay\_%' );

    -- A1: every such definer function pins search_path in proconfig.
    SELECT count(*),
           string_agg(
             n.nspname || '.' || p.proname
             || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')', ', ')
      INTO v_missing_sp_cnt, v_missing_sp_list
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
    WHERE p.prosecdef
      AND ( pg_catalog.pg_get_userbyid(n.nspowner) LIKE 'w2cpay\_%'
         OR pg_catalog.pg_get_userbyid(p.proowner)  LIKE 'w2cpay\_%' )
      AND NOT EXISTS (
          SELECT 1
          FROM unnest(COALESCE(p.proconfig, ARRAY[]::text[])) AS cfg(setting)
          WHERE cfg.setting LIKE 'search_path=%'
      );
    IF v_missing_sp_cnt > 0 THEN
        RAISE EXCEPTION
          'A1/N1.1 SECURITY DEFINER function(s) without a pinned search_path (count=%): %',
          v_missing_sp_cnt, v_missing_sp_list;
    END IF;

    -- A2: no such definer function is EXECUTE-able by PUBLIC (NULL proacl =>
    -- inherits the built-in PUBLIC-EXECUTE default, so it is included).
    SELECT count(*), string_agg(sig, ', ')
      INTO v_public_exec_cnt, v_public_exec_list
    FROM (
        SELECT DISTINCT
               n.nspname || '.' || p.proname
               || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')' AS sig
        FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        CROSS JOIN LATERAL
             aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) AS a
        WHERE p.prosecdef
          AND ( pg_catalog.pg_get_userbyid(n.nspowner) LIKE 'w2cpay\_%'
             OR pg_catalog.pg_get_userbyid(p.proowner)  LIKE 'w2cpay\_%' )
          AND a.grantee = 0
          AND a.privilege_type = 'EXECUTE'
    ) s;
    IF v_public_exec_cnt > 0 THEN
        RAISE EXCEPTION
          'A2/N1.2 SECURITY DEFINER function(s) EXECUTE-able by PUBLIC (count=%): %',
          v_public_exec_cnt, v_public_exec_list;
    END IF;

    -- A3: every such definer function's owner role is NOLOGIN.
    SELECT count(*), string_agg(sig, ', ')
      INTO v_login_owner_cnt, v_login_owner_list
    FROM (
        SELECT DISTINCT
               n.nspname || '.' || p.proname
               || '(' || pg_catalog.pg_get_function_identity_arguments(p.oid) || ')'
               || ' owner=' || r.rolname AS sig
        FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
        JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
        WHERE p.prosecdef
          AND ( pg_catalog.pg_get_userbyid(n.nspowner) LIKE 'w2cpay\_%'
             OR pg_catalog.pg_get_userbyid(p.proowner)  LIKE 'w2cpay\_%' )
          AND r.rolcanlogin
    ) s;
    IF v_login_owner_cnt > 0 THEN
        RAISE EXCEPTION
          'A3/N1.3 SECURITY DEFINER function(s) owned by a LOGIN role (count=%): %',
          v_login_owner_cnt, v_login_owner_list;
    END IF;

    -- A4: no w2cpay_* role carries rolsuper or rolbypassrls.
    SELECT count(*),
           string_agg(
             rolname
             || CASE WHEN rolsuper     THEN ' SUPERUSER' ELSE '' END
             || CASE WHEN rolbypassrls THEN ' BYPASSRLS' ELSE '' END, ', ')
      INTO v_super_role_cnt, v_super_role_list
    FROM pg_catalog.pg_roles
    WHERE rolname LIKE 'w2cpay\_%'
      AND (rolsuper OR rolbypassrls);
    IF v_super_role_cnt > 0 THEN
        RAISE EXCEPTION
          'A4/N1.4 w2cpay role(s) with rolsuper/rolbypassrls (count=%): %',
          v_super_role_cnt, v_super_role_list;
    END IF;

    RAISE NOTICE
      'SECTION A PASS (in-scope definer funcs=%, missing search_path=0, PUBLIC EXECUTE=0, LOGIN owners=0, super/bypassrls roles=0)',
      v_total_definer;
END
$audit_a$;


-- #####################################################################
-- ##  SECTION B -- dimension (4): data-integrity enforcement  (N2)
-- ##  "Application table/schema" = any namespace that is not a system
-- ##  schema (pg_catalog, information_schema, pg_toast, pg_temp*).
-- #####################################################################
\echo ''
\echo '=== SECTION B -- data-integrity enforcement (5 invariants) ==='

-- B1: RLS deliberately unused on all application tables.
DO $audit_b1$
DECLARE
    v_offenders text;
BEGIN
    SELECT string_agg(format('%I.%I (relrowsecurity=%s,relforcerowsecurity=%s)',
                             n.nspname, c.relname,
                             c.relrowsecurity, c.relforcerowsecurity), ', '
                      ORDER BY n.nspname, c.relname)
      INTO v_offenders
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.relkind IN ('r','p')
       AND n.nspname NOT IN ('pg_catalog','information_schema')
       AND n.nspname NOT LIKE 'pg_%'
       AND (c.relrowsecurity OR c.relforcerowsecurity);
    IF v_offenders IS NOT NULL THEN
        RAISE EXCEPTION
          'B1/N2.1 RLS-enabled application table(s) found (RLS must stay unused): %',
          v_offenders;
    END IF;
END
$audit_b1$;

-- B2: trigger enablement set. tgenabled O=origin/local, D=disabled,
-- R=replica-only, A=always. Expected: exactly one ALWAYS trigger, the MFA
-- enrollment immutability guard; no other ALWAYS/REPLICA, no DISABLED.
DO $audit_b2$
DECLARE
    v_expected_count int;
    v_offenders      text;
BEGIN
    SELECT count(*)
      INTO v_expected_count
      FROM pg_trigger t
      JOIN pg_class   c ON c.oid = t.tgrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE t.tgenabled = 'A'
       AND n.nspname = 'auth'
       AND c.relname = 'initial_admin_mfa_enrollments'
       AND t.tgname  = 'trg_initial_admin_mfa_enrollment_immutable';
    IF v_expected_count <> 1 THEN
        RAISE EXCEPTION
          'B2/N2.2 expected ALWAYS trigger auth.initial_admin_mfa_enrollments.trg_initial_admin_mfa_enrollment_immutable present % time(s), want exactly 1',
          v_expected_count;
    END IF;

    SELECT string_agg(format('%I.%I.%I(tgenabled=%s,internal=%s)',
                             n.nspname, c.relname, t.tgname,
                             t.tgenabled, t.tgisinternal), ', '
                      ORDER BY n.nspname, c.relname, t.tgname)
      INTO v_offenders
      FROM pg_trigger t
      JOIN pg_class   c ON c.oid = t.tgrelid
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE (
              t.tgenabled = 'D'
              OR t.tgenabled = 'R'
              OR (t.tgenabled = 'A'
                  AND NOT (n.nspname = 'auth'
                           AND c.relname = 'initial_admin_mfa_enrollments'
                           AND t.tgname  = 'trg_initial_admin_mfa_enrollment_immutable'))
           );
    IF v_offenders IS NOT NULL THEN
        RAISE EXCEPTION
          'B2/N2.2 anomalous trigger enablement (disabled / replica / unexpected-always): %',
          v_offenders;
    END IF;
END
$audit_b2$;

-- B3: every money / atomic-amount numeric column in payments|chain|wallet|
-- pricing is constrained NON-NEGATIVE by a CHECK. A candidate is bounded when
-- EITHER (i) DIRECT -- a table CHECK (or its domain constraint) ties it to a
-- non-negative literal via >= / > / = / BETWEEN; OR (ii) RELATIONAL -- tied
-- (>= / > / =) to a same-table peer that is itself DIRECT-bounded (one
-- transitivity level). Detection is fail-SAFE: unrecognised bound forms are
-- FLAGGED, never silently passed.
DO $audit_b3$
DECLARE
    v_offenders text;
BEGIN
    WITH candidate AS (
        SELECT n.nspname AS schema_name, c.relname AS table_name,
               a.attname AS column_name, c.oid AS reloid, a.atttypid AS typoid
          FROM pg_attribute a
          JOIN pg_class     c ON c.oid = a.attrelid
          JOIN pg_namespace n ON n.oid = c.relnamespace
          JOIN pg_type      ty ON ty.oid = a.atttypid
          LEFT JOIN pg_type bt ON bt.oid = ty.typbasetype
         WHERE c.relkind IN ('r','p')
           AND a.attnum > 0
           AND NOT a.attisdropped
           AND n.nspname IN ('payments','chain','wallet','pricing')
           AND a.attname ~* '(amount|atomic|balance)'
           AND COALESCE(bt.typname, ty.typname) IN ('numeric','int2','int4','int8')
    ),
    tconstr AS (
        SELECT conrelid AS reloid, pg_get_constraintdef(oid) AS def
          FROM pg_constraint WHERE contype = 'c'
    ),
    direct AS (
        SELECT DISTINCT c.reloid, c.column_name
          FROM candidate c
          JOIN tconstr k ON k.reloid = c.reloid
         WHERE k.def ~* ('\m' || c.column_name || '\M\s*(>=?|=)\s*\(?\d')
            OR k.def ~* ('\m' || c.column_name || '\M\s+between\s+\(?\d')
        UNION
        SELECT DISTINCT c.reloid, c.column_name
          FROM candidate c
          JOIN pg_constraint dc ON dc.contypid = c.typoid AND dc.contype = 'c'
         WHERE pg_get_constraintdef(dc.oid) ~* '\mvalue\M\s*(>=?|=)\s*\(?\d'
    ),
    relational AS (
        SELECT DISTINCT c.reloid, c.column_name
          FROM candidate c
          JOIN direct   d ON d.reloid = c.reloid AND d.column_name <> c.column_name
          JOIN tconstr  k ON k.reloid = c.reloid
         WHERE k.def ~* ('\m'||c.column_name||'\M\s*(>=?|=)\s*\m'||d.column_name||'\M')
            OR k.def ~* ('\m'||d.column_name||'\M\s*=\s*\m'||c.column_name||'\M')
    ),
    satisfied AS (
        SELECT reloid, column_name FROM direct
        UNION
        SELECT reloid, column_name FROM relational
    )
    SELECT string_agg(format('%I.%I.%I',
                             cand.schema_name, cand.table_name, cand.column_name), ', '
                      ORDER BY cand.schema_name, cand.table_name, cand.column_name)
      INTO v_offenders
      FROM candidate cand
      LEFT JOIN satisfied s
             ON s.reloid = cand.reloid AND s.column_name = cand.column_name
     WHERE s.reloid IS NULL;
    IF v_offenders IS NOT NULL THEN
        RAISE EXCEPTION
          'B3/N2.3 money/atomic column(s) without a non-negativity CHECK (>=0/>0, >= positive literal, or tied to a bounded amount): %',
          v_offenders;
    END IF;
END
$audit_b3$;

-- B4: audit.audit_logs is append-only-BY-GRANTS. No NON-SUPERUSER LOGIN role
-- may hold UPDATE / DELETE / TRUNCATE (table- or column-level, incl.
-- inherited). Superusers are excluded on purpose (they bypass grants; a
-- bootstrap superuser exists in every cluster). "No w2cpay runtime role is
-- itself superuser" is A4's job.
DO $audit_b4$
DECLARE
    v_offenders text := NULL;
    v_reloid    oid;
BEGIN
    SELECT c.oid INTO v_reloid
      FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'audit' AND c.relname = 'audit_logs';
    IF v_reloid IS NULL THEN
        RAISE EXCEPTION 'B4/N2.4 audit.audit_logs not found — cannot assert append-only invariant';
    END IF;

    WITH login_roles AS (
        SELECT rolname FROM pg_roles WHERE rolcanlogin AND NOT rolsuper
    ),
    holders AS (
        SELECT r.rolname, 'UPDATE'::text AS priv
          FROM login_roles r WHERE has_table_privilege(r.rolname, v_reloid, 'UPDATE')
        UNION ALL
        SELECT r.rolname, 'DELETE'
          FROM login_roles r WHERE has_table_privilege(r.rolname, v_reloid, 'DELETE')
        UNION ALL
        SELECT r.rolname, 'TRUNCATE'
          FROM login_roles r WHERE has_table_privilege(r.rolname, v_reloid, 'TRUNCATE')
        UNION ALL
        SELECT r.rolname, 'UPDATE(col:' || a.attname || ')'
          FROM login_roles r
          JOIN pg_attribute a ON a.attrelid = v_reloid AND a.attnum > 0 AND NOT a.attisdropped
         WHERE has_column_privilege(r.rolname, v_reloid, a.attname, 'UPDATE')
           AND NOT has_table_privilege(r.rolname, v_reloid, 'UPDATE')
    )
    SELECT string_agg(format('%s=>%s', rolname, priv), ', ' ORDER BY rolname, priv)
      INTO v_offenders
      FROM holders;
    IF v_offenders IS NOT NULL THEN
        RAISE EXCEPTION
          'B4/N2.4 LOGIN role(s) hold mutation privilege on audit.audit_logs (must be append-only): %',
          v_offenders;
    END IF;
END
$audit_b4$;

-- B5: no-double-allocation unique keys exist (UNIQUE constraint or standalone
-- UNIQUE INDEX both surface as a unique index of that name).
DO $audit_b5$
DECLARE
    v_missing text;
BEGIN
    WITH expected(name) AS (
        VALUES ('uq_payment_allocations_event'),
               ('uq_v28_exact_reservation_allocation'),
               ('uq_active_wallet_amount')
    )
    SELECT string_agg(e.name, ', ' ORDER BY e.name)
      INTO v_missing
      FROM expected e
     WHERE NOT EXISTS (
        SELECT 1
          FROM pg_class i
          JOIN pg_index ix ON ix.indexrelid = i.oid
         WHERE i.relkind = 'i' AND i.relname = e.name AND ix.indisunique
     );
    IF v_missing IS NOT NULL THEN
        RAISE EXCEPTION 'B5/N2.5 missing no-double-allocation unique key(s): %', v_missing;
    END IF;
    RAISE NOTICE 'SECTION B PASS (RLS unused, trigger set nominal, money columns bounded, audit_logs append-only, allocation unique keys present)';
END
$audit_b5$;


-- #####################################################################
-- ##  SECTION C -- dimension (6): key / ACL / envelope integrity  (N3)
-- ##  SECRET-MATERIAL COLUMN NAMES (name-based, whole-DB scan):
-- ##    secret_ciphertext, secret_nonce, secret_key_version, secret_hash,
-- ##    secret_envelope_version, password_hash.
-- ##
-- ##  C1 HARD-FAIL SCOPE = KEK / api-key / MFA / password material. Reads
-- ##  outside the hard scope are reported, not failed:
-- ##    KA-1  payments.invoices.checkout_token_* (settlement watchers;
-- ##          env-scoped decrypt) -- not KEK/api-key/MFA/password.
-- ##    KA-2  webhook.secret_versions.* (webhook HMAC signing secret).
-- ##    KA-3  w2cpay_backup DR principal -- the SINGLE documented exception
-- ##          (owner decision 2026-09-03; see header). A login role that is a
-- ##          member of w2cpay_backup ALREADY has full at-rest read by design,
-- ##          so an extra direct grant to the same columns adds no exposure
-- ##          for that role; the guard still RAISEs for any NON-backup login
-- ##          role reading secret material.
-- #####################################################################
\echo ''
\echo '=== SECTION C -- key / ACL / envelope integrity (4 invariants) ==='
\echo ''
\echo '--- [C1 evidence] rolcanlogin(non-super) x secret-material column SELECT (full ground truth) ---'
WITH sens(col) AS (
    VALUES ('secret_ciphertext'), ('secret_nonce'), ('secret_key_version'),
           ('secret_hash'), ('secret_envelope_version'), ('password_hash')
)
SELECT r.rolname AS login_role,
       n.nspname AS schema,
       c.relname AS object,
       a.attname AS column,
       CASE
         WHEN n.nspname = 'webhook' AND c.relname = 'secret_versions'
           THEN 'KA-2 known-accepted (webhook HMAC secret; out of hard scope)'
         WHEN to_regrole('w2cpay_backup') IS NOT NULL
              AND pg_catalog.pg_has_role(r.oid, to_regrole('w2cpay_backup')::oid, 'MEMBER')
           THEN 'KA-3 documented DR backup principal (000004:145; accepted 2026-09-03)'
         ELSE 'HARD-FAIL SCOPE (KEK/api-key/MFA/password)'
       END AS classification
FROM pg_catalog.pg_roles r
JOIN pg_catalog.pg_class c      ON c.relkind IN ('r','p','v','m','f')
JOIN pg_catalog.pg_namespace n  ON n.oid = c.relnamespace
JOIN pg_catalog.pg_attribute a  ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
JOIN sens                       ON sens.col = a.attname
WHERE r.rolcanlogin AND NOT r.rolsuper
  AND n.nspname NOT IN ('pg_catalog','information_schema')
  AND pg_catalog.has_column_privilege(r.oid, c.oid, a.attname, 'SELECT')
ORDER BY classification, 1, 2, 3, 4;

\echo ''
\echo '--- [C1 isolation] distinct LOGIN roles with any HARD-SCOPE secret read (expect 0 after KA-2/KA-3 exclusions) ---'
WITH sens(col) AS (
    VALUES ('secret_ciphertext'), ('secret_nonce'), ('secret_key_version'),
           ('secret_hash'), ('secret_envelope_version'), ('password_hash')
)
SELECT r.rolname AS login_role_with_hardscope_secret_read
FROM pg_catalog.pg_roles r
JOIN pg_catalog.pg_class c      ON c.relkind IN ('r','p','v','m','f')
JOIN pg_catalog.pg_namespace n  ON n.oid = c.relnamespace
JOIN pg_catalog.pg_attribute a  ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
JOIN sens                       ON sens.col = a.attname
WHERE r.rolcanlogin AND NOT r.rolsuper
  AND n.nspname NOT IN ('pg_catalog','information_schema')
  AND NOT (n.nspname = 'webhook' AND c.relname = 'secret_versions')          -- KA-2
  AND NOT ( to_regrole('w2cpay_backup') IS NOT NULL                          -- KA-3
            AND pg_catalog.pg_has_role(r.oid, to_regrole('w2cpay_backup')::oid, 'MEMBER') )
  AND pg_catalog.has_column_privilege(r.oid, c.oid, a.attname, 'SELECT')
GROUP BY r.rolname
ORDER BY 1;

\echo ''
\echo '--- [C1 KA-1 report] checkout_token_* SELECT matrix (settlement watchers; env-scoped decrypt) ---'
WITH ck(col) AS (
    VALUES ('checkout_token_ciphertext'), ('checkout_token_hash'),
           ('checkout_token_key_version'), ('checkout_token_nonce')
)
SELECT r.rolname AS role, r.rolcanlogin AS can_login,
       n.nspname AS schema, c.relname AS object, a.attname AS column
FROM pg_catalog.pg_roles r
JOIN pg_catalog.pg_class c      ON c.relkind IN ('r','p','v','m','f')
JOIN pg_catalog.pg_namespace n  ON n.oid = c.relnamespace
JOIN pg_catalog.pg_attribute a  ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
JOIN ck                         ON ck.col = a.attname
WHERE NOT r.rolsuper
  AND n.nspname NOT IN ('pg_catalog','information_schema')
  AND pg_catalog.has_column_privilege(r.oid, c.oid, a.attname, 'SELECT')
ORDER BY 1, 4, 5;

\echo ''
\echo '--- [C2 evidence] partial-unique current-webhook-secret index ---'
SELECT c.relname AS index_name, pg_catalog.pg_get_indexdef(i.indexrelid) AS indexdef
FROM pg_catalog.pg_index i
JOIN pg_catalog.pg_class c     ON c.oid = i.indexrelid
JOIN pg_catalog.pg_class t     ON t.oid = i.indrelid
JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
WHERE n.nspname = 'webhook' AND t.relname = 'secret_versions'
  AND i.indisunique AND i.indpred IS NOT NULL
ORDER BY 1;

\echo ''
\echo '--- [C3 evidence] merchant.api_keys unique + check constraints ---'
SELECT conname, pg_catalog.pg_get_constraintdef(oid) AS def
FROM pg_catalog.pg_constraint
WHERE conrelid = 'merchant.api_keys'::regclass AND contype IN ('u','c')
ORDER BY 1;
\echo '--- [C3 evidence] webhook.secret_versions check constraints ---'
SELECT conname, pg_catalog.pg_get_constraintdef(oid) AS def
FROM pg_catalog.pg_constraint
WHERE conrelid = 'webhook.secret_versions'::regclass AND contype = 'c'
ORDER BY 1;
\echo '--- [C3 evidence] auth.user_mfa_methods check constraints (envelope; split nonce/ciphertext) ---'
SELECT conname, pg_catalog.pg_get_constraintdef(oid) AS def
FROM pg_catalog.pg_constraint
WHERE conrelid = 'auth.user_mfa_methods'::regclass AND contype = 'c'
ORDER BY 1;

\echo ''
\echo '--- [C4 evidence] native private-key/KEK/DEK/wrapped-key/seed columns (expect 0 rows) ---'
SELECT n.nspname AS schema, c.relname AS object, a.attname AS column,
       pg_catalog.format_type(a.atttypid, a.atttypmod) AS type
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
WHERE c.relkind IN ('r','p')
  AND n.nspname NOT IN ('pg_catalog','information_schema')
  AND a.attname ~* '(^|_)(private_key|kek|dek|wrapped_key|xpriv|xprv|mnemonic|seed_phrase|wif|keystore)(_|$)'
  AND a.attname !~* '(^|_)(secret_key_version|key_version|key_id)(_|$)'
ORDER BY 1, 2, 3;

-- ---- SECTION C hard assertions --------------------------------------
\echo ''
\echo '--- [C1 ASSERT] no NON-backup LOGIN role may read KEK/api-key/MFA/password bytes ---'
DO $audit_c1$
DECLARE v_count int; v_detail text;
BEGIN
    WITH sens(col) AS (
        VALUES ('secret_ciphertext'), ('secret_nonce'), ('secret_key_version'),
               ('secret_hash'), ('secret_envelope_version'), ('password_hash')
    )
    SELECT count(*),
           string_agg(format('%s -> %I.%I.%I', r.rolname, n.nspname, c.relname, a.attname),
                      '; ' ORDER BY r.rolname, n.nspname, c.relname, a.attname)
    INTO v_count, v_detail
    FROM pg_catalog.pg_roles r
    JOIN pg_catalog.pg_class c      ON c.relkind IN ('r','p','v','m','f')
    JOIN pg_catalog.pg_namespace n  ON n.oid = c.relnamespace
    JOIN pg_catalog.pg_attribute a  ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
    JOIN sens                       ON sens.col = a.attname
    WHERE r.rolcanlogin AND NOT r.rolsuper
      AND n.nspname NOT IN ('pg_catalog','information_schema')
      AND NOT (n.nspname = 'webhook' AND c.relname = 'secret_versions')          -- KA-2
      AND NOT ( to_regrole('w2cpay_backup') IS NOT NULL                          -- KA-3
                AND pg_catalog.pg_has_role(r.oid, to_regrole('w2cpay_backup')::oid, 'MEMBER') )
      AND pg_catalog.has_column_privilege(r.oid, c.oid, a.attname, 'SELECT');
    IF v_count > 0 THEN
        RAISE EXCEPTION 'C1/N3.1 VIOLATION: % NON-backup LOGIN-role KEK/api-key/MFA/password secret-material SELECT grant(s): %',
            v_count, v_detail;
    END IF;
    RAISE NOTICE 'C1/N3.1 OK: no non-backup LOGIN role can read KEK/api-key/MFA/password secret material (DR backup w2cpay_backup whitelisted per owner decision).';
END $audit_c1$;

\echo '--- [C2 ASSERT] partial-unique current-webhook-secret index ---'
DO $audit_c2$
DECLARE v_ok boolean;
BEGIN
    SELECT EXISTS (
        SELECT 1 FROM pg_catalog.pg_index i
        JOIN pg_catalog.pg_class t     ON t.oid = i.indrelid
        JOIN pg_catalog.pg_namespace n ON n.oid = t.relnamespace
        WHERE n.nspname = 'webhook' AND t.relname = 'secret_versions'
          AND i.indisunique AND i.indpred IS NOT NULL
          AND pg_catalog.pg_get_indexdef(i.indexrelid) ILIKE '%(endpoint_id)%'
          AND pg_catalog.pg_get_expr(i.indpred, i.indrelid) ILIKE '%CURRENT%'
    ) INTO v_ok;
    IF NOT v_ok THEN
        RAISE EXCEPTION 'C2/N3.2 VIOLATION: partial-unique current-secret index missing on webhook.secret_versions(endpoint_id) WHERE status=CURRENT';
    END IF;
    RAISE NOTICE 'C2/N3.2 OK: partial-unique current-webhook-secret index present.';
END $audit_c2$;

\echo '--- [C3 ASSERT] KEK-nonce uniqueness + envelope length CHECKs (api_keys / webhook / mfa) ---'
DO $audit_c3$
DECLARE v_u boolean; v_a boolean; v_w boolean; v_m boolean;
BEGIN
    SELECT
      (
        EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                WHERE conrelid='merchant.api_keys'::regclass AND contype='u'
                  AND pg_catalog.pg_get_constraintdef(oid) ILIKE '%secret_key_version%'
                  AND pg_catalog.pg_get_constraintdef(oid) ILIKE '%secret_nonce%')
        OR EXISTS (SELECT 1 FROM pg_catalog.pg_index i
                WHERE i.indrelid='merchant.api_keys'::regclass AND i.indisunique
                  AND pg_catalog.pg_get_indexdef(i.indexrelid) ILIKE '%secret_key_version%'
                  AND pg_catalog.pg_get_indexdef(i.indexrelid) ILIKE '%secret_nonce%')
      ),
      EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
              WHERE conrelid='merchant.api_keys'::regclass AND contype='c'
                AND pg_catalog.pg_get_constraintdef(oid) ILIKE '%octet_length(secret_ciphertext)%'
                AND pg_catalog.pg_get_constraintdef(oid) ~* 'octet_length\(secret_nonce\)\s*=\s*12'),
      EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
              WHERE conrelid='webhook.secret_versions'::regclass AND contype='c'
                AND pg_catalog.pg_get_constraintdef(oid) ILIKE '%octet_length(secret_ciphertext)%'
                AND pg_catalog.pg_get_constraintdef(oid) ~* 'octet_length\(secret_nonce\)\s*=\s*12'),
      -- auth.user_mfa_methods 的信封 CHECK 在 000010:45-49 被【拆成两条独立约束】
      -- (ck_user_mfa_methods_secret_nonce_length = octet_length(secret_nonce)=12,
      --  ck_user_mfa_methods_secret_ciphertext_length = octet_length(secret_ciphertext) BETWEEN 36 AND 80),
      -- 不像 api_keys/webhook 合并在单约束里,故分别 EXISTS 后【合取】。
      -- 闭合红队 CONFIRMED 覆盖缺口 BS-C3-mfa:此前 C3 只扫 api_keys+webhook,drop 掉本表
      -- 信封 CHECK 会被放过(该表本就持 KEK 密文/nonce,与前两表同属 AES-GCM 信封面)。
      ( EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                WHERE conrelid='auth.user_mfa_methods'::regclass AND contype='c'
                  AND pg_catalog.pg_get_constraintdef(oid) ~* 'octet_length\(secret_nonce\)\s*=\s*12')
        AND EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                WHERE conrelid='auth.user_mfa_methods'::regclass AND contype='c'
                  AND pg_catalog.pg_get_constraintdef(oid) ILIKE '%octet_length(secret_ciphertext)%') )
    INTO v_u, v_a, v_w, v_m;
    IF NOT v_u THEN RAISE EXCEPTION 'C3/N3.3 VIOLATION: uq_api_keys_kek_nonce uniqueness over (secret_key_version, secret_nonce) missing on merchant.api_keys'; END IF;
    IF NOT v_a THEN RAISE EXCEPTION 'C3/N3.3 VIOLATION: merchant.api_keys AES-GCM envelope length CHECK missing (octet_length(secret_ciphertext)=N AND octet_length(secret_nonce)=12)'; END IF;
    IF NOT v_w THEN RAISE EXCEPTION 'C3/N3.3 VIOLATION: webhook.secret_versions AES-GCM envelope length CHECK missing (octet_length(secret_ciphertext)=N AND octet_length(secret_nonce)=12)'; END IF;
    IF NOT v_m THEN RAISE EXCEPTION 'C3/N3.3 VIOLATION: auth.user_mfa_methods AES-GCM envelope length CHECK missing (need octet_length(secret_nonce)=12 AND a bounded octet_length(secret_ciphertext) CHECK)'; END IF;
    RAISE NOTICE 'C3/N3.3 OK: KEK-nonce uniqueness + api_keys/webhook/mfa envelope length CHECKs present.';
END $audit_c3$;

\echo '--- [C4 ASSERT] no native private-key/KEK/DEK/wrapped-key/seed columns ---'
DO $audit_c4$
DECLARE v_count int; v_detail text;
BEGIN
    SELECT count(*),
           string_agg(format('%I.%I.%I', n.nspname, c.relname, a.attname),
                      '; ' ORDER BY n.nspname, c.relname, a.attname)
    INTO v_count, v_detail
    FROM pg_catalog.pg_class c
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_catalog.pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
    WHERE c.relkind IN ('r','p')
      AND n.nspname NOT IN ('pg_catalog','information_schema')
      AND a.attname ~* '(^|_)(private_key|kek|dek|wrapped_key|xpriv|xprv|mnemonic|seed_phrase|wif|keystore)(_|$)'
      AND a.attname !~* '(^|_)(secret_key_version|key_version|key_id)(_|$)';
    IF v_count > 0 THEN
        RAISE EXCEPTION 'C4/N3.4 VIOLATION: % native private-key/KEK/DEK column(s): %', v_count, v_detail;
    END IF;
    RAISE NOTICE 'C4/N3.4 OK: no native private-key/KEK/DEK/wrapped-key/seed columns present.';
END $audit_c4$;

\echo ''
\echo '################################################################'
\echo 'GATE COMPLETE: all 13 always-run catalog invariants passed (A1-4, B1-5, C1-4)'
\echo '################################################################'
