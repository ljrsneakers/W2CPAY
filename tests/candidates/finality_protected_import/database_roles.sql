\set ON_ERROR_STOP on

-- Revoke defaults from every core and test-helper routine before granting the
-- two-entry importer API. Helpers created by earlier contract files otherwise
-- inherit PostgreSQL's default PUBLIC EXECUTE privilege.
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA finality_protected_import_candidate FROM PUBLIC;

-- Roles are cluster-scoped while this contract is installed in more than one
-- isolated scenario database. Create each role once, then re-audit its exact
-- attributes and memberships below on every installation.
DO $roles$
DECLARE
  role_name name;
BEGIN
  FOREACH role_name IN ARRAY ARRAY[
    'w2cpay_protected_import_owner_candidate','w2cpay_importer_candidate',
    'w2cpay_api_candidate','w2cpay_worker_candidate',
    'w2cpay_watcher_candidate','w2cpay_migrator_candidate']::name[]
  LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=role_name
    ) THEN
      EXECUTE pg_catalog.format(
        'CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',
        role_name);
    END IF;
  END LOOP;
END
$roles$;

-- SECURITY DEFINER routines must never inherit postgres/superuser authority.
-- A dedicated NOLOGIN owner owns the isolated schema and its objects; runtime
-- roles receive only the two explicit entry-point grants below.
DO $ownership$
DECLARE
  object_row record;
BEGIN
  FOR object_row IN
    SELECT relation.oid::regclass AS identity,relation.relkind
      FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid=relation.relnamespace
     WHERE namespace.nspname='finality_protected_import_candidate'
       AND relation.relkind IN ('r','p','v','m','f','S')
     ORDER BY relation.oid
  LOOP
    IF object_row.relkind='S' THEN
      EXECUTE pg_catalog.format('ALTER SEQUENCE %s OWNER TO w2cpay_protected_import_owner_candidate',
        object_row.identity);
    ELSE
      EXECUTE pg_catalog.format('ALTER TABLE %s OWNER TO w2cpay_protected_import_owner_candidate',
        object_row.identity);
    END IF;
  END LOOP;
  FOR object_row IN
    SELECT routine.oid::regprocedure AS identity
      FROM pg_catalog.pg_proc AS routine
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid=routine.pronamespace
     WHERE namespace.nspname='finality_protected_import_candidate'
     ORDER BY routine.oid
  LOOP
    EXECUTE pg_catalog.format('ALTER FUNCTION %s OWNER TO w2cpay_protected_import_owner_candidate',
      object_row.identity);
  END LOOP;
  ALTER TYPE finality_protected_import_candidate.import_result_v1
    OWNER TO w2cpay_protected_import_owner_candidate;
  ALTER SCHEMA finality_protected_import_candidate
    OWNER TO w2cpay_protected_import_owner_candidate;
END
$ownership$;

DO $database_grant$
BEGIN
  EXECUTE pg_catalog.format(
    'GRANT CONNECT ON DATABASE %I TO w2cpay_importer_candidate',
    pg_catalog.current_database());
END
$database_grant$;
GRANT USAGE ON SCHEMA finality_protected_import_candidate TO w2cpay_importer_candidate;
GRANT EXECUTE ON FUNCTION finality_protected_import_candidate.import_external_receipt_v1(text,bytea,bytea) TO w2cpay_importer_candidate;
GRANT EXECUTE ON FUNCTION finality_protected_import_candidate.read_import_result_v1(text,text) TO w2cpay_importer_candidate;

DO $test$
DECLARE
  runtime_roles name[] := ARRAY[
    'w2cpay_importer_candidate','w2cpay_api_candidate','w2cpay_worker_candidate',
    'w2cpay_watcher_candidate','w2cpay_migrator_candidate']::name[];
  candidate_roles name[] := ARRAY[
    'w2cpay_protected_import_owner_candidate','w2cpay_importer_candidate',
    'w2cpay_api_candidate','w2cpay_worker_candidate','w2cpay_watcher_candidate',
    'w2cpay_migrator_candidate']::name[];
  role_name name;
  privilege_name text;
  function_row record;
  relation_row record;
  sequence_row record;
  schema_oid oid := 'finality_protected_import_candidate'::regnamespace;
  import_oid oid := 'finality_protected_import_candidate.import_external_receipt_v1(text,bytea,bytea)'::regprocedure;
  read_oid oid := 'finality_protected_import_candidate.read_import_result_v1(text,text)'::regprocedure;
  restore_oid oid := 'finality_protected_import_candidate.restore_anchor_preflight_v1(text,bigint,text)'::regprocedure;
  importer_role_oid oid := 'w2cpay_importer_candidate'::regrole;
  owner_role_oid oid := 'w2cpay_protected_import_owner_candidate'::regrole;
  direct_database_acl_count bigint;
  direct_database_connect_count bigint;
  expected_execute boolean;
  package_digest text;
  result finality_protected_import_candidate.import_result_v1;
BEGIN
  IF (SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname=ANY(candidate_roles))
       IS DISTINCT FROM cardinality(candidate_roles) OR
     EXISTS (
       SELECT 1 FROM pg_catalog.pg_roles
        WHERE rolname=ANY(candidate_roles)
          AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolcanlogin OR
               rolreplication OR rolbypassrls)) THEN
    RAISE EXCEPTION 'candidate role attributes are not least privilege';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM pg_catalog.pg_auth_members AS membership
      JOIN pg_catalog.pg_roles AS granted_role ON granted_role.oid=membership.roleid
      JOIN pg_catalog.pg_roles AS member_role ON member_role.oid=membership.member
      JOIN pg_catalog.pg_roles AS grantor_role ON grantor_role.oid=membership.grantor
     WHERE granted_role.rolname=ANY(candidate_roles)
        OR member_role.rolname=ANY(candidate_roles)
        OR grantor_role.rolname=ANY(candidate_roles)
  ) THEN
    RAISE EXCEPTION 'candidate role membership edge exists';
  END IF;

  IF (SELECT nspowner FROM pg_catalog.pg_namespace
       WHERE oid=schema_oid) IS DISTINCT FROM owner_role_oid THEN
    RAISE EXCEPTION 'protected import schema owner is not dedicated';
  END IF;

  SELECT count(*),
         count(*) FILTER (
           WHERE acl.privilege_type='CONNECT' AND acl.is_grantable=false)
    INTO STRICT direct_database_acl_count,direct_database_connect_count
    FROM pg_catalog.pg_database AS database
    CROSS JOIN LATERAL pg_catalog.aclexplode(
      coalesce(database.datacl,pg_catalog.acldefault('d',database.datdba))) AS acl
   WHERE database.datname=pg_catalog.current_database()
     AND acl.grantee=importer_role_oid;
  IF direct_database_acl_count IS DISTINCT FROM 1 OR
     direct_database_connect_count IS DISTINCT FROM 1 OR
     has_database_privilege('w2cpay_importer_candidate',current_database(),'CONNECT') IS DISTINCT FROM true OR
     has_database_privilege('w2cpay_importer_candidate',current_database(),'CREATE') IS DISTINCT FROM false OR
     has_database_privilege('w2cpay_importer_candidate',current_database(),'TEMPORARY') IS DISTINCT FROM false THEN
    RAISE EXCEPTION 'importer database ACL is not direct CONNECT-only';
  END IF;
  IF EXISTS (
    SELECT 1
      FROM pg_catalog.pg_database AS database
      CROSS JOIN LATERAL pg_catalog.aclexplode(
        coalesce(database.datacl,pg_catalog.acldefault('d',database.datdba))) AS acl
     WHERE database.datname=pg_catalog.current_database()
       AND acl.grantee=0
       AND acl.privilege_type IN ('CONNECT','TEMPORARY')) THEN
    RAISE EXCEPTION 'PUBLIC retains protected-import database capability';
  END IF;
  IF EXISTS (
    SELECT 1
      FROM pg_catalog.pg_database AS database
      CROSS JOIN LATERAL pg_catalog.aclexplode(
        coalesce(database.datacl,pg_catalog.acldefault('d',database.datdba))) AS acl
     WHERE database.datname=pg_catalog.current_database()
       AND acl.grantee IN (
         SELECT oid FROM pg_catalog.pg_roles
          WHERE rolname=ANY(candidate_roles) AND oid<>importer_role_oid)
  ) THEN
    RAISE EXCEPTION 'non-importer candidate role has a direct database ACL';
  END IF;
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
     WHERE rolname=ANY(candidate_roles) AND oid<>importer_role_oid
       AND (has_database_privilege(oid,current_database(),'CONNECT') OR
            has_database_privilege(oid,current_database(),'CREATE') OR
            has_database_privilege(oid,current_database(),'TEMPORARY'))) THEN
    RAISE EXCEPTION 'non-importer candidate role has effective database capability';
  END IF;

  IF has_schema_privilege('public',schema_oid,'USAGE') IS DISTINCT FROM false OR
     has_schema_privilege('public',schema_oid,'CREATE') IS DISTINCT FROM false OR
     has_schema_privilege('w2cpay_importer_candidate',schema_oid,'USAGE') IS DISTINCT FROM true OR
     has_schema_privilege('w2cpay_importer_candidate',schema_oid,'CREATE') IS DISTINCT FROM false THEN
    RAISE EXCEPTION 'protected import schema ACL is not least privilege';
  END IF;

  FOR function_row IN
    SELECT routine.oid,routine.proowner,routine.prosecdef,routine.proconfig,
           pg_catalog.format('%I.%I(%s)',namespace.nspname,routine.proname,
             pg_catalog.pg_get_function_identity_arguments(routine.oid)) AS identity
      FROM pg_catalog.pg_proc AS routine
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid=routine.pronamespace
     WHERE namespace.oid=schema_oid
     ORDER BY routine.oid
  LOOP
    expected_execute := function_row.oid IN (import_oid,read_oid);
    IF function_row.proowner IS DISTINCT FROM owner_role_oid OR
       (function_row.prosecdef AND NOT EXISTS (
         SELECT 1 FROM unnest(function_row.proconfig) AS setting(value)
          WHERE setting.value LIKE 'search_path=%pg_temp' AND
                setting.value NOT LIKE '%public%' AND
                setting.value NOT LIKE '%$user%')) THEN
      RAISE EXCEPTION 'protected routine owner/config unsafe: %',function_row.identity;
    END IF;
    IF has_function_privilege('public',function_row.oid,'EXECUTE') IS DISTINCT FROM false THEN
      RAISE EXCEPTION 'PUBLIC can execute protected routine %',function_row.identity;
    END IF;
    IF has_function_privilege('w2cpay_importer_candidate',function_row.oid,'EXECUTE')
         IS DISTINCT FROM expected_execute THEN
      RAISE EXCEPTION 'importer EXECUTE set mismatch on %: expected %',
        function_row.identity,expected_execute;
    END IF;
    FOR role_name IN
      SELECT rolname FROM pg_catalog.pg_roles
       WHERE rolname LIKE 'w2cpay\_%' ESCAPE '\'
         AND rolname NOT IN ('w2cpay_importer_candidate','w2cpay_protected_import_owner_candidate')
       ORDER BY rolname
    LOOP
      IF has_function_privilege(role_name,function_row.oid,'EXECUTE') IS DISTINCT FROM false THEN
        RAISE EXCEPTION '% can execute protected routine %',role_name,function_row.identity;
      END IF;
    END LOOP;
  END LOOP;

  IF has_function_privilege('w2cpay_importer_candidate',restore_oid,'EXECUTE') IS DISTINCT FROM false THEN
    RAISE EXCEPTION 'restore anchor preflight is exposed to importer';
  END IF;

  FOR role_name IN
    SELECT rolname FROM pg_catalog.pg_roles
     WHERE rolname LIKE 'w2cpay\_%' ESCAPE '\'
       AND rolname NOT IN ('w2cpay_importer_candidate','w2cpay_protected_import_owner_candidate')
     ORDER BY rolname
  LOOP
    IF has_schema_privilege(role_name,schema_oid,'USAGE') IS DISTINCT FROM false OR
       has_schema_privilege(role_name,schema_oid,'CREATE') IS DISTINCT FROM false THEN
      RAISE EXCEPTION '% has protected import schema capability',role_name;
    END IF;
  END LOOP;

  FOR relation_row IN
    SELECT relation.oid,relation.relowner,
           pg_catalog.format('%I.%I',namespace.nspname,relation.relname) AS identity
      FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid=relation.relnamespace
     WHERE namespace.oid=schema_oid
       AND relation.relkind IN ('r','p','v','m','f')
     ORDER BY relation.oid
  LOOP
    IF relation_row.relowner IS DISTINCT FROM owner_role_oid THEN
      RAISE EXCEPTION 'protected relation owner is not dedicated: %',relation_row.identity;
    END IF;
    FOREACH privilege_name IN ARRAY ARRAY[
      'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']
    LOOP
      IF has_table_privilege('public',relation_row.oid,privilege_name) IS DISTINCT FROM false OR
         has_table_privilege('w2cpay_importer_candidate',relation_row.oid,privilege_name) IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'PUBLIC or importer has % on protected relation %',
          privilege_name,relation_row.identity;
      END IF;
      FOR role_name IN
        SELECT rolname FROM pg_catalog.pg_roles
         WHERE rolname LIKE 'w2cpay\_%' ESCAPE '\'
           AND rolname NOT IN ('w2cpay_importer_candidate','w2cpay_protected_import_owner_candidate')
         ORDER BY rolname
      LOOP
        IF has_table_privilege(role_name,relation_row.oid,privilege_name) IS DISTINCT FROM false THEN
          RAISE EXCEPTION '% has % on protected relation %',
            role_name,privilege_name,relation_row.identity;
        END IF;
      END LOOP;
    END LOOP;
  END LOOP;

  FOR sequence_row IN
    SELECT relation.oid,relation.relowner,
           pg_catalog.format('%I.%I',namespace.nspname,relation.relname) AS identity
      FROM pg_catalog.pg_class AS relation
      JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid=relation.relnamespace
     WHERE namespace.oid=schema_oid AND relation.relkind='S'
     ORDER BY relation.oid
  LOOP
    IF sequence_row.relowner IS DISTINCT FROM owner_role_oid THEN
      RAISE EXCEPTION 'protected sequence owner is not dedicated: %',sequence_row.identity;
    END IF;
    FOREACH privilege_name IN ARRAY ARRAY['USAGE','SELECT','UPDATE'] LOOP
      IF has_sequence_privilege('public',sequence_row.oid,privilege_name) IS DISTINCT FROM false OR
         has_sequence_privilege('w2cpay_importer_candidate',sequence_row.oid,privilege_name) IS DISTINCT FROM false THEN
        RAISE EXCEPTION 'PUBLIC or importer has % on protected sequence %',
          privilege_name,sequence_row.identity;
      END IF;
      FOR role_name IN
        SELECT rolname FROM pg_catalog.pg_roles
         WHERE rolname LIKE 'w2cpay\_%' ESCAPE '\'
           AND rolname NOT IN ('w2cpay_importer_candidate','w2cpay_protected_import_owner_candidate')
         ORDER BY rolname
      LOOP
        IF has_sequence_privilege(role_name,sequence_row.oid,privilege_name) IS DISTINCT FROM false THEN
          RAISE EXCEPTION '% has % on protected sequence %',
            role_name,privilege_name,sequence_row.identity;
        END IF;
      END LOOP;
    END LOOP;
  END LOOP;

  IF has_function_privilege('w2cpay_importer_candidate',import_oid,'EXECUTE') IS DISTINCT FROM true OR
     has_function_privilege('w2cpay_importer_candidate',read_oid,'EXECUTE') IS DISTINCT FROM true THEN
    RAISE EXCEPTION 'importer entry-point grants absent';
  END IF;

  SELECT package_sha256 INTO STRICT package_digest
    FROM finality_protected_import_candidate.import_results WHERE import_id='import-a';
  SET LOCAL ROLE w2cpay_importer_candidate;
  SELECT * INTO STRICT result
    FROM finality_protected_import_candidate.read_import_result_v1('import-a',package_digest);
  RESET ROLE;
  IF result.result_authorized IS DISTINCT FROM false OR result.external_receipt_id IS NULL THEN
    RAISE EXCEPTION 'least-privilege readback result invalid';
  END IF;
END
$test$;

SELECT 'DATABASE_ROLES_OK';
