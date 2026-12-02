\set ON_ERROR_STOP on
DO $$
DECLARE f regprocedure:='payments.classify_cumulative_candidate_internal_v1(uuid)'::regprocedure;
 d text:=pg_get_functiondef(f); c text; x bigint; a bigint;
BEGIN
 IF NOT EXISTS(SELECT 1 FROM infra.current_schema_version_v1()
  WHERE result_version=53 AND NOT result_dirty) THEN RAISE EXCEPTION 'schema53 required';END IF;
 IF EXISTS(SELECT 1 FROM pg_proc p,LATERAL aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) q
  WHERE p.oid=f AND q.grantee<>p.proowner AND q.privilege_type='EXECUTE') THEN
  RAISE EXCEPTION 'classifier capability escaped owner';END IF;
 IF d NOT LIKE '%exact_count=1%EXACT_UNIQUE%'
  OR d NOT LIKE '%exact_count>1%AMBIGUOUS_EXACT%'
  OR d NOT LIKE '%all_count=1%PARTIAL_UNIQUE%'
  OR d NOT LIKE '%all_count>1%AMBIGUOUS_PARTIAL%'
  OR d NOT LIKE '%t.block_timestamp<=i.expires_at%'
  OR d LIKE '%first_seen_at%'
  OR d NOT LIKE '%discovery_contract_version<>2%' THEN
  RAISE EXCEPTION 'candidate precedence/window/discovery contract drift';END IF;
 SELECT * INTO c,x,a FROM payments.classify_cumulative_candidate_internal_v1(infra.uuid_v7());
 IF ROW(c,x,a) IS DISTINCT FROM ROW('INELIGIBLE'::text,0::bigint,0::bigint) THEN
  RAISE EXCEPTION 'unknown transaction did not fail closed';END IF;
 IF has_function_privilege('w2cpay_matcher','payments.process_finalized_tron_cumulative_matches_v2(integer)','EXECUTE') THEN
  RAISE EXCEPTION 'M52 mutating stub unexpectedly activated';END IF;
 BEGIN PERFORM * FROM payments.process_finalized_tron_cumulative_matches_v2(1);
  RAISE EXCEPTION 'stub executed'; EXCEPTION WHEN SQLSTATE '55000' THEN NULL;END;
 IF (SELECT count(*) FROM infra.restore_manifest_v2_domains)<>33 THEN
  RAISE EXCEPTION 'manifest domain drift';END IF;
END$$;
\echo 'SQL066 cumulative candidate classifier: PASS'
