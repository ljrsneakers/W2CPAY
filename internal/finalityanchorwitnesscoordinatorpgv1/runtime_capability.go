package finalityanchorwitnesscoordinatorpgv1

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

type runtimeCapabilityProfileV1 struct {
	role        string
	schema      string
	healthQuery string
	functions   []string
}

func runtimeCapabilityProfilesV1() []runtimeCapabilityProfileV1 {
	return []runtimeCapabilityProfileV1{
		{
			role:        admissionLoginRoleV1,
			schema:      "w2cpay_finality_anchor_witness_admission_pg_v2",
			healthQuery: "SELECT w2cpay_finality_anchor_witness_admission_pg_v2.runtime_health_v1($1)",
			functions: []string{
				"w2cpay_finality_anchor_witness_admission_pg_v2.begin_admission_v2(text,text,text,text,text)",
				"w2cpay_finality_anchor_witness_admission_pg_v2.load_admission_snapshot_v2(text,text,text,text)",
				"w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_with_state_v2(text,text,text,text,text,text,text,text,text,text,bigint,bytea,text,bytea,text,bytea,text,timestamp with time zone,timestamp with time zone)",
				"w2cpay_finality_anchor_witness_admission_pg_v2.begin_consumption_resolution_v2(text,text,text,text,text)",
				"w2cpay_finality_anchor_witness_admission_pg_v2.load_consumption_intent_v2(text,text,text,text)",
				"w2cpay_finality_anchor_witness_admission_pg_v2.load_exact_consumption_resolution_v2(text,text,text,text,text,text,text,text,text,text,bigint,text)",
				"w2cpay_finality_anchor_witness_admission_pg_v2.claim_v28_exact_paid_delivery_v1(text,text,uuid,integer)",
				"w2cpay_finality_anchor_witness_admission_pg_v2.renew_v28_exact_paid_delivery_v1(text,text,text,uuid,bigint,integer)",
				"w2cpay_finality_anchor_witness_admission_pg_v2.finish_v28_exact_paid_delivery_v1(text,text,text,uuid,bigint,text,integer)",
				"w2cpay_finality_anchor_witness_admission_pg_v2.runtime_health_v1(text)",
			},
		},
		{
			role:        fenceConsumptionLoginV1,
			schema:      "w2cpay_finality_anchor_witness_dispatch_fence_pg_v2",
			healthQuery: "SELECT w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.runtime_health_v1($1)",
			functions: []string{
				"w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text)",
				"w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_fence_for_consumption_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text)",
				"w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text,bytea,text)",
				"w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.runtime_health_v1(text)",
			},
		},
		{
			role:        exactPaidWorkflowLoginV1,
			schema:      "w2cpay_finality_anchor_witness_workflow_authority_pg_v2",
			healthQuery: "SELECT w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_health_v1($1)",
			functions: []string{
				"w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v28_exact_paid_v1(text,text)",
				"w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_health_v1(text)",
			},
		},
	}
}

func runtimeCapabilityProfileForRoleV1(role string) (runtimeCapabilityProfileV1, bool) {
	for _, profile := range runtimeCapabilityProfilesV1() {
		if profile.role == role {
			return profile, true
		}
	}
	return runtimeCapabilityProfileV1{}, false
}

func verifyRuntimeCapabilityV1(
	ctx context.Context,
	connection *pgx.Conn,
	profile runtimeCapabilityProfileV1,
) error {
	if ctx == nil || connection == nil || profile.role == "" ||
		profile.schema == "" || profile.healthQuery == "" || len(profile.functions) == 0 {
		return ErrRuntimeIdentityV1
	}
	const query = `WITH allowed AS (
  SELECT identity::regprocedure::oid AS oid
  FROM pg_catalog.unnest($1::text[]) AS identities(identity)
), function_drift AS (
  SELECT pg_catalog.bool_or(
    pg_catalog.has_function_privilege(current_user,procedure_row.oid,'EXECUTE')
      IS DISTINCT FROM (procedure_row.oid IN (SELECT oid FROM allowed))
  ) AS drift
  FROM pg_catalog.pg_proc AS procedure_row
  JOIN pg_catalog.pg_namespace AS namespace_row
    ON namespace_row.oid=procedure_row.pronamespace
  WHERE namespace_row.nspname LIKE 'w2cpay\_%' ESCAPE '\'
), relation_drift AS (
  SELECT pg_catalog.bool_or(
    pg_catalog.has_table_privilege(
      current_user,relation_row.oid,
      'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER'
    )
  ) AS drift
  FROM pg_catalog.pg_class AS relation_row
  JOIN pg_catalog.pg_namespace AS namespace_row
    ON namespace_row.oid=relation_row.relnamespace
  WHERE namespace_row.nspname<>'information_schema'
    AND namespace_row.nspname NOT LIKE 'pg\_%' ESCAPE '\'
    AND relation_row.relkind IN ('r','p','v','m','S','f')
), column_drift AS (
  SELECT pg_catalog.bool_or(
    pg_catalog.has_column_privilege(
      current_user,relation_row.oid,attribute_row.attnum,
      'SELECT,INSERT,UPDATE,REFERENCES'
    )
  ) AS drift
  FROM pg_catalog.pg_class AS relation_row
  JOIN pg_catalog.pg_namespace AS namespace_row
    ON namespace_row.oid=relation_row.relnamespace
  JOIN pg_catalog.pg_attribute AS attribute_row
    ON attribute_row.attrelid=relation_row.oid
   AND attribute_row.attnum>0
   AND NOT attribute_row.attisdropped
  WHERE namespace_row.nspname<>'information_schema'
    AND namespace_row.nspname NOT LIKE 'pg\_%' ESCAPE '\'
    AND relation_row.relkind IN ('r','p','v','m','f')
)
SELECT
  (SELECT pg_catalog.count(*) FROM allowed)=pg_catalog.cardinality($1::text[])
    AND (SELECT pg_catalog.count(DISTINCT oid) FROM allowed)=pg_catalog.cardinality($1::text[]),
  NOT COALESCE((SELECT drift FROM function_drift),false),
  NOT COALESCE((SELECT drift FROM relation_drift),false),
  NOT COALESCE((SELECT drift FROM column_drift),false),
  pg_catalog.has_schema_privilege(current_user,$2,'USAGE'),
  NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_namespace AS namespace_row
    WHERE namespace_row.nspname<>'information_schema'
      AND namespace_row.nspname NOT LIKE 'pg\_%' ESCAPE '\'
      AND namespace_row.nspname<>$2
      AND pg_catalog.has_schema_privilege(current_user,namespace_row.oid,'USAGE')
  ),
  NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_namespace AS namespace_row
    WHERE namespace_row.nspname<>'information_schema'
      AND namespace_row.nspname NOT LIKE 'pg\_%' ESCAPE '\'
      AND pg_catalog.has_schema_privilege(current_user,namespace_row.oid,'CREATE')
  ),
  pg_catalog.has_database_privilege(
    current_user,pg_catalog.current_database(),'CONNECT'
  ),
  NOT pg_catalog.has_database_privilege(
    current_user,pg_catalog.current_database(),'CREATE,TEMPORARY'
  ),
  NOT pg_catalog.has_database_privilege(
    'public',pg_catalog.current_database(),'CONNECT'
  ),
  (
    SELECT role_row.rolconfig IS NOT DISTINCT FROM
      ARRAY['search_path=pg_catalog']::text[]
    FROM pg_catalog.pg_roles AS role_row
    WHERE role_row.rolname=current_user
  ) AND NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_db_role_setting AS setting_row
    JOIN pg_catalog.pg_roles AS role_row ON role_row.oid=setting_row.setrole
    WHERE role_row.rolname=current_user
      AND setting_row.setdatabase<>0
  )`
	var checks [11]bool
	err := connection.QueryRow(ctx, query, profile.functions, profile.schema).Scan(
		&checks[0], &checks[1], &checks[2], &checks[3], &checks[4], &checks[5],
		&checks[6], &checks[7], &checks[8], &checks[9], &checks[10],
	)
	if err != nil {
		return ErrRuntimeIdentityV1
	}
	checkNames := [...]string{
		"allowed-function-resolution",
		"exact-function-execute",
		"zero-relation-privilege",
		"zero-column-privilege",
		"expected-schema-usage",
		"zero-extra-schema-usage",
		"zero-schema-create",
		"database-connect",
		"zero-database-create-temp",
		"public-connect-revoked",
		"exact-role-settings",
	}
	for index, check := range checks {
		if !check {
			return fmt.Errorf(
				"%w: runtime capability %s",
				ErrRuntimeIdentityV1,
				checkNames[index],
			)
		}
	}
	return nil
}
