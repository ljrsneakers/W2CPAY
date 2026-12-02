package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	schema57PreflightCurrent = 56
	schema57PreflightTarget  = 57
	schema57PreflightTimeout = 10 * time.Second
)

var (
	ErrSchema57PostgresPreflightInput = errors.New(
		"invalid schema57 PostgreSQL cutover preflight input",
	)
	ErrSchema57PostgresPreflightState = errors.New(
		"schema57 PostgreSQL cutover state is not exact",
	)
)

type schema57PostgresPreflight struct {
	database *sql.DB
	owned    bool

	closeOnce sync.Once
	closeErr  error
}

var _ targetForwardPreflight = (*schema57PostgresPreflight)(nil)

// newSchema57PostgresPreflight is a complete read/verify hook but remains
// outside compiledCandidateTargetDescriptors. Target 57 cannot be admitted
// until the target-56 stopped-safe production authority is independently
// registered and clean56 carries its durable receipt.
func newSchema57PostgresPreflight(database *sql.DB) targetForwardPreflight {
	return &schema57PostgresPreflight{database: database}
}

func (preflight *schema57PostgresPreflight) Open(
	databaseURL string,
) (targetForwardPreflight, error) {
	if preflight == nil || strings.TrimSpace(databaseURL) == "" {
		return nil, ErrSchema57PostgresPreflightInput
	}
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		return nil, fmt.Errorf("open schema57 preflight database: %w", err)
	}
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	database.SetConnMaxIdleTime(0)
	database.SetConnMaxLifetime(0)
	ctx, cancel := context.WithTimeout(context.Background(), schema57PreflightTimeout)
	defer cancel()
	if err := database.PingContext(ctx); err != nil {
		return nil, errors.Join(
			fmt.Errorf("ping schema57 preflight database: %w", err),
			database.Close(),
		)
	}
	return &schema57PostgresPreflight{database: database, owned: true}, nil
}

func (preflight *schema57PostgresPreflight) Close() error {
	if preflight == nil {
		return ErrSchema57PostgresPreflightInput
	}
	preflight.closeOnce.Do(func() {
		if preflight.owned && preflight.database != nil {
			preflight.closeErr = preflight.database.Close()
		}
	})
	return preflight.closeErr
}

func (preflight *schema57PostgresPreflight) Prepare(
	ctx context.Context,
	input forwardPreflightInput,
) (forwardStopReceipt, error) {
	if preflight == nil || ctx == nil || ctx.Err() != nil ||
		preflight.database == nil || input.Current != schema57PreflightCurrent ||
		input.Target != schema57PreflightTarget ||
		input.Authorized != schema57PreflightTarget || !input.Candidate {
		if ctx != nil && ctx.Err() != nil {
			return forwardStopReceipt{}, ctx.Err()
		}
		return forwardStopReceipt{}, ErrSchema57PostgresPreflightInput
	}
	state, err := preflight.readState(ctx, false)
	if err != nil {
		return forwardStopReceipt{}, err
	}
	if err := state.validate(false); err != nil {
		return forwardStopReceipt{}, err
	}
	return forwardStopReceipt{
		Current:         schema57PreflightCurrent,
		Target:          schema57PreflightTarget,
		StopStateSHA256: state.fullSHA256(),
		CatalogSHA256:   state.bindingSHA256(),
		BusinessSHA256:  state.databaseSHA256(),
	}, nil
}

func (preflight *schema57PostgresPreflight) VerifyCommittedStop(
	ctx context.Context,
	receipt forwardStopReceipt,
	phase forwardPreflightPhase,
) error {
	if preflight == nil || ctx == nil || ctx.Err() != nil ||
		preflight.database == nil ||
		receipt.Current != schema57PreflightCurrent ||
		receipt.Target != schema57PreflightTarget ||
		isZeroSHA256(receipt.StopStateSHA256) ||
		isZeroSHA256(receipt.CatalogSHA256) ||
		isZeroSHA256(receipt.BusinessSHA256) ||
		(phase != forwardPreflightBeforeDirtyMarker &&
			phase != forwardPreflightBeforeCleanMarker) {
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrSchema57PostgresPreflightInput
	}
	postCutover := phase == forwardPreflightBeforeCleanMarker
	state, err := preflight.readState(ctx, postCutover)
	if err != nil {
		return err
	}
	if err := state.validate(postCutover); err != nil {
		return err
	}
	if state.bindingSHA256() != receipt.CatalogSHA256 ||
		state.databaseSHA256() != receipt.BusinessSHA256 ||
		(!postCutover && state.fullSHA256() != receipt.StopStateSHA256) {
		return ErrSchema57PostgresPreflightState
	}
	return nil
}

type schema57PostgresPreflightState struct {
	databaseName        string
	databaseOID         string
	clusterSystemID     string
	bindingIdentity     string
	migrationStateOK    bool
	writablePrimary     bool
	preparedDisabled    bool
	runtimeRolesExact   bool
	membershipsEmpty    bool
	publicDatabaseSafe  bool
	runtimeDBACLExact   bool
	runtimeSchemaExact  bool
	runtimeExecuteExact bool
	runtimeRelationSafe bool
	bindingsExact       bool
	legacyMatcherState  bool
	legacyTriggerState  bool
	allocationTrigger   bool
}

func (preflight *schema57PostgresPreflight) readState(
	ctx context.Context,
	postCutover bool,
) (schema57PostgresPreflightState, error) {
	transaction, err := preflight.database.BeginTx(ctx, &sql.TxOptions{
		Isolation: sql.LevelRepeatableRead,
		ReadOnly:  true,
	})
	if err != nil {
		return schema57PostgresPreflightState{},
			fmt.Errorf("begin schema57 preflight snapshot: %w", err)
	}
	var state schema57PostgresPreflightState
	err = transaction.QueryRowContext(
		ctx,
		schema57PostgresPreflightStateSQL(),
		postCutover,
	).Scan(
		&state.databaseName,
		&state.databaseOID,
		&state.clusterSystemID,
		&state.bindingIdentity,
		&state.migrationStateOK,
		&state.writablePrimary,
		&state.preparedDisabled,
		&state.runtimeRolesExact,
		&state.membershipsEmpty,
		&state.publicDatabaseSafe,
		&state.runtimeDBACLExact,
		&state.runtimeSchemaExact,
		&state.runtimeExecuteExact,
		&state.runtimeRelationSafe,
		&state.bindingsExact,
		&state.legacyMatcherState,
		&state.legacyTriggerState,
		&state.allocationTrigger,
	)
	if err != nil {
		return schema57PostgresPreflightState{}, errors.Join(
			fmt.Errorf("read schema57 preflight state: %w", err),
			transaction.Rollback(),
		)
	}
	if err := transaction.Commit(); err != nil {
		return schema57PostgresPreflightState{},
			fmt.Errorf("commit schema57 preflight snapshot: %w", err)
	}
	return state, nil
}

func (state schema57PostgresPreflightState) validate(postCutover bool) error {
	invalid := make([]string, 0, 18)
	for _, field := range []struct {
		name string
		ok   bool
	}{
		{name: "database_name", ok: state.databaseName != ""},
		{name: "database_oid", ok: state.databaseOID != ""},
		{name: "cluster_system_id", ok: state.clusterSystemID != ""},
		{name: "binding_identity", ok: state.bindingIdentity != ""},
		{name: "migration_state", ok: state.migrationStateOK},
		{name: "writable_primary", ok: state.writablePrimary},
		{name: "prepared_disabled", ok: state.preparedDisabled},
		{name: "runtime_roles", ok: state.runtimeRolesExact},
		{name: "memberships", ok: state.membershipsEmpty},
		{name: "public_database_acl", ok: state.publicDatabaseSafe},
		{name: "runtime_database_acl", ok: state.runtimeDBACLExact},
		{name: "runtime_schema_acl", ok: state.runtimeSchemaExact},
		{name: "runtime_execute_acl", ok: state.runtimeExecuteExact},
		{name: "runtime_relation_acl", ok: state.runtimeRelationSafe},
		{name: "bindings", ok: state.bindingsExact},
		{name: "legacy_matcher", ok: state.legacyMatcherState},
		{name: "legacy_trigger", ok: state.legacyTriggerState},
		{name: "allocation_trigger", ok: state.allocationTrigger},
	} {
		if !field.ok {
			invalid = append(invalid, field.name)
		}
	}
	if len(invalid) != 0 {
		return fmt.Errorf(
			"%w: post_cutover=%t invalid=%s",
			ErrSchema57PostgresPreflightState,
			postCutover,
			strings.Join(invalid, ","),
		)
	}
	return nil
}

func (state schema57PostgresPreflightState) fullSHA256() [sha256.Size]byte {
	return schema57PostgresPreflightHash(
		state.databaseName,
		state.databaseOID,
		state.clusterSystemID,
		state.bindingIdentity,
		fmt.Sprintf("%t", state.migrationStateOK),
		fmt.Sprintf("%t", state.writablePrimary),
		fmt.Sprintf("%t", state.preparedDisabled),
		fmt.Sprintf("%t", state.runtimeRolesExact),
		fmt.Sprintf("%t", state.membershipsEmpty),
		fmt.Sprintf("%t", state.publicDatabaseSafe),
		fmt.Sprintf("%t", state.runtimeDBACLExact),
		fmt.Sprintf("%t", state.runtimeSchemaExact),
		fmt.Sprintf("%t", state.runtimeExecuteExact),
		fmt.Sprintf("%t", state.runtimeRelationSafe),
		fmt.Sprintf("%t", state.bindingsExact),
		fmt.Sprintf("%t", state.legacyMatcherState),
		fmt.Sprintf("%t", state.legacyTriggerState),
		fmt.Sprintf("%t", state.allocationTrigger),
	)
}

func (state schema57PostgresPreflightState) bindingSHA256() [sha256.Size]byte {
	return schema57PostgresPreflightHash(
		state.databaseName,
		state.databaseOID,
		state.clusterSystemID,
		state.bindingIdentity,
	)
}

func (state schema57PostgresPreflightState) databaseSHA256() [sha256.Size]byte {
	return schema57PostgresPreflightHash(
		state.databaseName,
		state.databaseOID,
		state.clusterSystemID,
	)
}

func schema57PostgresPreflightHash(values ...string) [sha256.Size]byte {
	hash := sha256.New()
	for _, value := range values {
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		_, _ = hash.Write(size[:])
		_, _ = hash.Write([]byte(value))
	}
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

func schema57PostgresPreflightStateSQL() string {
	return `
WITH runtime_roles(role_name) AS (
  VALUES
    ('w2cpay_fa_admission_login'::name),
    ('w2cpay_fa_fence_consumption_login'::name),
    ('w2cpay_fa_exact_paid_workflow_login'::name)
), expected_schemas(role_name, schema_name) AS (
  VALUES
    ('w2cpay_fa_admission_login'::name,
     'w2cpay_finality_anchor_witness_admission_pg_v2'::name),
    ('w2cpay_fa_fence_consumption_login'::name,
     'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2'::name),
    ('w2cpay_fa_exact_paid_workflow_login'::name,
     'w2cpay_finality_anchor_witness_workflow_authority_pg_v2'::name)
), expected_functions(role_name, identity) AS (
  VALUES
    ('w2cpay_fa_admission_login'::name,'w2cpay_finality_anchor_witness_admission_pg_v2.begin_admission_v2(text,text,text,text,text)'),
    ('w2cpay_fa_admission_login'::name,'w2cpay_finality_anchor_witness_admission_pg_v2.load_admission_snapshot_v2(text,text,text,text)'),
    ('w2cpay_fa_admission_login'::name,'w2cpay_finality_anchor_witness_admission_pg_v2._consume_verified_with_state_v2(text,text,text,text,text,text,text,text,text,text,bigint,bytea,text,bytea,text,bytea,text,timestamp with time zone,timestamp with time zone)'),
    ('w2cpay_fa_admission_login'::name,'w2cpay_finality_anchor_witness_admission_pg_v2.begin_consumption_resolution_v2(text,text,text,text,text)'),
    ('w2cpay_fa_admission_login'::name,'w2cpay_finality_anchor_witness_admission_pg_v2.load_consumption_intent_v2(text,text,text,text)'),
    ('w2cpay_fa_admission_login'::name,'w2cpay_finality_anchor_witness_admission_pg_v2.load_exact_consumption_resolution_v2(text,text,text,text,text,text,text,text,text,text,bigint,text)'),
    ('w2cpay_fa_admission_login'::name,'w2cpay_finality_anchor_witness_admission_pg_v2.claim_v28_exact_paid_delivery_v1(text,text,uuid,integer)'),
    ('w2cpay_fa_admission_login'::name,'w2cpay_finality_anchor_witness_admission_pg_v2.renew_v28_exact_paid_delivery_v1(text,text,text,uuid,bigint,integer)'),
    ('w2cpay_fa_admission_login'::name,'w2cpay_finality_anchor_witness_admission_pg_v2.finish_v28_exact_paid_delivery_v1(text,text,text,uuid,bigint,text,integer)'),
    ('w2cpay_fa_admission_login'::name,'w2cpay_finality_anchor_witness_admission_pg_v2.runtime_health_v1(text)'),
    ('w2cpay_fa_fence_consumption_login'::name,'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_exact_stored_consumption_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text)'),
    ('w2cpay_fa_fence_consumption_login'::name,'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.load_fence_for_consumption_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text)'),
    ('w2cpay_fa_fence_consumption_login'::name,'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.consume_armed_fence_v2(text,text,text,text,text,text,text,text,text,text,text,text,bigint,text,text,bytea,text)'),
    ('w2cpay_fa_fence_consumption_login'::name,'w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.runtime_health_v1(text)'),
    ('w2cpay_fa_exact_paid_workflow_login'::name,'w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v28_exact_paid_v1(text,text)'),
    ('w2cpay_fa_exact_paid_workflow_login'::name,'w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_health_v1(text)')
), procedures AS (
  SELECT procedure_row.oid
  FROM pg_catalog.pg_proc AS procedure_row
  JOIN pg_catalog.pg_namespace AS namespace_row
    ON namespace_row.oid=procedure_row.pronamespace
  WHERE namespace_row.nspname LIKE 'w2cpay\_%' ESCAPE '\'
), actual_functions AS (
  SELECT runtime_roles.role_name, procedures.oid
  FROM runtime_roles CROSS JOIN procedures
  WHERE pg_catalog.has_function_privilege(
    runtime_roles.role_name,procedures.oid,'EXECUTE'
  )
), resolved_expected_functions AS (
  SELECT role_name,pg_catalog.to_regprocedure(identity)::oid AS oid
  FROM expected_functions
), actual_schemas AS (
  SELECT runtime_roles.role_name,namespace_row.nspname::name AS schema_name
  FROM runtime_roles
  CROSS JOIN pg_catalog.pg_namespace AS namespace_row
  WHERE namespace_row.nspname LIKE 'w2cpay\_%' ESCAPE '\'
    AND pg_catalog.has_schema_privilege(
      runtime_roles.role_name,namespace_row.oid,'USAGE'
    )
), binding_state AS (
  SELECT
    (SELECT pg_catalog.string_agg(
       database_role || '|' || principal_id::text || '|' || runtime_mode || '|' || active::text,
       E'\n' ORDER BY database_role
     ) FROM w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings)
    || E'\n' ||
    (SELECT pg_catalog.string_agg(
       database_role || '|' || principal_id::text || '|' || runtime_mode || '|' || active::text,
       E'\n' ORDER BY database_role
     ) FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings)
    || E'\n' ||
    (SELECT pg_catalog.string_agg(
       database_role || '|' || business_root_id::text || '|' || runtime_mode || '|' || active::text,
       E'\n' ORDER BY database_role
     ) FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings)
    AS identity
)
SELECT
  pg_catalog.current_database(),
  (SELECT oid::text FROM pg_catalog.pg_database
   WHERE datname=pg_catalog.current_database()),
  (SELECT system_identifier::text FROM pg_catalog.pg_control_system()),
  COALESCE((SELECT identity FROM binding_state),''),
  (SELECT pg_catalog.count(*)=1 FROM public.schema_migrations
   WHERE version=CASE WHEN $1::boolean THEN 57 ELSE 56 END
     AND dirty=$1::boolean),
  NOT pg_catalog.pg_is_in_recovery()
    AND pg_catalog.current_setting('default_transaction_read_only')='off',
  pg_catalog.current_setting('max_prepared_transactions')::integer=0,
  (SELECT pg_catalog.count(*)=3 FROM pg_catalog.pg_roles AS role_state
   JOIN runtime_roles ON runtime_roles.role_name=role_state.rolname
   WHERE role_state.rolcanlogin AND NOT role_state.rolinherit
     AND NOT role_state.rolsuper AND NOT role_state.rolcreatedb
     AND NOT role_state.rolcreaterole AND NOT role_state.rolreplication
     AND NOT role_state.rolbypassrls AND role_state.rolconnlimit=-1
     AND role_state.rolvaliduntil='infinity'::timestamptz
     AND role_state.rolconfig IS NOT DISTINCT FROM
       ARRAY['search_path=pg_catalog']::text[]),
  NOT EXISTS (
    SELECT 1 FROM pg_catalog.pg_auth_members AS membership
    WHERE membership.member=ANY(SELECT oid FROM pg_catalog.pg_roles JOIN runtime_roles ON role_name=rolname)
       OR membership.roleid=ANY(SELECT oid FROM pg_catalog.pg_roles JOIN runtime_roles ON role_name=rolname)
       OR membership.grantor=ANY(SELECT oid FROM pg_catalog.pg_roles JOIN runtime_roles ON role_name=rolname)
  ),
  NOT pg_catalog.has_database_privilege(
    'public',pg_catalog.current_database(),'CONNECT,TEMPORARY'
  ),
  NOT EXISTS (
    SELECT 1 FROM runtime_roles
    WHERE pg_catalog.has_database_privilege(
      role_name,pg_catalog.current_database(),'CONNECT'
    ) IS DISTINCT FROM $1::boolean
       OR pg_catalog.has_database_privilege(
         role_name,pg_catalog.current_database(),'CREATE,TEMPORARY'
       )
  ),
  CASE WHEN $1::boolean THEN
    NOT EXISTS ((SELECT * FROM actual_schemas) EXCEPT (SELECT * FROM expected_schemas))
    AND NOT EXISTS ((SELECT * FROM expected_schemas) EXCEPT (SELECT * FROM actual_schemas))
  ELSE NOT EXISTS (SELECT 1 FROM actual_schemas) END,
  CASE WHEN $1::boolean THEN
    NOT EXISTS (SELECT 1 FROM resolved_expected_functions WHERE oid IS NULL)
    AND NOT EXISTS ((SELECT * FROM actual_functions) EXCEPT (SELECT * FROM resolved_expected_functions))
    AND NOT EXISTS ((SELECT * FROM resolved_expected_functions) EXCEPT (SELECT * FROM actual_functions))
  ELSE NOT EXISTS (SELECT 1 FROM actual_functions) END,
  NOT EXISTS (
    SELECT 1
    FROM runtime_roles
    CROSS JOIN pg_catalog.pg_class AS relation_row
    JOIN pg_catalog.pg_namespace AS namespace_row
      ON namespace_row.oid=relation_row.relnamespace
    CROSS JOIN pg_catalog.unnest(ARRAY[
      'SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER'
    ]) AS privilege_name
    WHERE namespace_row.nspname LIKE 'w2cpay\_%' ESCAPE '\'
      AND relation_row.relkind IN ('r','p','v','m','S','f')
      AND pg_catalog.has_table_privilege(
        runtime_roles.role_name,relation_row.oid,privilege_name
      )
  ),
  (SELECT identity <> '' AND
     (SELECT pg_catalog.count(*) FROM w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings)=1 AND
     (SELECT pg_catalog.count(*) FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings)=1 AND
     (SELECT pg_catalog.count(*) FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings)=1 AND
     (SELECT pg_catalog.bool_and(
        database_role='w2cpay_fa_admission_login'
        AND runtime_mode='ADMISSION' AND active
      ) FROM w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings) AND
     (SELECT pg_catalog.bool_and(
        database_role='w2cpay_fa_fence_consumption_login'
        AND runtime_mode='FENCE_CONSUMPTION' AND active
      ) FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings) AND
     (SELECT pg_catalog.bool_and(
        database_role='w2cpay_fa_exact_paid_workflow_login'
        AND runtime_mode='WORKFLOW_AUTHORITY' AND active
      ) FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings) AND
     (SELECT principal_id::text FROM w2cpay_finality_anchor_witness_admission_pg_v2.runtime_bindings)
       IS NOT DISTINCT FROM
     (SELECT principal_id::text FROM w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings)
   FROM binding_state),
  pg_catalog.has_function_privilege(
    'w2cpay_matcher',
    'payments.process_finalized_tron_exact_matches_v1(integer)',
    'EXECUTE'
  ) IS DISTINCT FROM $1::boolean,
  EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger
    WHERE tgrelid='payments.invoices'::pg_catalog.regclass
      AND tgname='trg_invoice_create_fulfillment_hold'
      AND NOT tgisinternal
      AND tgenabled=CASE WHEN $1::boolean THEN 'D' ELSE 'O' END
  ),
  CASE WHEN $1::boolean THEN EXISTS (
    SELECT 1 FROM pg_catalog.pg_trigger
    WHERE tgrelid='payments.payment_allocations'::pg_catalog.regclass
      AND tgname='ct_assert_v28_payment_allocation'
      AND tgenabled='O' AND tgdeferrable AND tginitdeferred
      AND tgfoid=pg_catalog.to_regprocedure(
        'w2cpay_finality_anchor_witness_workflow_authority_pg_v2._assert_v28_exact_paid_allocation_v1()'
      )::oid
  ) ELSE pg_catalog.to_regprocedure(
    'w2cpay_finality_anchor_witness_workflow_authority_pg_v2.apply_or_resolve_v28_exact_paid_v1(text,text)'
  ) IS NULL END
`
}
