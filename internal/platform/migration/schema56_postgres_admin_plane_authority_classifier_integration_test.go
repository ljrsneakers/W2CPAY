package migration

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestSchema56PostgresAdminPlaneAuthorityClassifierPG16LiveCatalog(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_AUTHORITY_CLASSIFIER_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("Schema56 authority-classifier PostgreSQL URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	if err := database.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	// Establish C1 before admission is closed. It owns a separate one-connection
	// test pool so the original already-open connection remains available only
	// for catalog-drift injection; the production executor receives no pool.
	classifierDatabase, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer classifierDatabase.Close()
	classifierDatabase.SetMaxOpenConns(1)
	classifierDatabase.SetMaxIdleConns(1)
	if err := classifierDatabase.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	var liveTargetDatabase string
	if err := database.QueryRowContext(ctx, "SELECT current_database()::text").Scan(&liveTargetDatabase); err != nil {
		t.Fatal(err)
	}
	quotedTargetDatabase, err := schema56QuoteIdentifier(liveTargetDatabase)
	if err != nil {
		t.Fatal(err)
	}
	adminURL, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	adminURL.Path = "/postgres"
	adminDatabase, err := sql.Open("pgx", adminURL.String())
	if err != nil {
		t.Fatal(err)
	}
	defer adminDatabase.Close()
	if err := adminDatabase.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	var originalDatabaseOwner string
	if err := adminDatabase.QueryRowContext(
		ctx,
		`SELECT owner.rolname
		   FROM pg_catalog.pg_database AS database
		   JOIN pg_catalog.pg_roles AS owner ON owner.oid = database.datdba
		  WHERE database.datname = $1`,
		liveTargetDatabase,
	).Scan(&originalDatabaseOwner); err != nil {
		t.Fatal(err)
	}
	quotedOriginalDatabaseOwner, err := schema56QuoteIdentifier(originalDatabaseOwner)
	if err != nil {
		t.Fatal(err)
	}
	quotedExpectedDatabaseOwner, err := schema56QuoteIdentifier(schema56PostgresExpectedMigrationRole)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adminDatabase.ExecContext(
		ctx,
		"ALTER DATABASE "+quotedTargetDatabase+" OWNER TO "+quotedExpectedDatabaseOwner,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := adminDatabase.ExecContext(ctx, "ALTER DATABASE "+quotedTargetDatabase+" ALLOW_CONNECTIONS false"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = adminDatabase.ExecContext(
			context.Background(), "ALTER DATABASE "+quotedTargetDatabase+" ALLOW_CONNECTIONS true",
		)
		_, _ = adminDatabase.ExecContext(
			context.Background(), "ALTER DATABASE "+quotedTargetDatabase+" OWNER TO "+quotedOriginalDatabaseOwner,
		)
	}()

	executor := schema56PostgresAdminPlaneAuthorityPG16PinnedExecutor(t, ctx, classifierDatabase)
	classifier, err := newSchema56PostgresAdminPlaneAuthorityClassifierCandidate(executor)
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := executor.DiscoverFreshAuthority(ctx, classifier.plan)
	if err != nil || len(baseline.LiveRows) < 100 {
		t.Fatalf("baseline live inventory failed: rows=%d err=%v", len(baseline.LiveRows), err)
	}
	roleInput := schema56PostgresAdminPlaneAuthorityInputFromObservation(t, baseline)
	connection, cluster, drain := schema56PostgresAdminPlaneAuthorityValidChainReceipts(t, roleInput)
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.exactRosterSHA256 = schema56PostgresClusterAdmissionFenceRowsHash(cluster.finalRoster)
	selector.aclWriterSetSHA256 = schema56PostgresAdminPlaneAuthorityWriterSetSHA256(roleInput)
	lease := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("live baseline classify: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_TARGET_DATABASE_OWNER_POLICY_PG16_OK|1")
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_DATABASE_ACL_GRAPH_POLICY_PG16_OK|1")
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_EXTENSION_INVENTORY_POLICY_PG16_OK|1")
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_TABLESPACE_INVENTORY_POLICY_PG16_OK|1")
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_LANGUAGE_INVENTORY_POLICY_PG16_OK|1")
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_TYPE_INVENTORY_POLICY_PG16_OK|1")

	if _, err := database.ExecContext(ctx, "ALTER ROLE w2cpay_restore_marker INHERIT"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = database.ExecContext(context.Background(), "ALTER ROLE w2cpay_restore_marker NOINHERIT")
	}()
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("retained role attribute drift was not refused: %v", err)
	}
	if _, err := database.ExecContext(ctx, "ALTER ROLE w2cpay_restore_marker NOINHERIT"); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("retained role attribute cleanup baseline: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_RETAINED_ROLE_ATTRIBUTE_POLICY_PG16_OK|1")

	if _, err := database.ExecContext(ctx, "ALTER ROLE w2cpay_readonly SET statement_timeout = '1s'"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = database.ExecContext(context.Background(), "ALTER ROLE w2cpay_readonly RESET statement_timeout")
	}()
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("non-writer role setting drift was not refused: %v", err)
	}
	var injectedSettingPresent bool
	if err := database.QueryRowContext(
		ctx,
		`SELECT EXISTS (
			SELECT 1
			  FROM pg_catalog.pg_db_role_setting AS setting
			  JOIN pg_catalog.pg_roles AS role ON role.oid = setting.setrole
			 CROSS JOIN LATERAL pg_catalog.unnest(setting.setconfig) AS item(value)
			 WHERE role.rolname = 'w2cpay_readonly'
			   AND setting.setdatabase = 0
			   AND item.value = 'statement_timeout=1s'
		)`,
	).Scan(&injectedSettingPresent); err != nil || !injectedSettingPresent {
		t.Fatalf("classifier changed refused role setting: present=%t err=%v", injectedSettingPresent, err)
	}
	if _, err := database.ExecContext(ctx, "ALTER ROLE w2cpay_readonly RESET statement_timeout"); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("non-writer role setting cleanup baseline: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_NONWRITER_ROLE_SETTING_POLICY_PG16_OK|1")

	const injectedView = "payments.schema56_unapproved_authority_view"
	if _, err := database.ExecContext(ctx, "DROP VIEW IF EXISTS "+injectedView); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, "CREATE VIEW "+injectedView+" AS SELECT 1::bigint AS id"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, "ALTER VIEW "+injectedView+" OWNER TO w2cpay_table_owner"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = database.ExecContext(context.Background(), "DROP VIEW IF EXISTS "+injectedView) }()
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("unexpected relation-owner view was not refused: %v", err)
	}
	var injectedViewPresent bool
	if err := database.QueryRowContext(
		ctx, "SELECT pg_catalog.to_regclass($1) IS NOT NULL", injectedView,
	).Scan(&injectedViewPresent); err != nil || !injectedViewPresent {
		t.Fatalf("classifier changed refused view: present=%t err=%v", injectedViewPresent, err)
	}
	if _, err := database.ExecContext(ctx, "DROP VIEW "+injectedView); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("relation-owner view cleanup baseline: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_VIEW_OWNER_GRAPH_POLICY_PG16_OK|1")

	const protectedView = "payments.cumulative_payment_allocation_evidence_v2"
	if _, err := database.ExecContext(ctx, "GRANT UPDATE ON "+protectedView+" TO w2cpay_backup"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = database.ExecContext(context.Background(), "REVOKE UPDATE ON "+protectedView+" FROM w2cpay_backup")
	}()
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("unexpected view UPDATE authority was not refused: %v", err)
	}
	var injectedViewUpdatePresent bool
	if err := database.QueryRowContext(
		ctx, "SELECT pg_catalog.has_table_privilege('w2cpay_backup', $1, 'UPDATE')", protectedView,
	).Scan(&injectedViewUpdatePresent); err != nil || !injectedViewUpdatePresent {
		t.Fatalf("classifier changed refused view ACL: present=%t err=%v", injectedViewUpdatePresent, err)
	}
	if _, err := database.ExecContext(ctx, "REVOKE UPDATE ON "+protectedView+" FROM w2cpay_backup"); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("view ACL cleanup baseline: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_VIEW_ACL_GRAPH_POLICY_PG16_OK|1")

	const grantDefaultUpdate = "ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_table_owner IN SCHEMA auth GRANT UPDATE ON TABLES TO w2cpay_backup"
	const revokeDefaultUpdate = "ALTER DEFAULT PRIVILEGES FOR ROLE w2cpay_table_owner IN SCHEMA auth REVOKE UPDATE ON TABLES FROM w2cpay_backup"
	if _, err := database.ExecContext(ctx, grantDefaultUpdate); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = database.ExecContext(context.Background(), revokeDefaultUpdate) }()
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("unexpected default UPDATE authority was not refused: %v", err)
	}
	var injectedDefaultUpdatePresent bool
	if err := database.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM pg_catalog.pg_default_acl AS defaults
			JOIN pg_catalog.pg_roles AS owner ON owner.oid = defaults.defaclrole
			JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = defaults.defaclnamespace
			CROSS JOIN LATERAL pg_catalog.aclexplode(defaults.defaclacl) AS acl
			JOIN pg_catalog.pg_roles AS grantee ON grantee.oid = acl.grantee
			WHERE owner.rolname = 'w2cpay_table_owner'
			  AND namespace.nspname = 'auth'
			  AND defaults.defaclobjtype = 'r'
			  AND grantee.rolname = 'w2cpay_backup'
			  AND acl.privilege_type = 'UPDATE'
		)
	`).Scan(&injectedDefaultUpdatePresent); err != nil || !injectedDefaultUpdatePresent {
		t.Fatalf("classifier changed refused default ACL: present=%t err=%v", injectedDefaultUpdatePresent, err)
	}
	if _, err := database.ExecContext(ctx, revokeDefaultUpdate); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("default ACL cleanup baseline: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_DEFAULT_ACL_GRAPH_POLICY_PG16_OK|1")

	if _, err := database.ExecContext(
		ctx,
		"REVOKE w2cpay_matcher FROM w2cpay_api_login",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(
		ctx,
		"GRANT w2cpay_matcher TO w2cpay_api_login WITH ADMIN FALSE, INHERIT FALSE, SET FALSE",
	); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = database.ExecContext(context.Background(), "REVOKE w2cpay_matcher FROM w2cpay_api_login")
	}()
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("unexpected role membership was not refused: %v", err)
	}
	var injectedMembershipPresent bool
	if err := database.QueryRowContext(
		ctx,
		`SELECT EXISTS (
			SELECT 1
			  FROM pg_catalog.pg_auth_members AS membership
			  JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid
			  JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member
			 WHERE granted.rolname = 'w2cpay_matcher'
			   AND member.rolname = 'w2cpay_api_login'
		)`,
	).Scan(&injectedMembershipPresent); err != nil || !injectedMembershipPresent {
		t.Fatalf("classifier changed refused membership: present=%t err=%v", injectedMembershipPresent, err)
	}
	if _, err := database.ExecContext(ctx, "REVOKE w2cpay_matcher FROM w2cpay_api_login"); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("role membership cleanup baseline: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_ROLE_MEMBERSHIP_GRAPH_POLICY_PG16_OK|1")
	schema56PostgresAdminPlaneAuthorityProjectorPG16Parity(
		t, ctx, database, baseline, roleInput,
	)

	const injectedRLSPolicy = "schema56_unapproved_rls_policy"
	if _, err := database.ExecContext(
		ctx, "DROP POLICY IF EXISTS "+injectedRLSPolicy+" ON payments.payment_intents",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(
		ctx, "CREATE POLICY "+injectedRLSPolicy+" ON payments.payment_intents USING (true)",
	); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = database.ExecContext(
			context.Background(), "DROP POLICY IF EXISTS "+injectedRLSPolicy+" ON payments.payment_intents",
		)
	}()
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err == nil {
		t.Fatal("RLS policy accepted")
	}
	var injectedRLSExists bool
	if err := database.QueryRowContext(
		ctx,
		`SELECT EXISTS (
			SELECT 1
			  FROM pg_catalog.pg_policy AS policy
			  JOIN pg_catalog.pg_class AS relation ON relation.oid = policy.polrelid
			  JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
			 WHERE namespace.nspname = 'payments'
			   AND relation.relname = 'payment_intents'
			   AND policy.polname = $1
		)`,
		injectedRLSPolicy,
	).Scan(&injectedRLSExists); err != nil || !injectedRLSExists {
		t.Fatalf("classifier changed injected RLS policy: exists=%t err=%v", injectedRLSExists, err)
	}
	if _, err := database.ExecContext(
		ctx, "DROP POLICY "+injectedRLSPolicy+" ON payments.payment_intents",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("RLS policy cleanup baseline: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_RLS_POLICY_ZERO_PG16_OK|1")

	const injectedSchema = "schema56_unapproved_owner_domain"
	if _, err := database.ExecContext(ctx, "DROP SCHEMA IF EXISTS "+injectedSchema+" CASCADE"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, "CREATE SCHEMA "+injectedSchema+" AUTHORIZATION w2cpay_table_owner"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = database.ExecContext(context.Background(), "DROP SCHEMA IF EXISTS "+injectedSchema+" CASCADE")
	}()
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err == nil {
		t.Fatal("unapproved schema owner inventory accepted")
	}
	var injectedSchemaExists bool
	if err := database.QueryRowContext(
		ctx, "SELECT pg_catalog.to_regnamespace($1) IS NOT NULL", injectedSchema,
	).Scan(&injectedSchemaExists); err != nil || !injectedSchemaExists {
		t.Fatalf("classifier changed injected schema: exists=%t err=%v", injectedSchemaExists, err)
	}
	if _, err := database.ExecContext(ctx, "DROP SCHEMA "+injectedSchema); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("schema owner cleanup baseline: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA_OWNER_GRAPH_POLICY_PG16_OK|1")

	var hadSchemaCreate bool
	if err := database.QueryRowContext(
		ctx, "SELECT pg_catalog.has_schema_privilege('w2cpay_api_login', 'auth', 'CREATE')",
	).Scan(&hadSchemaCreate); err != nil || hadSchemaCreate {
		t.Fatalf("unexpected initial schema CREATE: value=%t err=%v", hadSchemaCreate, err)
	}
	if _, err := database.ExecContext(ctx, "GRANT CREATE ON SCHEMA auth TO w2cpay_api_login"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = database.ExecContext(context.Background(), "REVOKE CREATE ON SCHEMA auth FROM w2cpay_api_login")
	}()
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err == nil {
		t.Fatal("runtime schema CREATE accepted")
	}
	var schemaCreateStillPresent bool
	if err := database.QueryRowContext(
		ctx, "SELECT pg_catalog.has_schema_privilege('w2cpay_api_login', 'auth', 'CREATE')",
	).Scan(&schemaCreateStillPresent); err != nil || !schemaCreateStillPresent {
		t.Fatalf("classifier changed schema CREATE: value=%t err=%v", schemaCreateStillPresent, err)
	}
	if _, err := database.ExecContext(ctx, "REVOKE CREATE ON SCHEMA auth FROM w2cpay_api_login"); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("schema ACL cleanup baseline: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA_ACL_GRAPH_POLICY_PG16_OK|1")

	if _, err := adminDatabase.ExecContext(
		ctx, "ALTER ROLE w2cpay_api_login IN DATABASE "+quotedTargetDatabase+" SET lock_timeout TO '1s'",
	); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = adminDatabase.ExecContext(
			context.Background(), "ALTER ROLE w2cpay_api_login IN DATABASE "+quotedTargetDatabase+" RESET lock_timeout",
		)
	}()
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("contained target role setting rejected: %v", err)
	}
	var targetSettingPresent bool
	if err := adminDatabase.QueryRowContext(
		ctx,
		`SELECT EXISTS (
			SELECT 1
			  FROM pg_catalog.pg_db_role_setting AS setting
			  JOIN pg_catalog.pg_roles AS role ON role.oid = setting.setrole
			  JOIN pg_catalog.pg_database AS database ON database.oid = setting.setdatabase
			 CROSS JOIN LATERAL pg_catalog.unnest(setting.setconfig) AS item(value)
			 WHERE role.rolname = 'w2cpay_api_login'
			   AND database.datname = $1
			   AND item.value = 'lock_timeout=1s'
		)`,
		liveTargetDatabase,
	).Scan(&targetSettingPresent); err != nil || !targetSettingPresent {
		t.Fatalf("classifier changed target role setting: present=%t err=%v", targetSettingPresent, err)
	}
	if _, err := adminDatabase.ExecContext(
		ctx, "ALTER ROLE w2cpay_api_login IN DATABASE "+quotedTargetDatabase+" RESET lock_timeout",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("target role setting cleanup baseline: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_CLASSIFIED_ROLE_SETTING_POLICY_PG16_OK|1")

	const injectedRole = "w2cpay_classifier_unapproved_login"
	if _, err := database.ExecContext(ctx, "DROP ROLE IF EXISTS "+injectedRole); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, "CREATE ROLE "+injectedRole+" LOGIN"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = database.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+injectedRole) }()
	// The raw-only executor has no learning state. The code-owned role policy
	// must reject a catalog-only LOGIN on its first observation.
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("new live LOGIN was not refused: %v", err)
	}
	if _, err := database.ExecContext(ctx, "DROP ROLE "+injectedRole); err != nil {
		t.Fatal(err)
	}

	const injectedRelation = "auth.schema56_unapproved_writer_relation"
	if _, err := database.ExecContext(ctx, "DROP TABLE IF EXISTS "+injectedRelation); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, "CREATE TABLE "+injectedRelation+" (id bigint PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = database.ExecContext(context.Background(), "DROP TABLE IF EXISTS "+injectedRelation) }()
	if _, err := database.ExecContext(ctx, "ALTER TABLE "+injectedRelation+" OWNER TO w2cpay_table_owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, "GRANT UPDATE ON "+injectedRelation+" TO w2cpay_api_login"); err != nil {
		t.Fatal(err)
	}
	// The owner-domain rule accepts intrinsic authority of the isolated owner,
	// but must refuse a runtime LOGIN grant on its first observation. Discovery
	// is read-only, so the table and grant remain intact after the refusal.
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("out-of-lower-bound runtime writer was not refused: %v", err)
	}
	var retainedRelation string
	if err := database.QueryRowContext(ctx, "SELECT to_regclass($1)::text", injectedRelation).Scan(&retainedRelation); err != nil || retainedRelation != injectedRelation {
		t.Fatalf("classifier mutated refused relation: relation=%q err=%v", retainedRelation, err)
	}
	if _, err := database.ExecContext(ctx, "DROP TABLE "+injectedRelation); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_LIVE_RELATION_OWNER_POLICY_PG16_OK|1")

	const injectedFunctionGrantee = "w2cpay_classifier_function_grantee"
	protectedFunction := schema56MinimumWriterFunctionABI()[0].Identity
	if _, err := database.ExecContext(ctx, "DROP ROLE IF EXISTS "+injectedFunctionGrantee); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, "CREATE ROLE "+injectedFunctionGrantee+" NOLOGIN"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = database.ExecContext(context.Background(), "REVOKE EXECUTE ON FUNCTION "+protectedFunction+" FROM "+injectedFunctionGrantee)
		_, _ = database.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+injectedFunctionGrantee)
	}()
	if _, err := database.ExecContext(
		ctx,
		"GRANT EXECUTE ON FUNCTION "+protectedFunction+" TO "+injectedFunctionGrantee,
	); err != nil {
		t.Fatal(err)
	}
	functionObservation, err := executor.DiscoverFreshAuthority(ctx, classifier.plan)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateProtectedFunctionExecutionRows(
		functionObservation.LiveRows,
	); err != nil {
		t.Fatalf("real protected function static/live evidence diverged: %v", err)
	}
	functionDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(functionObservation.LiveRows)
	if err != nil {
		t.Fatal(err)
	}
	functionGranteeSeen := false
	for _, decision := range functionDecisions {
		if decision.Role.Name == injectedFunctionGrantee &&
			decision.Class == schema56PostgresAdminPlaneAuthorityDecisionDirectGrantee {
			functionGranteeSeen = true
		}
	}
	if !functionGranteeSeen {
		t.Fatal("real protected function grantee did not enter the code-owned fence set")
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("new protected function grantee did not invalidate the frozen lease: %v", err)
	}
	if _, err := database.ExecContext(ctx, "REVOKE EXECUTE ON FUNCTION "+protectedFunction+" FROM "+injectedFunctionGrantee); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, "DROP ROLE "+injectedFunctionGrantee); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_EXECUTION_POLICY_PG16_OK|1")
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_GRAPH_ACL_POLICY_PG16_OK|1")

	const injectedFunctionOwner = "w2cpay_classifier_function_owner"
	var originalFunctionOwner, originalFunctionACL, originalFunctionConfig string
	if err := database.QueryRowContext(
		ctx,
		`SELECT owner.rolname,
		        COALESCE(routine.proacl::text, '<NULL>'),
		        COALESCE(routine.proconfig::text, '<NULL>')
		   FROM pg_catalog.pg_proc AS routine
		   JOIN pg_catalog.pg_roles AS owner ON owner.oid = routine.proowner
		  WHERE routine.oid = pg_catalog.to_regprocedure($1)`,
		protectedFunction,
	).Scan(&originalFunctionOwner, &originalFunctionACL, &originalFunctionConfig); err != nil {
		t.Fatal(err)
	}
	quotedOriginalFunctionOwner, err := schema56QuoteIdentifier(originalFunctionOwner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, "DROP ROLE IF EXISTS "+injectedFunctionOwner); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, "CREATE ROLE "+injectedFunctionOwner+" NOLOGIN"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = database.ExecContext(
			context.Background(), "ALTER FUNCTION "+protectedFunction+" OWNER TO "+quotedOriginalFunctionOwner,
		)
		_, _ = database.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+injectedFunctionOwner)
	}()
	if _, err := database.ExecContext(
		ctx, "ALTER FUNCTION "+protectedFunction+" OWNER TO "+injectedFunctionOwner,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("unapproved protected function owner was not refused: %v", err)
	}
	var retainedFunctionOwner string
	if err := database.QueryRowContext(
		ctx,
		`SELECT owner.rolname
		   FROM pg_catalog.pg_proc AS routine
		   JOIN pg_catalog.pg_roles AS owner ON owner.oid = routine.proowner
		  WHERE routine.oid = pg_catalog.to_regprocedure($1)`,
		protectedFunction,
	).Scan(&retainedFunctionOwner); err != nil || retainedFunctionOwner != injectedFunctionOwner {
		t.Fatalf("classifier changed refused function owner: owner=%q err=%v", retainedFunctionOwner, err)
	}
	if _, err := database.ExecContext(
		ctx, "ALTER FUNCTION "+protectedFunction+" OWNER TO "+quotedOriginalFunctionOwner,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, "DROP ROLE "+injectedFunctionOwner); err != nil {
		t.Fatal(err)
	}
	var restoredFunctionOwner, restoredFunctionACL, restoredFunctionConfig string
	if err := database.QueryRowContext(
		ctx,
		`SELECT owner.rolname,
		        COALESCE(routine.proacl::text, '<NULL>'),
		        COALESCE(routine.proconfig::text, '<NULL>')
		   FROM pg_catalog.pg_proc AS routine
		   JOIN pg_catalog.pg_roles AS owner ON owner.oid = routine.proowner
		  WHERE routine.oid = pg_catalog.to_regprocedure($1)`,
		protectedFunction,
	).Scan(&restoredFunctionOwner, &restoredFunctionACL, &restoredFunctionConfig); err != nil ||
		restoredFunctionOwner != originalFunctionOwner || restoredFunctionACL != originalFunctionACL ||
		restoredFunctionConfig != originalFunctionConfig {
		t.Fatalf(
			"function owner cleanup drift: owner=%q/%q acl=%q/%q config=%q/%q err=%v",
			restoredFunctionOwner, originalFunctionOwner, restoredFunctionACL, originalFunctionACL,
			restoredFunctionConfig, originalFunctionConfig, err,
		)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("restored protected function owner did not converge: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_OWNER_GRAPH_POLICY_PG16_OK|1")
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_FUNCTION_INVENTORY_POLICY_PG16_OK|1")

	protectedFunctionCanonical := make(map[string]struct{})
	for _, row := range baseline.LiveRows {
		if len(row) == 12 && row[0] == "function-inventory" {
			protectedFunctionCanonical[row[3]] = struct{}{}
		}
	}
	functionRows, err := database.QueryContext(
		ctx,
		`SELECT routine.oid,
		        pg_catalog.format(
		          '%I.%I(%s)', namespace.nspname, routine.proname,
		          pg_catalog.pg_get_function_identity_arguments(routine.oid)
		        )
		   FROM pg_catalog.pg_proc AS routine
		   JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = routine.pronamespace
		   JOIN pg_catalog.pg_roles AS owner ON owner.oid = routine.proowner
		  WHERE namespace.nspname IN ('auth','audit','chain','fulfillment','infra','merchant','payments','pricing','wallet','webhook')
		    AND owner.rolname IN ('w2cpay_state_owner','w2cpay_table_owner')
		    AND routine.prosecdef
		    AND NOT EXISTS (
		      SELECT 1
		      FROM pg_catalog.aclexplode(COALESCE(routine.proacl, pg_catalog.acldefault('f', routine.proowner))) AS acl
		      WHERE acl.grantee = 0 AND acl.privilege_type = 'EXECUTE'
		    )
		  ORDER BY 1`,
	)
	if err != nil {
		t.Fatal(err)
	}
	unsafeFunction := ""
	var unsafeFunctionOID uint32
	for functionRows.Next() {
		var oid uint32
		var identity string
		if err := functionRows.Scan(&oid, &identity); err != nil {
			functionRows.Close()
			t.Fatal(err)
		}
		if _, protected := protectedFunctionCanonical[identity]; !protected {
			unsafeFunction = identity
			unsafeFunctionOID = oid
			break
		}
	}
	if err := functionRows.Err(); err != nil {
		functionRows.Close()
		t.Fatal(err)
	}
	if err := functionRows.Close(); err != nil {
		t.Fatal(err)
	}
	if unsafeFunction == "" {
		t.Fatal("missing unprotected SECURITY DEFINER function for authority fault")
	}
	defer func() {
		_, _ = database.ExecContext(context.Background(), "REVOKE EXECUTE ON FUNCTION "+unsafeFunction+" FROM PUBLIC")
	}()
	if _, err := database.ExecContext(ctx, "GRANT EXECUTE ON FUNCTION "+unsafeFunction+" TO PUBLIC"); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("PUBLIC privileged application function was not refused: %v", err)
	}
	var publicFunctionGrantPreserved bool
	if err := database.QueryRowContext(
		ctx,
		`SELECT EXISTS (
		   SELECT 1
		   FROM pg_catalog.pg_proc AS routine
		   CROSS JOIN LATERAL pg_catalog.aclexplode(
		     COALESCE(routine.proacl, pg_catalog.acldefault('f', routine.proowner))
		   ) AS acl
		   WHERE routine.oid = $1::oid
		     AND acl.grantee = 0
		     AND acl.privilege_type = 'EXECUTE'
		 )`,
		unsafeFunctionOID,
	).Scan(&publicFunctionGrantPreserved); err != nil || !publicFunctionGrantPreserved {
		t.Fatalf("classifier changed refused PUBLIC function grant: preserved=%t err=%v", publicFunctionGrantPreserved, err)
	}
	if _, err := database.ExecContext(ctx, "REVOKE EXECUTE ON FUNCTION "+unsafeFunction+" FROM PUBLIC"); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("restored application function authority did not converge: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_APPLICATION_FUNCTION_AUTHORITY_POLICY_PG16_OK|1")

	const injectedRelationGrantee = "w2cpay_classifier_relation_grantee"
	protectedRelation := schema56ProtectedRelationInventory()[0]
	if _, err := database.ExecContext(ctx, "DROP ROLE IF EXISTS "+injectedRelationGrantee); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, "CREATE ROLE "+injectedRelationGrantee+" NOLOGIN"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = database.ExecContext(context.Background(), "REVOKE UPDATE ON "+protectedRelation+" FROM "+injectedRelationGrantee)
		_, _ = database.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+injectedRelationGrantee)
	}()
	if _, err := database.ExecContext(
		ctx,
		"GRANT UPDATE ON "+protectedRelation+" TO "+injectedRelationGrantee,
	); err != nil {
		t.Fatal(err)
	}
	relationObservation, err := executor.DiscoverFreshAuthority(ctx, classifier.plan)
	if err != nil {
		t.Fatal(err)
	}
	relationDecisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(relationObservation.LiveRows)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema56PostgresAdminPlaneAuthorityValidateProtectedRelationGraphRows(
		relationObservation.LiveRows, relationDecisions,
	); err != nil {
		t.Fatalf("real protected relation inventory/graph evidence diverged: %v", err)
	}
	relationGranteeSeen := false
	for _, decision := range relationDecisions {
		if decision.Role.Name == injectedRelationGrantee &&
			decision.Class == schema56PostgresAdminPlaneAuthorityDecisionDirectGrantee {
			relationGranteeSeen = true
		}
	}
	if !relationGranteeSeen {
		t.Fatal("real protected relation grantee did not enter the code-owned fence set")
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("new protected relation grantee did not invalidate the frozen lease: %v", err)
	}
	if _, err := database.ExecContext(ctx, "REVOKE UPDATE ON "+protectedRelation+" FROM "+injectedRelationGrantee); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, "DROP ROLE "+injectedRelationGrantee); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_RELATION_ACL_POLICY_PG16_OK|1")

	const applicationRelation = "auth.users"
	defer func() {
		_, _ = database.ExecContext(
			context.Background(), "REVOKE TRIGGER ON "+applicationRelation+" FROM w2cpay_backup",
		)
	}()
	if _, err := database.ExecContext(
		ctx, "GRANT TRIGGER ON "+applicationRelation+" TO w2cpay_backup",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("unreviewed application relation trigger grant was not refused: %v", err)
	}
	var applicationTriggerPreserved bool
	if err := database.QueryRowContext(
		ctx,
		`SELECT pg_catalog.has_table_privilege('w2cpay_backup', 'auth.users', 'TRIGGER')`,
	).Scan(&applicationTriggerPreserved); err != nil || !applicationTriggerPreserved {
		t.Fatalf("classifier changed refused application relation ACL: preserved=%t err=%v", applicationTriggerPreserved, err)
	}
	if _, err := database.ExecContext(
		ctx, "REVOKE TRIGGER ON "+applicationRelation+" FROM w2cpay_backup",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("restored application relation ACL did not converge: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_APPLICATION_RELATION_ACL_POLICY_PG16_OK|1")

	var protectedColumn, quotedProtectedColumn string
	if err := database.QueryRowContext(
		ctx,
		`SELECT attribute.attname, pg_catalog.quote_ident(attribute.attname)
		   FROM pg_catalog.pg_attribute AS attribute
		  WHERE attribute.attrelid = pg_catalog.to_regclass($1)
		    AND attribute.attnum > 0
		    AND NOT attribute.attisdropped
		  ORDER BY attribute.attnum
		  LIMIT 1`,
		protectedRelation,
	).Scan(&protectedColumn, &quotedProtectedColumn); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = database.ExecContext(
			context.Background(),
			"REVOKE UPDATE ("+quotedProtectedColumn+") ON "+protectedRelation+" FROM w2cpay_backup",
		)
	}()
	if _, err := database.ExecContext(
		ctx,
		"GRANT UPDATE ("+quotedProtectedColumn+") ON "+protectedRelation+" TO w2cpay_backup",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("unreviewed protected column grant was not refused: %v", err)
	}
	var protectedColumnGrantPreserved bool
	if err := database.QueryRowContext(
		ctx,
		`SELECT pg_catalog.has_column_privilege('w2cpay_backup', $1, $2, 'UPDATE')`,
		protectedRelation,
		protectedColumn,
	).Scan(&protectedColumnGrantPreserved); err != nil || !protectedColumnGrantPreserved {
		t.Fatalf("classifier changed refused protected column ACL: preserved=%t err=%v", protectedColumnGrantPreserved, err)
	}
	if _, err := database.ExecContext(
		ctx,
		"REVOKE UPDATE ("+quotedProtectedColumn+") ON "+protectedRelation+" FROM w2cpay_backup",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("restored protected column ACL did not converge: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_PROTECTED_COLUMN_ACL_POLICY_PG16_OK|1")

	var applicationColumn, quotedApplicationColumn string
	if err := database.QueryRowContext(
		ctx,
		`SELECT attribute.attname, pg_catalog.quote_ident(attribute.attname)
		   FROM pg_catalog.pg_attribute AS attribute
		  WHERE attribute.attrelid = pg_catalog.to_regclass($1)
		    AND attribute.attnum > 0
		    AND NOT attribute.attisdropped
		  ORDER BY attribute.attnum
		  LIMIT 1`,
		applicationRelation,
	).Scan(&applicationColumn, &quotedApplicationColumn); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = database.ExecContext(
			context.Background(),
			"REVOKE UPDATE ("+quotedApplicationColumn+") ON "+applicationRelation+" FROM w2cpay_backup",
		)
	}()
	if _, err := database.ExecContext(
		ctx,
		"GRANT UPDATE ("+quotedApplicationColumn+") ON "+applicationRelation+" TO w2cpay_backup",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("unreviewed application column grant was not refused: %v", err)
	}
	var applicationColumnGrantPreserved bool
	if err := database.QueryRowContext(
		ctx,
		`SELECT pg_catalog.has_column_privilege('w2cpay_backup', $1, $2, 'UPDATE')`,
		applicationRelation,
		applicationColumn,
	).Scan(&applicationColumnGrantPreserved); err != nil || !applicationColumnGrantPreserved {
		t.Fatalf("classifier changed refused application column ACL: preserved=%t err=%v", applicationColumnGrantPreserved, err)
	}
	if _, err := database.ExecContext(
		ctx,
		"REVOKE UPDATE ("+quotedApplicationColumn+") ON "+applicationRelation+" FROM w2cpay_backup",
	); err != nil {
		t.Fatal(err)
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); err != nil {
		t.Fatalf("restored application column ACL did not converge: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_APPLICATION_COLUMN_ACL_POLICY_PG16_OK|1")

	const otherDatabase = "postgres"
	defer func() {
		_, _ = database.ExecContext(context.Background(), "ALTER ROLE w2cpay_api_login IN DATABASE "+otherDatabase+" RESET statement_timeout")
	}()
	if _, err := database.ExecContext(
		ctx,
		"ALTER ROLE w2cpay_api_login IN DATABASE "+otherDatabase+" SET statement_timeout = '1700ms'",
	); err != nil {
		t.Fatal(err)
	}
	// This must be a first-observation code-owned refusal, not a diff against the
	// test executor's learned baseline.
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("other-database role setting was not refused: %v", err)
	}
	var preserved bool
	if err := database.QueryRowContext(
		ctx,
		`SELECT COALESCE('statement_timeout=1700ms' = ANY(setting.setconfig), false)
		   FROM pg_catalog.pg_db_role_setting AS setting
		   JOIN pg_catalog.pg_roles AS role ON role.oid = setting.setrole
		   JOIN pg_catalog.pg_database AS database ON database.oid = setting.setdatabase
		  WHERE role.rolname = 'w2cpay_api_login' AND database.datname = 'postgres'`,
	).Scan(&preserved); err != nil || !preserved {
		t.Fatalf("classifier changed other-database setting: preserved=%t err=%v", preserved, err)
	}
	if _, err := database.ExecContext(ctx, "ALTER ROLE w2cpay_api_login IN DATABASE "+otherDatabase+" RESET statement_timeout"); err != nil {
		t.Fatal(err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_OTHER_DATABASE_SETTING_PG16_OK|1")

	const injectedDomain = "public.w2cpay_classifier_unapproved_domain"
	if _, err := database.ExecContext(ctx, "DROP DOMAIN IF EXISTS "+injectedDomain); err != nil {
		t.Fatal(err)
	}
	if _, err := database.ExecContext(ctx, "CREATE DOMAIN "+injectedDomain+" AS text"); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = database.ExecContext(context.Background(), "DROP DOMAIN IF EXISTS "+injectedDomain) }()
	domainObservation, err := executor.DiscoverFreshAuthority(ctx, classifier.plan)
	if err != nil {
		t.Fatal(err)
	}
	refusalSeen := false
	for _, row := range domainObservation.LiveRows {
		if len(row) == 9 && row[0] == "authorization-graph" &&
			row[1] == "OBJECT_CLASS_REFUSAL" && row[2] == "types-domains" {
			refusalSeen = true
		}
	}
	if !refusalSeen {
		t.Fatal("standalone domain did not emit an object-class refusal")
	}
	if _, err := classifier.classify(ctx, lease, connection, cluster, drain); !errors.Is(err, errSchema56PostgresAdminPlaneAuthorityClassifier) {
		t.Fatalf("code-owned object-class refusal was overridden by Retain: %v", err)
	}
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_OBJECT_CLASSES_PG16_OK|1")
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_STOPPED_GRAPH_PROJECTOR_PG16_OK|1")
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_AUTHORITY_CLASSIFIER_PG16_OK|1")
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_RAW_ROWS_CODE_OWNED_POLICY_PG16_OK|1")
	t.Log("SCHEMA56_POSTGRES_ADMIN_PLANE_PINNED_C1_AUTHORITY_EXECUTOR_PG16_OK|1")
}

func schema56PostgresAdminPlaneAuthorityProjectorPG16Parity(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
	observation schema56PostgresAdminPlaneAuthorityObservation,
	roleInput schema56PostgresRoleACLFenceInput,
) {
	t.Helper()
	var (
		databaseName string
		databaseOID  int64
	)
	if err := database.QueryRowContext(
		ctx,
		`SELECT current_database()::text,
		        (SELECT oid::bigint FROM pg_catalog.pg_database WHERE datname = current_database())`,
	).Scan(&databaseName, &databaseOID); err != nil || databaseOID <= 0 || databaseOID > 1<<32-1 {
		t.Fatalf("read projector database identity: name=%q oid=%d err=%v", databaseName, databaseOID, err)
	}
	input := schema56PostgresRoleACLFenceCloneInput(roleInput)
	input.TargetDatabaseName = databaseName
	input.TargetDatabaseOID = uint32(databaseOID)
	projection, err := schema56PostgresAdminPlaneAuthorityProjectStoppedGraph(input, observation.LiveRows)
	if err != nil {
		t.Fatalf("project stopped graph: %v", err)
	}
	mutation, err := schema56PostgresRoleACLFenceBuildMutation(input)
	if err != nil {
		t.Fatalf("build projector oracle mutation: %v", err)
	}
	plan, err := schema56PostgresRoleACLFenceBuildTruthPlan(input)
	if err != nil {
		t.Fatalf("build projector oracle truth plan: %v", err)
	}
	transaction, err := database.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if rollbackErr := transaction.Rollback(); rollbackErr != nil &&
			!errors.Is(rollbackErr, sql.ErrTxDone) {
			t.Errorf("rollback projector oracle: %v", rollbackErr)
		}
	}()
	for _, statement := range mutation.statements {
		if _, err := transaction.ExecContext(ctx, statement); err != nil {
			t.Fatalf("execute projector oracle mutation: %v", err)
		}
	}
	actualRows, actualSHA256, err := schema56RoleACLPG16ReadAuthorizationGraph(
		ctx, transaction, plan.authorizationSQL,
	)
	if err != nil {
		t.Fatalf("read projector oracle graph: %v", err)
	}
	if actualRows != projection.rowCount || actualSHA256 != projection.sha256 {
		t.Fatalf(
			"projector drift: projected rows=%d sha=%x actual rows=%d sha=%x",
			projection.rowCount, projection.sha256, actualRows, actualSHA256,
		)
	}
	if err := transaction.Rollback(); err != nil {
		t.Fatalf("rollback projector oracle: %v", err)
	}
}

func schema56PostgresAdminPlaneAuthorityPG16PinnedExecutor(
	t *testing.T,
	ctx context.Context,
	database *sql.DB,
) *schema56PostgresAdminPlaneAuthorityPinnedExecutor {
	t.Helper()
	connection, err := database.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	queryRow := func(
		queryCtx context.Context,
		statement string,
		arguments ...any,
	) postgresIdentityRow {
		return connection.QueryRowContext(queryCtx, statement, arguments...)
	}
	if err := configurePostgresControlSessionApplicationName(
		ctx, postgresControlSessionPreflightControlA, false, queryRow,
	); err != nil {
		_ = connection.Close()
		t.Fatal(err)
	}
	identity, err := readPostgresControlSessionIdentity(
		ctx, postgresControlSessionPreflightControlA, queryRow,
	)
	if err != nil {
		_ = connection.Close()
		t.Fatal(err)
	}
	session := &schema56OwnedPostgresControlSession{
		name:               postgresControlSessionPreflightControlA,
		targetDatabaseName: identity.DatabaseName,
		identity:           identity,
		connection:         connection,
	}
	liveIdentity, attestation, err := session.reattest(ctx)
	if err != nil || liveIdentity != identity {
		_ = connection.Close()
		t.Fatalf("attest pinned C1: identity=%#v err=%v", liveIdentity, err)
	}
	session.attestation = attestation
	identities, err := newPostgresControlSessionSet(identity)
	if err != nil {
		_ = connection.Close()
		t.Fatal(err)
	}
	target := identity
	target.Name = postgresControlSessionOuterOperationLock
	target.ApplicationName, err = postgresControlSessionApplicationName(target.Name)
	if err != nil {
		_ = connection.Close()
		t.Fatal(err)
	}
	plane := &schema56PostgresControlPlane{
		identities:            identities,
		target:                target,
		expectedMigrationRole: identity.SessionUser,
	}
	plane.sessions[0] = session
	executor, err := newSchema56PostgresAdminPlaneAuthorityPinnedExecutor(plane)
	if err != nil {
		_ = connection.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := plane.Close(); err != nil {
			t.Errorf("close pinned C1 plane: %v", err)
		}
	})
	return executor
}

func schema56PostgresAdminPlaneAuthorityInputFromObservation(
	t *testing.T,
	observation schema56PostgresAdminPlaneAuthorityObservation,
) schema56PostgresRoleACLFenceInput {
	t.Helper()
	input := schema56PostgresRoleACLFenceValidInput(t)
	input.MigrationOwner = schema56PostgresRoleACLFenceRoleBinding{}
	input.IsolatedObjectOwners = nil
	input.WriterCapabilities = nil
	input.WriterLogins = nil
	input.DirectACLGrantees = nil
	decisions, err := schema56PostgresAdminPlaneAuthorityClassifyRoleBindings(observation.LiveRows)
	if err != nil {
		t.Fatalf("derive role bindings from raw catalog rows: %v", err)
	}
	for _, decision := range decisions {
		switch decision.Class {
		case schema56PostgresAdminPlaneAuthorityDecisionMigrationOwner:
			input.MigrationOwner = decision.Role
		case schema56PostgresAdminPlaneAuthorityDecisionObjectOwner:
			input.IsolatedObjectOwners = append(input.IsolatedObjectOwners, decision.Role)
		case schema56PostgresAdminPlaneAuthorityDecisionWriterCapability:
			input.WriterCapabilities = append(input.WriterCapabilities, decision.Role)
		case schema56PostgresAdminPlaneAuthorityDecisionWriterLogin:
			input.WriterLogins = append(input.WriterLogins, decision.Role)
		case schema56PostgresAdminPlaneAuthorityDecisionDirectGrantee:
			input.DirectACLGrantees = append(input.DirectACLGrantees, decision.Role)
		}
	}
	canonical := schema56PostgresAdminPlaneAuthorityCanonicalizeReceipt(
		schema56PostgresAdminPlaneAuthorityClassifierReceipt{
			migrationOwner:       input.MigrationOwner,
			isolatedObjectOwners: input.IsolatedObjectOwners,
			writerCapabilities:   input.WriterCapabilities,
			writerLogins:         input.WriterLogins,
			directACLGrantees:    input.DirectACLGrantees,
		},
	)
	input.MigrationOwner = canonical.migrationOwner
	input.IsolatedObjectOwners = canonical.isolatedObjectOwners
	input.WriterCapabilities = canonical.writerCapabilities
	input.WriterLogins = canonical.writerLogins
	input.DirectACLGrantees = canonical.directACLGrantees
	return input
}
