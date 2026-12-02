package migration

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

type schema56AuthorizationGraphEdge struct {
	kind      string
	object    string
	subObject string
	grantor   string
	grantee   string
	privilege string
	grantable bool
	metadata  string
}

type schema56AdversarialAuthorizationNames struct {
	suffix       string
	ownerRole    string
	grantedRole  string
	memberRole   string
	externalRole string
	schemaName   string
	tableName    string
	sequenceName string
	functionName string
	policyName   string
}

func TestSchema56AuthorizationGraphPostgres16Adversarial(t *testing.T) {
	databaseURL := strings.TrimSpace(os.Getenv(
		"W2CPAY_SCHEMA56_CLEAN55_TEST_DATABASE_URL",
	))
	if databaseURL == "" {
		t.Skip("set W2CPAY_SCHEMA56_CLEAN55_TEST_DATABASE_URL for PostgreSQL 16 authorization-graph test")
	}
	database, err := sql.Open("pgx", databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := database.Close(); closeErr != nil {
			t.Errorf("close authorization-graph database: %v", closeErr)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := database.PingContext(ctx); err != nil {
		t.Fatal(err)
	}

	names, err := newSchema56AdversarialAuthorizationNames()
	if err != nil {
		t.Fatal(err)
	}
	tx, err := database.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		t.Fatal(err)
	}
	scenarioErr := runSchema56AuthorizationGraphAdversary(ctx, tx, names)
	rollbackErr := tx.Rollback()
	if errors.Is(rollbackErr, sql.ErrTxDone) {
		rollbackErr = nil
	}
	cleanupErr := verifySchema56AuthorizationGraphRollback(ctx, database, names)
	if combined := errors.Join(scenarioErr, rollbackErr, cleanupErr); combined != nil {
		t.Fatal(combined)
	}
}

func newSchema56AdversarialAuthorizationNames() (
	schema56AdversarialAuthorizationNames,
	error,
) {
	var entropy [6]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return schema56AdversarialAuthorizationNames{}, err
	}
	suffix := hex.EncodeToString(entropy[:])
	return schema56AdversarialAuthorizationNames{
		suffix:       suffix,
		ownerRole:    "external_s56_owner_" + suffix,
		grantedRole:  "external_s56_granted_" + suffix,
		memberRole:   "external_s56_member_" + suffix,
		externalRole: "external_s56_grantee_" + suffix,
		schemaName:   "s56_adversarial_" + suffix,
		tableName:    "authority_table",
		sequenceName: "authority_sequence",
		functionName: "authority_function",
		policyName:   "authority_policy",
	}, nil
}

func runSchema56AuthorizationGraphAdversary(
	ctx context.Context,
	tx *sql.Tx,
	names schema56AdversarialAuthorizationNames,
) error {
	if ctx == nil || tx == nil {
		return ErrSchema56PostgresPreflightInput
	}
	var databaseName string
	if err := tx.QueryRowContext(ctx, `SELECT current_database()`).Scan(
		&databaseName,
	); err != nil {
		return fmt.Errorf("read adversarial database identity: %w", err)
	}
	if err := assertSchema56MigrationPrincipalCapability(
		ctx,
		tx,
		databaseName,
	); err != nil {
		return err
	}
	quotedDatabase, err := schema56QuoteIdentifier(databaseName)
	if err != nil {
		return err
	}
	quotedOwner, err := schema56QuoteIdentifier(names.ownerRole)
	if err != nil {
		return err
	}
	quotedGranted, err := schema56QuoteIdentifier(names.grantedRole)
	if err != nil {
		return err
	}
	quotedMember, err := schema56QuoteIdentifier(names.memberRole)
	if err != nil {
		return err
	}
	quotedExternal, err := schema56QuoteIdentifier(names.externalRole)
	if err != nil {
		return err
	}
	quotedSchema, err := schema56QuoteIdentifier(names.schemaName)
	if err != nil {
		return err
	}
	quotedTable, err := schema56QuoteIdentifier(names.tableName)
	if err != nil {
		return err
	}
	quotedSequence, err := schema56QuoteIdentifier(names.sequenceName)
	if err != nil {
		return err
	}
	quotedFunction, err := schema56QuoteIdentifier(names.functionName)
	if err != nil {
		return err
	}
	quotedPolicy, err := schema56QuoteIdentifier(names.policyName)
	if err != nil {
		return err
	}
	qualifiedTable := quotedSchema + "." + quotedTable
	qualifiedSequence := quotedSchema + "." + quotedSequence
	qualifiedFunction := quotedSchema + "." + quotedFunction
	statements := []string{
		"CREATE ROLE " + quotedOwner + " NOLOGIN NOINHERIT",
		"CREATE ROLE " + quotedGranted + " NOLOGIN NOINHERIT",
		"CREATE ROLE " + quotedMember + " NOLOGIN NOINHERIT",
		"CREATE ROLE " + quotedExternal + " NOLOGIN NOINHERIT",
		"GRANT " + quotedGranted + " TO " + quotedMember +
			" WITH ADMIN TRUE, INHERIT FALSE, SET TRUE",
		"ALTER ROLE " + quotedMember + " IN DATABASE " + quotedDatabase +
			" SET statement_timeout = '4321ms'",
		"GRANT CREATE, TEMPORARY ON DATABASE " + quotedDatabase +
			" TO " + quotedExternal,
		"CREATE SCHEMA " + quotedSchema + " AUTHORIZATION " + quotedOwner,
		"GRANT USAGE, CREATE ON SCHEMA " + quotedSchema +
			" TO " + quotedExternal,
		"CREATE SEQUENCE " + qualifiedSequence,
		"ALTER SEQUENCE " + qualifiedSequence + " OWNER TO " + quotedOwner,
		"CREATE TABLE " + qualifiedTable +
			" (id bigint NOT NULL, payload text NOT NULL, secret text NOT NULL)",
		"ALTER TABLE " + qualifiedTable + " OWNER TO " + quotedOwner,
		"ALTER SEQUENCE " + qualifiedSequence + " OWNED BY " +
			qualifiedTable + ".id",
		"ALTER TABLE " + qualifiedTable + " ALTER COLUMN id SET DEFAULT nextval(" +
			schema56SQLString(names.schemaName+"."+names.sequenceName) + "::regclass)",
		"GRANT INSERT, UPDATE, DELETE, TRUNCATE ON TABLE " + qualifiedTable +
			" TO " + quotedExternal,
		"GRANT UPDATE (secret) ON TABLE " + qualifiedTable + " TO " + quotedMember,
		"GRANT USAGE, SELECT, UPDATE ON SEQUENCE " + qualifiedSequence +
			" TO " + quotedExternal,
		"ALTER TABLE " + qualifiedTable + " ENABLE ROW LEVEL SECURITY",
		"ALTER TABLE " + qualifiedTable + " FORCE ROW LEVEL SECURITY",
		"CREATE POLICY " + quotedPolicy + " ON " + qualifiedTable +
			" TO " + quotedExternal + " USING (true) WITH CHECK (true)",
		"CREATE FUNCTION " + qualifiedFunction +
			"() RETURNS bigint LANGUAGE sql SECURITY DEFINER" +
			" SET search_path = pg_catalog, pg_temp AS 'SELECT 1::bigint'",
		"ALTER FUNCTION " + qualifiedFunction + "() OWNER TO " + quotedOwner,
		"REVOKE ALL ON FUNCTION " + qualifiedFunction + "() FROM PUBLIC",
		"GRANT EXECUTE ON FUNCTION " + qualifiedFunction + "() TO " +
			quotedExternal + " WITH GRANT OPTION",
		"ALTER DEFAULT PRIVILEGES FOR ROLE " + quotedOwner + " IN SCHEMA " +
			quotedSchema + " GRANT INSERT ON TABLES TO " + quotedExternal,
		"ALTER DEFAULT PRIVILEGES FOR ROLE " + quotedOwner + " IN SCHEMA " +
			quotedSchema + " GRANT EXECUTE ON FUNCTIONS TO " + quotedExternal,
	}
	for index, statement := range statements {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("execute adversarial statement %d: %w", index+1, err)
		}
	}

	edges, err := readSchema56AuthorizationGraphEdges(ctx, tx)
	if err != nil {
		return err
	}
	return assertSchema56AuthorizationGraphEdges(databaseName, names, edges)
}

func assertSchema56MigrationPrincipalCapability(
	ctx context.Context,
	tx *sql.Tx,
	databaseName string,
) error {
	var (
		sessionUser      string
		currentUser      string
		principalOID     int64
		canLogin         bool
		superuser        bool
		createRole       bool
		createDatabase   bool
		replication      bool
		bypassRLS        bool
		databaseOID      int64
		observedDatabase string
		databaseOwner    string
		ownsDatabase     bool
		effectiveConnect bool
		canTerminate     bool
		isPrimary        bool
		isWritable       bool
	)
	if err := tx.QueryRowContext(
		ctx,
		schema56MigrationPrincipalCapabilitySQL(),
		databaseName,
	).Scan(
		&sessionUser,
		&currentUser,
		&principalOID,
		&canLogin,
		&superuser,
		&createRole,
		&createDatabase,
		&replication,
		&bypassRLS,
		&databaseOID,
		&observedDatabase,
		&databaseOwner,
		&ownsDatabase,
		&effectiveConnect,
		&canTerminate,
		&isPrimary,
		&isWritable,
	); err != nil {
		return fmt.Errorf("read migration principal capability: %w", err)
	}
	_ = replication
	_ = bypassRLS
	if sessionUser == "" || currentUser != sessionUser || principalOID <= 0 ||
		databaseOID <= 0 || observedDatabase != databaseName ||
		databaseOwner != sessionUser || !ownsDatabase || !canLogin ||
		!superuser || !createRole || !createDatabase || !effectiveConnect ||
		!canTerminate || !isPrimary || !isWritable {
		return fmt.Errorf(
			"%w: insufficient PostgreSQL 16 adversarial principal",
			ErrSchema56PostgresPreflightInventory,
		)
	}
	return nil
}

func readSchema56AuthorizationGraphEdges(
	ctx context.Context,
	tx *sql.Tx,
) ([]schema56AuthorizationGraphEdge, error) {
	rows, err := tx.QueryContext(ctx, schema56AuthorizationGraphInventorySQL())
	if err != nil {
		return nil, fmt.Errorf("query authorization graph: %w", err)
	}
	defer rows.Close()
	edges := make([]schema56AuthorizationGraphEdge, 0, 64)
	for rows.Next() {
		var edge schema56AuthorizationGraphEdge
		if err := rows.Scan(
			&edge.kind,
			&edge.object,
			&edge.subObject,
			&edge.grantor,
			&edge.grantee,
			&edge.privilege,
			&edge.grantable,
			&edge.metadata,
		); err != nil {
			return nil, fmt.Errorf("scan authorization graph: %w", err)
		}
		edges = append(edges, edge)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate authorization graph: %w", err)
	}
	return edges, nil
}

func assertSchema56AuthorizationGraphEdges(
	databaseName string,
	names schema56AdversarialAuthorizationNames,
	edges []schema56AuthorizationGraphEdge,
) error {
	qualifiedTable := names.schemaName + "." + names.tableName
	qualifiedSequence := names.schemaName + "." + names.sequenceName
	qualifiedFunction := names.schemaName + "." + names.functionName + "()"
	required := []schema56AuthorizationGraphEdge{
		{kind: "ROLE_ATTRIBUTE", object: names.externalRole, grantee: names.externalRole, privilege: "ATTRIBUTES"},
		{kind: "ROLE_MEMBERSHIP", object: names.grantedRole, grantee: names.memberRole, privilege: "SET_ROLE", grantable: true, metadata: `"admin_option": true`},
		{kind: "ROLE_MEMBERSHIP", object: names.grantedRole, grantee: names.memberRole, privilege: "SET_ROLE", grantable: true, metadata: `"inherit_option": false`},
		{kind: "ROLE_MEMBERSHIP", object: names.grantedRole, grantee: names.memberRole, privilege: "SET_ROLE", grantable: true, metadata: `"set_option": true`},
		{kind: "ROLE_SETTING", object: names.memberRole, subObject: databaseName, grantee: names.memberRole, privilege: "SET", metadata: "statement_timeout=4321ms"},
		{kind: "DATABASE_ACL", object: databaseName, grantee: names.externalRole, privilege: "CREATE"},
		{kind: "DATABASE_ACL", object: databaseName, grantee: names.externalRole, privilege: "TEMPORARY"},
		{kind: "SCHEMA_OWNER", object: names.schemaName, grantee: names.ownerRole, privilege: "OWNER", grantable: true},
		{kind: "SCHEMA_ACL", object: names.schemaName, grantee: names.externalRole, privilege: "CREATE"},
		{kind: "RELATION_OWNER", object: qualifiedTable, grantee: names.ownerRole, privilege: "OWNER", grantable: true},
		{kind: "RELATION_OWNER", object: qualifiedSequence, grantee: names.ownerRole, privilege: "OWNER", grantable: true},
		{kind: "RELATION_ACL", object: qualifiedTable, grantee: names.externalRole, privilege: "INSERT"},
		{kind: "RELATION_ACL", object: qualifiedTable, grantee: names.externalRole, privilege: "UPDATE"},
		{kind: "RELATION_ACL", object: qualifiedTable, grantee: names.externalRole, privilege: "DELETE"},
		{kind: "RELATION_ACL", object: qualifiedTable, grantee: names.externalRole, privilege: "TRUNCATE"},
		{kind: "COLUMN_ACL", object: qualifiedTable, subObject: "secret", grantee: names.memberRole, privilege: "UPDATE"},
		{kind: "SEQUENCE_ACL", object: qualifiedSequence, grantee: names.externalRole, privilege: "USAGE"},
		{kind: "FUNCTION_OWNER", object: qualifiedFunction, grantee: names.ownerRole, privilege: "OWNER", grantable: true, metadata: `"security_definer": true`},
		{kind: "FUNCTION_ACL", object: qualifiedFunction, grantee: names.externalRole, privilege: "EXECUTE", grantable: true, metadata: `"security_definer": true`},
		{kind: "DEFAULT_ACL", object: names.ownerRole + ":" + names.schemaName + ":r", grantee: names.externalRole, privilege: "INSERT"},
		{kind: "DEFAULT_ACL", object: names.ownerRole + ":" + names.schemaName + ":f", grantee: names.externalRole, privilege: "EXECUTE"},
		{kind: "RLS_POLICY", object: qualifiedTable, subObject: names.policyName, grantee: names.externalRole, privilege: "*"},
	}
	for _, expected := range required {
		if !hasSchema56AuthorizationGraphEdge(edges, expected) {
			return fmt.Errorf(
				"%w: missing authorization edge kind=%s object=%s sub=%s grantee=%s privilege=%s metadata=%s",
				ErrSchema56PostgresPreflightInventory,
				expected.kind,
				expected.object,
				expected.subObject,
				expected.grantee,
				expected.privilege,
				expected.metadata,
			)
		}
	}
	return nil
}

func hasSchema56AuthorizationGraphEdge(
	edges []schema56AuthorizationGraphEdge,
	expected schema56AuthorizationGraphEdge,
) bool {
	for _, edge := range edges {
		if edge.kind != expected.kind || edge.object != expected.object ||
			edge.subObject != expected.subObject ||
			edge.grantee != expected.grantee ||
			edge.privilege != expected.privilege ||
			edge.grantable != expected.grantable {
			continue
		}
		if expected.metadata != "" && !strings.Contains(edge.metadata, expected.metadata) {
			continue
		}
		return true
	}
	return false
}

func verifySchema56AuthorizationGraphRollback(
	ctx context.Context,
	database *sql.DB,
	names schema56AdversarialAuthorizationNames,
) error {
	var (
		roleCount    int64
		schemaExists bool
	)
	if err := database.QueryRowContext(ctx, `
		SELECT
			(SELECT count(*)::bigint
			   FROM pg_catalog.pg_roles
			  WHERE rolname IN ($1,$2,$3,$4)),
			pg_catalog.to_regnamespace($5) IS NOT NULL
	`,
		names.ownerRole,
		names.grantedRole,
		names.memberRole,
		names.externalRole,
		names.schemaName,
	).Scan(&roleCount, &schemaExists); err != nil {
		return fmt.Errorf("verify adversarial rollback: %w", err)
	}
	if roleCount != 0 || schemaExists {
		return fmt.Errorf(
			"%w: rollback residue roles=%d schema_exists=%t suffix=%s",
			ErrSchema56PostgresPreflightInventory,
			roleCount,
			schemaExists,
			names.suffix,
		)
	}
	return nil
}
