package migration

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

var ErrSchema56PostgresControlPlane = errors.New(
	"invalid unapproved schema56 PostgreSQL control plane",
)

const schema56PostgresControlSessionAttestationSQL = `
SELECT
	session_user::text,
	current_user::text,
	current_database_entry.datallowconn,
	current_database_entry.datistemplate,
	current_owner.rolname::text,
	(current_database_entry.datdba = (
		SELECT role.oid
		FROM pg_catalog.pg_roles AS role
		WHERE role.rolname = current_user
	)) AS is_current_database_owner,
	pg_catalog.has_database_privilege(current_user, current_database_entry.oid, 'CONNECT'),
	target_database.oid::bigint,
	target_database.datname::text,
	target_database.datallowconn,
	target_database.datistemplate,
	target_owner.rolname::text,
	(target_database.datdba = (
		SELECT role.oid
		FROM pg_catalog.pg_roles AS role
		WHERE role.rolname = current_user
	)) AS is_target_database_owner,
	pg_catalog.has_database_privilege(current_user, target_database.oid, 'CONNECT'),
	pg_catalog.has_database_privilege(current_user, target_database.oid, 'CREATE'),
	pg_catalog.has_database_privilege(current_user, target_database.oid, 'TEMP'),
	pg_catalog.pg_is_in_recovery(),
	current_setting('transaction_read_only')::boolean,
	current_setting('default_transaction_isolation')::text,
	current_setting('transaction_isolation')::text,
	current_setting('max_parallel_workers_per_gather')::integer,
	current_setting('synchronous_commit')::text,
	current_setting('server_version_num')::integer
FROM pg_catalog.pg_database AS current_database_entry
JOIN pg_catalog.pg_roles AS current_owner
  ON current_owner.oid = current_database_entry.datdba
JOIN pg_catalog.pg_database AS target_database
  ON target_database.datname = $1::name
JOIN pg_catalog.pg_roles AS target_owner
  ON target_owner.oid = target_database.datdba
WHERE current_database_entry.oid = (
	SELECT activity.datid
	FROM pg_catalog.pg_stat_activity AS activity
	WHERE activity.pid = pg_catalog.pg_backend_pid()
	  AND activity.backend_type = 'client backend'
)`

const (
	schema56PostgresExpectedMigrationRole = "w2cpay_owner"
	schema56PostgresControlConnectTimeout = 5 * time.Second
)

// schema56PostgresControlPlaneConfig is deliberately private. The Schema56
// descriptor and manifest remain absent, so normal migration paths cannot
// construct this control plane. A future, separately reviewed preflight may
// supply the target DSN and a different database on the same PostgreSQL
// cluster for the cluster-control session.
type schema56PostgresControlPlaneConfig struct {
	TargetDatabaseDSN      string
	ClusterControlDatabase string
	ExpectedMigrationRole  string
}

// schema56PostgresControlPlane owns exactly three physical PostgreSQL
// sessions. The outer operation-lock and migration-driver sessions remain
// owned by their existing lifecycles and enter only through the private
// context identity set.
//
// sessions is stored in acquisition order: C1, C2, K. Close releases it in
// reverse order and memoizes the joined result.
type schema56PostgresControlPlane struct {
	sessions              [3]*schema56OwnedPostgresControlSession
	identities            postgresControlSessionSet
	protectedCapabilities schema56ProtectedPostgresControlSessionCapabilitySet
	target                postgresControlSessionIdentity
	controlDatabase       string
	expectedMigrationRole string
	mu                    sync.RWMutex
	closed                bool
	closeOnce             sync.Once
	closeErr              error
}

type schema56OwnedPostgresControlSession struct {
	name               postgresControlSessionName
	targetDatabaseName string
	identity           postgresControlSessionIdentity
	attestation        schema56PostgresControlSessionAttestation
	pool               *sql.DB
	connection         *sql.Conn
	operationMu        sync.Mutex
	reattestFn         func(context.Context) (
		postgresControlSessionIdentity,
		schema56PostgresControlSessionAttestation,
		error,
	)
	closeFn   func() error
	closeOnce sync.Once
	closeErr  error
}

type schema56PostgresControlSessionAttestation struct {
	SessionUser                 string
	CurrentUser                 string
	DatabaseAllowsConnections   bool
	DatabaseIsTemplate          bool
	CurrentDatabaseOwner        string
	IsCurrentDatabaseOwner      bool
	CanConnectCurrentDatabase   bool
	TargetDatabaseOID           int64
	TargetDatabaseName          string
	TargetAllowsConnections     bool
	TargetIsTemplate            bool
	TargetDatabaseOwner         string
	IsTargetDatabaseOwner       bool
	CanConnectTargetDatabase    bool
	CanCreateInTargetDatabase   bool
	CanCreateTemporaryInTarget  bool
	InRecovery                  bool
	TransactionReadOnly         bool
	DefaultTransactionIsolation string
	TransactionIsolation        string
	MaxParallelWorkersPerGather int
	SynchronousCommit           string
	ServerVersionNumber         int
}

type schema56PostgresControlSessionOpener func(
	context.Context,
	*pgx.ConnConfig,
	postgresControlSessionName,
	string,
) (*schema56OwnedPostgresControlSession, error)

type schema56PostgresControlPlaneConnectionConfigs struct {
	controlA       *pgx.ConnConfig
	controlB       *pgx.ConnConfig
	clusterControl *pgx.ConnConfig
}

// schema56PostgresControlPlaneOperationError deliberately does not unwrap the
// low-level pgx cause. Parser and connection failures can contain a raw DSN;
// retaining that cause in an error tree would let a later logger recover a
// password even when the top-level Error string is redacted.
type schema56PostgresControlPlaneOperationError struct {
	operation string
	name      postgresControlSessionName
}

func (failure *schema56PostgresControlPlaneOperationError) Error() string {
	if failure == nil {
		return ErrSchema56PostgresControlPlane.Error()
	}
	if failure.name == "" {
		return "schema56 PostgreSQL control plane " + failure.operation + " failed"
	}
	return "schema56 PostgreSQL control session " + string(failure.name) +
		" " + failure.operation + " failed"
}

func schema56PostgresControlPlaneFailure(
	operation string,
	name postgresControlSessionName,
) error {
	return errors.Join(
		ErrSchema56PostgresControlPlane,
		&schema56PostgresControlPlaneOperationError{
			operation: operation,
			name:      name,
		},
	)
}

// newSchema56PostgresControlPlane is intentionally unreferenced by compiled
// migration registration. It can succeed only after the existing protected
// context has bound the exact outer and locked migration-driver sessions.
func newSchema56PostgresControlPlane(
	ctx context.Context,
	config schema56PostgresControlPlaneConfig,
) (*schema56PostgresControlPlane, error) {
	pair, target, err := schema56ProtectedTargetControlSessionPair(ctx)
	if err != nil {
		return nil, err
	}
	configs, err := schema56BuildPostgresControlPlaneConnectionConfigs(
		config,
		target.DatabaseName,
	)
	if err != nil {
		return nil, err
	}
	protectedCapabilities, err :=
		schema56ProtectedPostgresControlSessionCapabilitiesFromContext(ctx)
	if err != nil {
		return nil, err
	}
	return newSchema56PostgresControlPlaneWithOpener(
		ctx,
		pair,
		target,
		protectedCapabilities,
		config.ClusterControlDatabase,
		config.ExpectedMigrationRole,
		configs,
		openSchema56OwnedPostgresControlSession,
	)
}

func schema56ProtectedTargetControlSessionPair(
	ctx context.Context,
) (postgresControlSessionSet, postgresControlSessionIdentity, error) {
	pair, err := requireProtectedMigrationControlSessions(ctx)
	if err != nil {
		return postgresControlSessionSet{}, postgresControlSessionIdentity{}, err
	}
	all := pair.all()
	if len(all) != 2 {
		return postgresControlSessionSet{}, postgresControlSessionIdentity{},
			ErrSchema56PostgresControlPlane
	}
	for _, identity := range all {
		if identity.Name != postgresControlSessionOuterOperationLock &&
			identity.Name != postgresControlSessionMigrationDriver {
			return postgresControlSessionSet{}, postgresControlSessionIdentity{},
				ErrSchema56PostgresControlPlane
		}
	}
	target, exists := pair.identity(postgresControlSessionOuterOperationLock)
	if !exists {
		return postgresControlSessionSet{}, postgresControlSessionIdentity{},
			ErrSchema56PostgresControlPlane
	}
	return pair, target, nil
}

func schema56BuildPostgresControlPlaneConnectionConfigs(
	config schema56PostgresControlPlaneConfig,
	targetDatabaseName string,
) (schema56PostgresControlPlaneConnectionConfigs, error) {
	if config.TargetDatabaseDSN == "" || targetDatabaseName == "" ||
		!validSchema56ControlDatabaseName(config.ClusterControlDatabase) ||
		config.ClusterControlDatabase == targetDatabaseName ||
		config.ExpectedMigrationRole != schema56PostgresExpectedMigrationRole {
		return schema56PostgresControlPlaneConnectionConfigs{},
			ErrSchema56PostgresControlPlane
	}

	base, err := pgx.ParseConfig(config.TargetDatabaseDSN)
	if err != nil {
		// Do not wrap pgx's parser error: malformed URL errors may repeat the
		// input, including its password.
		return schema56PostgresControlPlaneConnectionConfigs{},
			schema56PostgresControlPlaneFailure("parse target configuration", "")
	}
	if base == nil || base.Database == "" || base.Database != targetDatabaseName {
		return schema56PostgresControlPlaneConnectionConfigs{},
			ErrSchema56PostgresControlPlane
	}
	if base.User != config.ExpectedMigrationRole || len(base.RuntimeParams) != 0 {
		// No caller-provided session GUC is accepted. This rejects role/options,
		// search_path, durability changes, and caller-selected timeouts instead
		// of silently carrying them into privileged control sessions.
		return schema56PostgresControlPlaneConnectionConfigs{},
			ErrSchema56PostgresControlPlane
	}

	controlA, err := schema56PostgresControlSessionConfig(
		base,
		postgresControlSessionPreflightControlA,
		targetDatabaseName,
	)
	if err != nil {
		return schema56PostgresControlPlaneConnectionConfigs{}, err
	}
	controlB, err := schema56PostgresControlSessionConfig(
		base,
		postgresControlSessionPreflightControlB,
		targetDatabaseName,
	)
	if err != nil {
		return schema56PostgresControlPlaneConnectionConfigs{}, err
	}
	clusterControl, err := schema56PostgresControlSessionConfig(
		base,
		postgresControlSessionClusterControl,
		config.ClusterControlDatabase,
	)
	if err != nil {
		return schema56PostgresControlPlaneConnectionConfigs{}, err
	}
	return schema56PostgresControlPlaneConnectionConfigs{
		controlA:       controlA,
		controlB:       controlB,
		clusterControl: clusterControl,
	}, nil
}

func validSchema56ControlDatabaseName(value string) bool {
	return value != "" && value == strings.TrimSpace(value) &&
		utf8.ValidString(value) && len(value) <= 63 &&
		!strings.ContainsRune(value, '\x00')
}

func schema56PostgresControlSessionConfig(
	base *pgx.ConnConfig,
	name postgresControlSessionName,
	databaseName string,
) (*pgx.ConnConfig, error) {
	if base == nil || !validSchema56ControlDatabaseName(databaseName) {
		return nil, ErrSchema56PostgresControlPlane
	}
	applicationName, err := postgresControlSessionApplicationName(name)
	if err != nil {
		return nil, err
	}
	copyOfConfig := base.Copy()
	copyOfConfig.Database = databaseName
	copyOfConfig.ConnectTimeout = schema56PostgresControlConnectTimeout
	// Idle timeouts are deliberately disabled for these irreplaceable pinned
	// sessions: a server-side idle kill would silently destroy the five-session
	// identity set. Every query still carries a caller context and a fixed
	// statement/lock timeout; a future longer audit must use an explicitly
	// reviewed transaction-local override rather than rotating the session.
	copyOfConfig.RuntimeParams = map[string]string{
		"application_name":                    applicationName,
		"default_transaction_isolation":       "read committed",
		"default_transaction_read_only":       "off",
		"idle_in_transaction_session_timeout": "0",
		"idle_session_timeout":                "0",
		"lock_timeout":                        "5000",
		"max_parallel_workers_per_gather":     "0",
		"search_path":                         "pg_catalog",
		"statement_timeout":                   "5000",
		"synchronous_commit":                  "on",
	}
	return copyOfConfig, nil
}

func schema56ExactPostgresControlRuntimeParams(params map[string]string) bool {
	if len(params) != 10 {
		return false
	}
	if params["application_name"] == "" ||
		params["default_transaction_isolation"] != "read committed" ||
		params["default_transaction_read_only"] != "off" ||
		params["idle_in_transaction_session_timeout"] != "0" ||
		params["idle_session_timeout"] != "0" ||
		params["lock_timeout"] != "5000" ||
		params["max_parallel_workers_per_gather"] != "0" ||
		params["search_path"] != "pg_catalog" ||
		params["statement_timeout"] != "5000" ||
		params["synchronous_commit"] != "on" {
		return false
	}
	return true
}

func newSchema56PostgresControlPlaneWithOpener(
	ctx context.Context,
	pair postgresControlSessionSet,
	target postgresControlSessionIdentity,
	protectedCapabilities schema56ProtectedPostgresControlSessionCapabilitySet,
	clusterControlDatabase string,
	expectedMigrationRole string,
	configs schema56PostgresControlPlaneConnectionConfigs,
	opener schema56PostgresControlSessionOpener,
) (*schema56PostgresControlPlane, error) {
	if ctx == nil || ctx.Err() != nil || opener == nil ||
		!validSchema56ControlDatabaseName(clusterControlDatabase) ||
		expectedMigrationRole != schema56PostgresExpectedMigrationRole {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrSchema56PostgresControlPlane
	}
	if err := validateSchema56ProtectedExternalControlCapabilities(
		ctx,
		pair,
		protectedCapabilities,
	); err != nil {
		return nil, err
	}
	validatedPair, err := newPostgresControlSessionSet(pair.all()...)
	if err != nil {
		return nil, err
	}
	if len(validatedPair.all()) != 2 ||
		validatedPair.requireProtectedTargetPair() != nil {
		return nil, ErrSchema56PostgresControlPlane
	}
	boundTarget, exists := validatedPair.identity(
		postgresControlSessionOuterOperationLock,
	)
	if !exists || target != boundTarget ||
		clusterControlDatabase == target.DatabaseName ||
		target.SessionUser != expectedMigrationRole ||
		target.CurrentUser != expectedMigrationRole {
		return nil, ErrSchema56PostgresControlPlane
	}

	specifications := [...]struct {
		name   postgresControlSessionName
		config *pgx.ConnConfig
	}{
		{name: postgresControlSessionPreflightControlA, config: configs.controlA},
		{name: postgresControlSessionPreflightControlB, config: configs.controlB},
		{name: postgresControlSessionClusterControl, config: configs.clusterControl},
	}
	plane := &schema56PostgresControlPlane{
		target:                target,
		protectedCapabilities: protectedCapabilities,
		controlDatabase:       clusterControlDatabase,
		expectedMigrationRole: expectedMigrationRole,
	}
	opened := make([]postgresControlSessionIdentity, 0, len(specifications))
	for index, specification := range specifications {
		if specification.config == nil {
			return nil, errors.Join(
				ErrSchema56PostgresControlPlane,
				plane.Close(),
			)
		}
		session, openErr := opener(
			ctx,
			specification.config,
			specification.name,
			target.DatabaseName,
		)
		if openErr != nil {
			var failedSessionCloseErr error
			if session != nil {
				failedSessionCloseErr = session.Close()
			}
			return nil, errors.Join(
				schema56PostgresControlPlaneFailure(
					"open",
					specification.name,
				),
				failedSessionCloseErr,
				plane.Close(),
			)
		}
		if session == nil {
			return nil, errors.Join(
				ErrSchema56PostgresControlPlane,
				plane.Close(),
			)
		}
		plane.sessions[index] = session
		if session.identity.Name != specification.name ||
			validateSchema56OwnedPostgresControlSession(
				session,
				specification.config,
				target,
			) != nil {
			return nil, errors.Join(
				ErrSchema56PostgresControlPlane,
				plane.Close(),
			)
		}
		opened = append(opened, session.identity)
	}

	allIdentities := append(validatedPair.all(), opened...)
	identities, err := newPostgresControlSessionSet(allIdentities...)
	if err != nil {
		return nil, errors.Join(err, plane.Close())
	}
	if err := validateSchema56PostgresControlPlaneIdentities(
		identities,
		target,
		clusterControlDatabase,
		expectedMigrationRole,
	); err != nil {
		return nil, errors.Join(err, plane.Close())
	}
	plane.identities = identities
	return plane, nil
}

func validateSchema56ProtectedExternalControlCapabilities(
	ctx context.Context,
	pair postgresControlSessionSet,
	capabilities schema56ProtectedPostgresControlSessionCapabilitySet,
) error {
	if ctx == nil || pair.requireProtectedTargetPair() != nil ||
		len(capabilities.capabilities) != 2 {
		return ErrSchema56PostgresControlPlane
	}
	for _, name := range []postgresControlSessionName{
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
	} {
		identity, identityExists := pair.identity(name)
		capability, capabilityExists := capabilities.capability(name)
		if !identityExists || !capabilityExists {
			return ErrSchema56PostgresControlPlane
		}
		attestation, err := capability.freshAttestation(ctx)
		if err != nil || attestation.Identity != identity {
			return schema56PostgresControlPlaneFailure("reattest", name)
		}
	}
	return nil
}

func validateSchema56OwnedPostgresControlSession(
	session *schema56OwnedPostgresControlSession,
	config *pgx.ConnConfig,
	target postgresControlSessionIdentity,
) error {
	if session == nil || config == nil || config.User == "" ||
		config.User != schema56PostgresExpectedMigrationRole ||
		session.name != session.identity.Name ||
		session.identity.DatabaseName != config.Database ||
		session.identity.SessionUser != config.User ||
		session.identity.CurrentUser != config.User ||
		session.attestation.SessionUser != config.User ||
		session.attestation.CurrentUser != config.User ||
		!session.attestation.DatabaseAllowsConnections ||
		session.attestation.DatabaseIsTemplate ||
		session.attestation.CurrentDatabaseOwner == "" ||
		!session.attestation.CanConnectCurrentDatabase ||
		session.attestation.TargetDatabaseOID != int64(target.DatabaseOID) ||
		session.attestation.TargetDatabaseName != target.DatabaseName ||
		!session.attestation.TargetAllowsConnections ||
		session.attestation.TargetIsTemplate ||
		session.attestation.TargetDatabaseOwner != config.User ||
		!session.attestation.IsTargetDatabaseOwner ||
		!session.attestation.CanConnectTargetDatabase ||
		!session.attestation.CanCreateInTargetDatabase ||
		!session.attestation.CanCreateTemporaryInTarget ||
		session.attestation.InRecovery ||
		session.attestation.TransactionReadOnly ||
		session.attestation.DefaultTransactionIsolation != "read committed" ||
		session.attestation.TransactionIsolation != "read committed" ||
		session.attestation.MaxParallelWorkersPerGather != 0 ||
		session.attestation.SynchronousCommit != "on" ||
		session.attestation.ServerVersionNumber/10_000 != 16 {
		return ErrSchema56PostgresControlPlane
	}
	if session.identity.Name != postgresControlSessionClusterControl &&
		(session.attestation.CurrentDatabaseOwner != config.User ||
			!session.attestation.IsCurrentDatabaseOwner ||
			session.identity.DatabaseOID != target.DatabaseOID ||
			session.identity.DatabaseName != target.DatabaseName) {
		return ErrSchema56PostgresControlPlane
	}
	return nil
}

func validateSchema56PostgresControlPlaneIdentities(
	identities postgresControlSessionSet,
	target postgresControlSessionIdentity,
	clusterControlDatabase string,
	expectedMigrationRole string,
) error {
	if expectedMigrationRole != schema56PostgresExpectedMigrationRole {
		return ErrSchema56PostgresControlPlane
	}
	if err := identities.require(
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
		postgresControlSessionPreflightControlA,
		postgresControlSessionPreflightControlB,
		postgresControlSessionClusterControl,
	); err != nil || len(identities.all()) != 5 {
		return ErrSchema56PostgresControlPlane
	}
	for _, name := range []postgresControlSessionName{
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
		postgresControlSessionPreflightControlA,
		postgresControlSessionPreflightControlB,
	} {
		identity, exists := identities.identity(name)
		if !exists || identity.ClusterSystemIdentifier != target.ClusterSystemIdentifier ||
			identity.DatabaseOID != target.DatabaseOID ||
			identity.DatabaseName != target.DatabaseName ||
			identity.SessionUser != expectedMigrationRole ||
			identity.CurrentUser != expectedMigrationRole {
			return ErrSchema56PostgresControlPlane
		}
	}
	clusterControl, exists := identities.identity(postgresControlSessionClusterControl)
	if !exists ||
		clusterControl.ClusterSystemIdentifier != target.ClusterSystemIdentifier ||
		clusterControl.DatabaseOID == target.DatabaseOID ||
		clusterControl.DatabaseName == target.DatabaseName ||
		clusterControl.DatabaseName != clusterControlDatabase ||
		clusterControl.SessionUser != expectedMigrationRole ||
		clusterControl.CurrentUser != expectedMigrationRole {
		return ErrSchema56PostgresControlPlane
	}
	return nil
}

func openSchema56OwnedPostgresControlSession(
	ctx context.Context,
	config *pgx.ConnConfig,
	name postgresControlSessionName,
	targetDatabaseName string,
) (*schema56OwnedPostgresControlSession, error) {
	if ctx == nil || ctx.Err() != nil || config == nil {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrSchema56PostgresControlPlane
	}
	expectedApplicationName, err := postgresControlSessionApplicationName(name)
	if err != nil || config.Database == "" ||
		config.User != schema56PostgresExpectedMigrationRole ||
		!validSchema56ControlDatabaseName(targetDatabaseName) ||
		config.ConnectTimeout != schema56PostgresControlConnectTimeout ||
		config.RuntimeParams["application_name"] != expectedApplicationName ||
		!schema56ExactPostgresControlRuntimeParams(config.RuntimeParams) {
		return nil, ErrSchema56PostgresControlPlane
	}

	// stdlib.OpenDB does not share a global pool. This pool is exclusively
	// owned by one logical control session and can never grow past one physical
	// backend.
	pool := stdlib.OpenDB(*config.Copy())
	pool.SetMaxOpenConns(1)
	pool.SetMaxIdleConns(1)
	pool.SetConnMaxIdleTime(0)
	pool.SetConnMaxLifetime(0)
	session := &schema56OwnedPostgresControlSession{
		name:               name,
		targetDatabaseName: targetDatabaseName,
		pool:               pool,
	}
	connection, err := pool.Conn(ctx)
	if err != nil {
		return nil, errors.Join(
			schema56PostgresControlPlaneFailure("reserve", name),
			session.Close(),
		)
	}
	session.connection = connection
	if err := connection.PingContext(ctx); err != nil {
		return nil, errors.Join(
			schema56PostgresControlPlaneFailure("ping", name),
			session.Close(),
		)
	}
	queryRow := func(
		queryCtx context.Context,
		statement string,
		arguments ...any,
	) postgresIdentityRow {
		return connection.QueryRowContext(queryCtx, statement, arguments...)
	}
	if err := configurePostgresControlSessionApplicationName(
		ctx,
		name,
		false,
		queryRow,
	); err != nil {
		return nil, errors.Join(
			schema56PostgresControlPlaneFailure("configure", name),
			session.Close(),
		)
	}
	identity, err := readPostgresControlSessionIdentity(ctx, name, queryRow)
	if err != nil {
		return nil, errors.Join(
			schema56PostgresControlPlaneFailure("identify", name),
			session.Close(),
		)
	}
	if identity.DatabaseName != config.Database {
		return nil, errors.Join(
			ErrSchema56PostgresControlPlane,
			session.Close(),
		)
	}
	session.identity = identity
	if err := connection.QueryRowContext(
		ctx,
		schema56PostgresControlSessionAttestationSQL,
		targetDatabaseName,
	).Scan(
		&session.attestation.SessionUser,
		&session.attestation.CurrentUser,
		&session.attestation.DatabaseAllowsConnections,
		&session.attestation.DatabaseIsTemplate,
		&session.attestation.CurrentDatabaseOwner,
		&session.attestation.IsCurrentDatabaseOwner,
		&session.attestation.CanConnectCurrentDatabase,
		&session.attestation.TargetDatabaseOID,
		&session.attestation.TargetDatabaseName,
		&session.attestation.TargetAllowsConnections,
		&session.attestation.TargetIsTemplate,
		&session.attestation.TargetDatabaseOwner,
		&session.attestation.IsTargetDatabaseOwner,
		&session.attestation.CanConnectTargetDatabase,
		&session.attestation.CanCreateInTargetDatabase,
		&session.attestation.CanCreateTemporaryInTarget,
		&session.attestation.InRecovery,
		&session.attestation.TransactionReadOnly,
		&session.attestation.DefaultTransactionIsolation,
		&session.attestation.TransactionIsolation,
		&session.attestation.MaxParallelWorkersPerGather,
		&session.attestation.SynchronousCommit,
		&session.attestation.ServerVersionNumber,
	); err != nil {
		return nil, errors.Join(
			schema56PostgresControlPlaneFailure("attest", name),
			session.Close(),
		)
	}
	if err := validateSchema56OwnedPostgresControlSession(
		session,
		config,
		postgresControlSessionIdentity{
			DatabaseOID:  uint32(session.attestation.TargetDatabaseOID),
			DatabaseName: session.attestation.TargetDatabaseName,
		},
	); err != nil {
		return nil, errors.Join(err, session.Close())
	}
	return session, nil
}

// identitySnapshot is a live pre-mutation attestation, not a cached accessor.
// It holds the plane read lock so Close cannot race the three owned queries,
// then rebuilds the five-session set from the cached externally-owned pair and
// freshly observed C1/C2/K identities. A future stopped-state executor needs a
// distinct attestation because target datallowconn is expected to be false
// after its durable fence.
func (plane *schema56PostgresControlPlane) identitySnapshot(
	ctx context.Context,
) (postgresControlSessionSet, error) {
	if plane == nil || ctx == nil || ctx.Err() != nil {
		if ctx != nil && ctx.Err() != nil {
			return postgresControlSessionSet{}, ctx.Err()
		}
		return postgresControlSessionSet{}, ErrSchema56PostgresControlPlane
	}
	plane.mu.RLock()
	defer plane.mu.RUnlock()
	if plane.closed {
		return postgresControlSessionSet{}, ErrSchema56PostgresControlPlane
	}
	outer, outerExists := plane.identities.identity(
		postgresControlSessionOuterOperationLock,
	)
	migrationDriver, migrationExists := plane.identities.identity(
		postgresControlSessionMigrationDriver,
	)
	if !outerExists || !migrationExists {
		return postgresControlSessionSet{}, ErrSchema56PostgresControlPlane
	}
	protectedCapabilities, err := plane.protectedCapabilitiesForContext(ctx)
	if err != nil {
		return postgresControlSessionSet{}, err
	}
	live := make([]postgresControlSessionIdentity, 0, 5)
	for _, expected := range []postgresControlSessionIdentity{outer, migrationDriver} {
		capability, exists := protectedCapabilities.capability(expected.Name)
		if !exists {
			return postgresControlSessionSet{},
				schema56PostgresControlPlaneFailure("reattest", expected.Name)
		}
		attestation, err := capability.freshAttestation(ctx)
		if err != nil || attestation.Identity != expected {
			return postgresControlSessionSet{},
				schema56PostgresControlPlaneFailure("reattest", expected.Name)
		}
		live = append(live, attestation.Identity)
	}
	for _, session := range plane.sessions {
		identity, attestation, err := session.reattest(ctx)
		if err != nil || identity != session.identity ||
			attestation != session.attestation {
			return postgresControlSessionSet{},
				schema56PostgresControlPlaneFailure("reattest", session.identity.Name)
		}
		verification := &schema56OwnedPostgresControlSession{
			name:               identity.Name,
			targetDatabaseName: plane.target.DatabaseName,
			identity:           identity,
			attestation:        attestation,
		}
		config := &pgx.ConnConfig{}
		config.User = plane.expectedMigrationRole
		config.Database = identity.DatabaseName
		if err := validateSchema56OwnedPostgresControlSession(
			verification,
			config,
			plane.target,
		); err != nil {
			return postgresControlSessionSet{}, err
		}
		live = append(live, identity)
	}
	snapshot, err := newPostgresControlSessionSet(live...)
	if err != nil {
		return postgresControlSessionSet{}, err
	}
	if err := validateSchema56PostgresControlPlaneIdentities(
		snapshot,
		plane.target,
		plane.controlDatabase,
		plane.expectedMigrationRole,
	); err != nil {
		return postgresControlSessionSet{}, err
	}
	return snapshot, nil
}

// targetFencedIdentitySnapshot reattests the same five physical sessions after
// the connection-fence receipt has durably changed the target database to
// ALLOW_CONNECTIONS false. It accepts exactly that one attestation transition:
// the target flag is false everywhere, and DatabaseAllowsConnections is false
// on C1/C2 because their current database is the target. Every identity and all
// other cached construction-time facts must remain byte-for-byte equal.
func (plane *schema56PostgresControlPlane) targetFencedIdentitySnapshot(
	ctx context.Context,
	receipt schema56DatabaseConnectionFenceReceipt,
) (postgresControlSessionSet, error) {
	if plane == nil || ctx == nil || ctx.Err() != nil ||
		schema56DatabaseConnectionFenceValidateReceipt(receipt) != nil {
		if ctx != nil && ctx.Err() != nil {
			return postgresControlSessionSet{}, ctx.Err()
		}
		return postgresControlSessionSet{}, ErrSchema56PostgresControlPlane
	}
	outcome, err := receipt.outcome()
	if err != nil || outcome != schema56DatabaseConnectionFenceKnownCommitted {
		return postgresControlSessionSet{}, ErrSchema56PostgresControlPlane
	}

	plane.mu.RLock()
	defer plane.mu.RUnlock()
	if plane.closed || receipt.targetDatabaseOID != plane.target.DatabaseOID ||
		receipt.targetDatabaseName != plane.target.DatabaseName ||
		receipt.clusterSystemIdentifier != plane.target.ClusterSystemIdentifier {
		return postgresControlSessionSet{}, ErrSchema56PostgresControlPlane
	}
	outer, outerExists := plane.identities.identity(
		postgresControlSessionOuterOperationLock,
	)
	migrationDriver, migrationExists := plane.identities.identity(
		postgresControlSessionMigrationDriver,
	)
	if !outerExists || !migrationExists {
		return postgresControlSessionSet{}, ErrSchema56PostgresControlPlane
	}
	protectedCapabilities, err := plane.protectedCapabilitiesForContext(ctx)
	if err != nil {
		return postgresControlSessionSet{}, err
	}
	live := make([]postgresControlSessionIdentity, 0, 5)
	for _, expected := range []postgresControlSessionIdentity{outer, migrationDriver} {
		capability, exists := protectedCapabilities.capability(expected.Name)
		if !exists {
			return postgresControlSessionSet{},
				schema56PostgresControlPlaneFailure("reattest target-fenced", expected.Name)
		}
		attestation, attestErr := capability.freshAttestation(ctx)
		if attestErr != nil || attestation.Identity != expected {
			return postgresControlSessionSet{},
				schema56PostgresControlPlaneFailure("reattest target-fenced", expected.Name)
		}
		live = append(live, attestation.Identity)
	}
	expectedOwned := map[postgresControlSessionName]postgresControlSessionIdentity{
		postgresControlSessionPreflightControlA: receipt.preflightControlA,
		postgresControlSessionPreflightControlB: receipt.preflightControlB,
		postgresControlSessionClusterControl:    receipt.clusterControlIdentity,
	}
	for _, session := range plane.sessions {
		if session == nil {
			return postgresControlSessionSet{}, ErrSchema56PostgresControlPlane
		}
		identity, attestation, attestErr := session.reattest(ctx)
		expectedIdentity, exists := expectedOwned[session.identity.Name]
		expectedAttestation := session.attestation
		expectedAttestation.TargetAllowsConnections = false
		if session.identity.DatabaseOID == plane.target.DatabaseOID {
			expectedAttestation.DatabaseAllowsConnections = false
		}
		if attestErr != nil || !exists || identity != session.identity ||
			identity != expectedIdentity || attestation != expectedAttestation {
			return postgresControlSessionSet{},
				schema56PostgresControlPlaneFailure("reattest target-fenced", session.identity.Name)
		}
		live = append(live, identity)
	}
	snapshot, err := newPostgresControlSessionSet(live...)
	if err != nil {
		return postgresControlSessionSet{}, err
	}
	if err := validateSchema56PostgresControlPlaneIdentities(
		snapshot,
		plane.target,
		plane.controlDatabase,
		plane.expectedMigrationRole,
	); err != nil {
		return postgresControlSessionSet{}, err
	}
	return snapshot, nil
}

// protectedCapabilitiesForContext binds every phase operation to the two
// capabilities carried by that operation's current context. The set retained
// at construction is only a test/legacy base fallback and is never reused when
// it belongs to a revocable phase lease. This prevents a Prepare capability
// from being prolonged across the dirty and clean marker callbacks while still
// requiring every fresh phase to name the exact original physical sessions.
func (plane *schema56PostgresControlPlane) protectedCapabilitiesForContext(
	ctx context.Context,
) (schema56ProtectedPostgresControlSessionCapabilitySet, error) {
	if plane == nil || ctx == nil || ctx.Err() != nil {
		return schema56ProtectedPostgresControlSessionCapabilitySet{},
			ErrSchema56PostgresControlPlane
	}
	current, currentErr :=
		schema56ProtectedPostgresControlSessionCapabilitiesFromContext(ctx)
	if currentErr == nil {
		if plane.validateProtectedCapabilitiesIdentity(current) != nil {
			return schema56ProtectedPostgresControlSessionCapabilitySet{},
				ErrSchema56PostgresControlPlane
		}
		return current, nil
	}
	for _, capability := range plane.protectedCapabilities.capabilities {
		if capability != nil && capability.phaseLease != nil {
			return schema56ProtectedPostgresControlSessionCapabilitySet{},
				ErrSchema56PostgresControlPlane
		}
	}
	if plane.validateProtectedCapabilitiesIdentity(plane.protectedCapabilities) != nil {
		return schema56ProtectedPostgresControlSessionCapabilitySet{},
			ErrSchema56PostgresControlPlane
	}
	return plane.protectedCapabilities, nil
}

func (plane *schema56PostgresControlPlane) validateProtectedCapabilitiesIdentity(
	capabilities schema56ProtectedPostgresControlSessionCapabilitySet,
) error {
	if plane == nil || len(capabilities.capabilities) != 2 {
		return ErrSchema56PostgresControlPlane
	}
	for _, name := range []postgresControlSessionName{
		postgresControlSessionOuterOperationLock,
		postgresControlSessionMigrationDriver,
	} {
		expected, identityExists := plane.identities.identity(name)
		capability, capabilityExists := capabilities.capability(name)
		if !identityExists || !capabilityExists || capability == nil ||
			capability.name != name || capability.expectedIdentity != expected {
			return ErrSchema56PostgresControlPlane
		}
	}
	return nil
}

func (session *schema56OwnedPostgresControlSession) reattest(
	ctx context.Context,
) (
	postgresControlSessionIdentity,
	schema56PostgresControlSessionAttestation,
	error,
) {
	if session == nil {
		return postgresControlSessionIdentity{},
			schema56PostgresControlSessionAttestation{},
			ErrSchema56PostgresControlPlane
	}
	session.operationMu.Lock()
	defer session.operationMu.Unlock()
	return session.reattestLocked(ctx)
}

func (session *schema56OwnedPostgresControlSession) reattestLocked(
	ctx context.Context,
) (
	postgresControlSessionIdentity,
	schema56PostgresControlSessionAttestation,
	error,
) {
	if session == nil || ctx == nil || ctx.Err() != nil {
		if ctx != nil && ctx.Err() != nil {
			return postgresControlSessionIdentity{},
				schema56PostgresControlSessionAttestation{}, ctx.Err()
		}
		return postgresControlSessionIdentity{},
			schema56PostgresControlSessionAttestation{},
			ErrSchema56PostgresControlPlane
	}
	if session.reattestFn != nil {
		return session.reattestFn(ctx)
	}
	if session.connection == nil {
		return postgresControlSessionIdentity{},
			schema56PostgresControlSessionAttestation{},
			ErrSchema56PostgresControlPlane
	}
	queryRow := func(
		queryCtx context.Context,
		statement string,
		arguments ...any,
	) postgresIdentityRow {
		return session.connection.QueryRowContext(
			queryCtx,
			statement,
			arguments...,
		)
	}
	identity, err := readPostgresControlSessionIdentity(
		ctx,
		session.identity.Name,
		queryRow,
	)
	if err != nil {
		return postgresControlSessionIdentity{},
			schema56PostgresControlSessionAttestation{}, err
	}
	var attestation schema56PostgresControlSessionAttestation
	if err := session.connection.QueryRowContext(
		ctx,
		schema56PostgresControlSessionAttestationSQL,
		session.targetDatabaseName,
	).Scan(
		&attestation.SessionUser,
		&attestation.CurrentUser,
		&attestation.DatabaseAllowsConnections,
		&attestation.DatabaseIsTemplate,
		&attestation.CurrentDatabaseOwner,
		&attestation.IsCurrentDatabaseOwner,
		&attestation.CanConnectCurrentDatabase,
		&attestation.TargetDatabaseOID,
		&attestation.TargetDatabaseName,
		&attestation.TargetAllowsConnections,
		&attestation.TargetIsTemplate,
		&attestation.TargetDatabaseOwner,
		&attestation.IsTargetDatabaseOwner,
		&attestation.CanConnectTargetDatabase,
		&attestation.CanCreateInTargetDatabase,
		&attestation.CanCreateTemporaryInTarget,
		&attestation.InRecovery,
		&attestation.TransactionReadOnly,
		&attestation.DefaultTransactionIsolation,
		&attestation.TransactionIsolation,
		&attestation.MaxParallelWorkersPerGather,
		&attestation.SynchronousCommit,
		&attestation.ServerVersionNumber,
	); err != nil {
		return postgresControlSessionIdentity{},
			schema56PostgresControlSessionAttestation{}, err
	}
	return identity, attestation, nil
}

func (plane *schema56PostgresControlPlane) Close() error {
	if plane == nil {
		return nil
	}
	plane.closeOnce.Do(func() {
		plane.mu.Lock()
		plane.closed = true
		plane.mu.Unlock()
		var failures []error
		for index := len(plane.sessions) - 1; index >= 0; index-- {
			if plane.sessions[index] == nil {
				continue
			}
			if err := plane.sessions[index].Close(); err != nil {
				failures = append(failures, err)
			}
		}
		plane.closeErr = errors.Join(failures...)
	})
	return plane.closeErr
}

func (session *schema56OwnedPostgresControlSession) Close() error {
	if session == nil {
		return nil
	}
	session.closeOnce.Do(func() {
		if session.closeFn != nil {
			if err := session.closeFn(); err != nil {
				session.closeErr = schema56PostgresControlPlaneFailure(
					"close injected owner",
					session.name,
				)
			}
			return
		}
		var failures []error
		if session.connection != nil {
			if err := session.connection.Close(); err != nil {
				failures = append(failures,
					schema56PostgresControlPlaneFailure(
						"release reserved connection",
						session.name,
					),
				)
			}
		}
		if session.pool != nil {
			if err := session.pool.Close(); err != nil {
				failures = append(failures,
					schema56PostgresControlPlaneFailure(
						"close owned pool",
						session.name,
					),
				)
			}
		}
		session.closeErr = errors.Join(failures...)
	})
	return session.closeErr
}

var _ error = (*schema56PostgresControlPlaneOperationError)(nil)
