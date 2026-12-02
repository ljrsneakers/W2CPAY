package migration

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

var errSchema56PostgresExternalAdminPlaneProtocolControllerDatabaseCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane controller database candidate refused",
)

const schema56PostgresExternalAdminPlaneProtocolControllerDatabaseAttestationSQLCandidate = `
SELECT
    current_setting('server_version_num')::integer >= 160000
    AND current_setting('server_version_num')::integer < 170000
    AND session_user = 'w2cpay_schema56_controller_runtime_login'
    AND current_user = session_user
    AND current_database() = $1::name
    AND current_setting('application_name') =
        'w2cpay/schema56-controller-runtime-candidate'
    AND current_setting('search_path') = 'pg_catalog'
    AND current_setting('transaction_read_only') = 'off'
	AND current_setting('statement_timeout') = '30s'
	AND current_setting('lock_timeout') = '5s'
	AND current_setting('idle_in_transaction_session_timeout') = '20s'
    AND current_setting('max_prepared_transactions')::integer = 0
    AND NOT pg_catalog.pg_is_in_recovery()
    AND EXISTS (
        SELECT 1
        FROM pg_catalog.pg_stat_ssl AS ssl_state
        WHERE ssl_state.pid = pg_catalog.pg_backend_pid()
          AND ssl_state.ssl
          AND ssl_state.version = 'TLSv1.3'
    )
    AND pg_catalog.to_regclass('public.schema_migrations') IS NULL
    AND pg_catalog.to_regnamespace('w2cpay_schema56_control') IS NULL
    AND pg_catalog.to_regnamespace('w2cpay_schema56_controller') IS NOT NULL
    AND (
		SELECT count(*) = 4
        FROM pg_catalog.pg_class AS relation
        JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = relation.relnamespace
        WHERE namespace.nspname = 'w2cpay_schema56_controller'
          AND relation.relkind = 'r'
          AND relation.relname IN (
              'operation_journal_v1', 'session_authority_v1',
              'session_ledger_v1', 'host_authority_v1'
          )
    )
    AND (
        SELECT count(*) = 1
          AND pg_catalog.bool_and(role_state.rolcanlogin)
          AND pg_catalog.bool_and(role_state.rolinherit)
          AND pg_catalog.bool_and(NOT role_state.rolsuper)
          AND pg_catalog.bool_and(NOT role_state.rolcreatedb)
          AND pg_catalog.bool_and(NOT role_state.rolcreaterole)
          AND pg_catalog.bool_and(NOT role_state.rolreplication)
          AND pg_catalog.bool_and(NOT role_state.rolbypassrls)
		  AND pg_catalog.bool_and(role_state.rolconnlimit = 1)
        FROM pg_catalog.pg_roles AS role_state
        WHERE role_state.rolname = 'w2cpay_schema56_controller_runtime_login'
    )
    AND (
        SELECT count(*) = 1
          AND pg_catalog.bool_and(NOT role_state.rolcanlogin)
          AND pg_catalog.bool_and(NOT role_state.rolinherit)
          AND pg_catalog.bool_and(NOT role_state.rolsuper)
          AND pg_catalog.bool_and(NOT role_state.rolcreatedb)
          AND pg_catalog.bool_and(NOT role_state.rolcreaterole)
          AND pg_catalog.bool_and(NOT role_state.rolreplication)
          AND pg_catalog.bool_and(NOT role_state.rolbypassrls)
        FROM pg_catalog.pg_roles AS role_state
        WHERE role_state.rolname = 'w2cpay_schema56_controller_runtime'
    )
    AND (
        SELECT count(*)
        FROM pg_catalog.pg_auth_members AS membership
        JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid
        JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member
        WHERE member.rolname = 'w2cpay_schema56_controller_runtime_login'
          AND granted.rolname = 'w2cpay_schema56_controller_runtime'
          AND NOT membership.admin_option
          AND membership.inherit_option
          AND NOT membership.set_option
    ) = 1
    AND NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS membership
        JOIN pg_catalog.pg_roles AS granted ON granted.oid = membership.roleid
        JOIN pg_catalog.pg_roles AS member ON member.oid = membership.member
        WHERE member.rolname = 'w2cpay_schema56_controller_runtime_login'
          AND granted.rolname <> 'w2cpay_schema56_controller_runtime'
    )
    AND NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_shdepend AS dependency
        JOIN pg_catalog.pg_roles AS role_state ON role_state.oid = dependency.refobjid
        WHERE dependency.refclassid = 'pg_catalog.pg_authid'::regclass
          AND role_state.rolname = 'w2cpay_schema56_controller_runtime_login'
          AND dependency.deptype IN ('a', 'o')
    )
    AND pg_catalog.has_database_privilege(session_user, current_database(), 'CONNECT')
    AND NOT pg_catalog.has_database_privilege(session_user, current_database(), 'CREATE')
    AND NOT pg_catalog.has_database_privilege(session_user, current_database(), 'TEMPORARY')
    AND pg_catalog.has_schema_privilege(session_user, 'w2cpay_schema56_controller', 'USAGE')
    AND NOT pg_catalog.has_schema_privilege(session_user, 'w2cpay_schema56_controller', 'CREATE')
    AND NOT pg_catalog.has_table_privilege(session_user, 'w2cpay_schema56_controller.operation_journal_v1', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    AND NOT pg_catalog.has_table_privilege(session_user, 'w2cpay_schema56_controller.session_authority_v1', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    AND NOT pg_catalog.has_table_privilege(session_user, 'w2cpay_schema56_controller.session_ledger_v1', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    AND NOT pg_catalog.has_table_privilege(session_user, 'w2cpay_schema56_controller.host_authority_v1', 'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER')
    AND NOT EXISTS (
        SELECT 1
        FROM (VALUES
            ('w2cpay_schema56_controller.claim_operation_v1(bytea,text,bytea,bytea,bytea,bigint)'),
            ('w2cpay_schema56_controller.commit_operation_v1(bytea,text,bytea,bytea,bigint,bytea,bytea)'),
            ('w2cpay_schema56_controller.resolve_operation_v1(bytea,text,bytea,bytea)'),
            ('w2cpay_schema56_controller.open_change_session_v1(bytea,bytea,bytea,bytea,bytea,bytea,bytea,bigint)'),
            ('w2cpay_schema56_controller.record_credential_fence_v1(bytea,bytea,bytea,bytea,bytea,bytea,bytea,bigint)'),
            ('w2cpay_schema56_controller.record_admission_close_v1(bytea,bytea,bytea,bytea,bytea,bytea,bytea,bytea,bigint)'),
            ('w2cpay_schema56_controller.release_change_session_v1(bytea,bytea,bytea,bigint)'),
            ('w2cpay_schema56_controller.reserve_crash_session_v1(bytea,bytea,bytea,bytea,bytea,bytea,bytea,bigint)'),
            ('w2cpay_schema56_controller.bind_crash_evidence_v1(bytea,bytea,bytea,bytea,bytea,bytea,bigint,bytea,bytea,bigint)'),
			('w2cpay_schema56_controller.record_crash_control_termination_v1(bytea,bytea,bytea,bytea,bytea,bytea,bigint)'),
            ('w2cpay_schema56_controller.release_crash_session_v1(bytea,bytea,bytea,bigint)'),
            ('w2cpay_schema56_controller.inspect_active_session_v1(bytea)'),
            ('w2cpay_schema56_controller.resolve_session_v1(bytea,bytea)'),
            ('w2cpay_schema56_controller.host_acquire_change_v1(bytea,bytea,bytea,bigint,bytea,bytea,bigint)'),
            ('w2cpay_schema56_controller.host_record_credential_v1(bytea,bytea,bytea,bytea,bigint)'),
            ('w2cpay_schema56_controller.host_record_admission_v1(bytea,bytea,bytea,bytea,bytea,bigint)'),
            ('w2cpay_schema56_controller.host_release_change_v1(bytea,bytea,bytea,boolean,bigint)'),
            ('w2cpay_schema56_controller.host_lock_change_v1(bytea,bytea,bytea)'),
            ('w2cpay_schema56_controller.host_acquire_crash_v1(bytea,bytea,bytea,bigint,bytea,bytea,bytea,bigint)'),
            ('w2cpay_schema56_controller.host_release_crash_v1(bytea,bytea,bytea,bigint)'),
            ('w2cpay_schema56_controller.host_inspect_v1(bytea)')
        ) AS required(signature)
        WHERE pg_catalog.to_regprocedure(required.signature) IS NULL
           OR NOT pg_catalog.has_function_privilege(
               session_user,
               pg_catalog.to_regprocedure(required.signature),
               'EXECUTE'
           )
    )`

func schema56PostgresExternalAdminPlaneProtocolControllerDatabaseConfigValidCandidate(
	config *pgx.ConnConfig,
) bool {
	if config == nil || config.User != schema56PostgresExternalAdminPlaneProtocolControllerDatabaseLoginCandidate ||
		config.Host == "" || config.Port == 0 || config.Database == "" || config.Password == "" ||
		config.ConnectTimeout != 5*time.Second || len(config.Fallbacks) != 0 ||
		config.TLSConfig == nil || config.TLSConfig.InsecureSkipVerify ||
		config.TLSConfig.ServerName == "" || config.TLSConfig.RootCAs == nil ||
		config.TLSConfig.MinVersion != tls.VersionTLS13 ||
		config.TLSConfig.MaxVersion != tls.VersionTLS13 ||
		config.StatementCacheCapacity != 0 || config.DescriptionCacheCapacity != 0 ||
		config.DefaultQueryExecMode != pgx.QueryExecModeExec || len(config.RuntimeParams) != 2 {
		return false
	}
	return config.RuntimeParams["application_name"] ==
		schema56PostgresExternalAdminPlaneProtocolControllerDatabaseApplicationCandidate &&
		config.RuntimeParams["search_path"] == "pg_catalog"
}

// openSchema56PostgresExternalAdminPlaneProtocolControllerDatabaseCandidate
// owns the returned single-connection pool. It refuses before returning unless
// the live PG16/TLS/role/ACL surface is the exact controller database surface.
// The caller must close the returned database.
func openSchema56PostgresExternalAdminPlaneProtocolControllerDatabaseCandidate(
	ctx context.Context,
	config *pgx.ConnConfig,
) (*sql.DB, error) {
	if ctx == nil || ctx.Err() != nil ||
		!schema56PostgresExternalAdminPlaneProtocolControllerDatabaseConfigValidCandidate(config) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerDatabaseCandidate
	}
	database := stdlib.OpenDB(*config.Copy())
	database.SetMaxOpenConns(1)
	database.SetMaxIdleConns(1)
	database.SetConnMaxLifetime(5 * time.Minute)
	database.SetConnMaxIdleTime(time.Minute)
	closeOnError := true
	defer func() {
		if closeOnError {
			_ = database.Close()
		}
	}()
	attestationContext, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := database.PingContext(attestationContext); err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerDatabaseCandidate
	}
	var attested bool
	if err := database.QueryRowContext(
		attestationContext,
		schema56PostgresExternalAdminPlaneProtocolControllerDatabaseAttestationSQLCandidate,
		config.Database,
	).Scan(&attested); err != nil || !attested {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerDatabaseCandidate
	}
	closeOnError = false
	return database, nil
}
