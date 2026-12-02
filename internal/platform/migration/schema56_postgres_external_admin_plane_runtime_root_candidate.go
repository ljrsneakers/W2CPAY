package migration

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

var errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane runtime root candidate refused",
)

const (
	schema56PostgresExternalAdminPlaneRuntimeConsumerLogin   = "w2cpay_schema56_authorization_consumer_login"
	schema56PostgresExternalAdminPlaneRuntimeApplicationName = "w2cpay/schema56-external-authorization-consumer-candidate"
	schema56PostgresExternalAdminPlaneRuntimeAttestationSQL  = `
SELECT
    current_setting('server_version_num')::integer >= 160000
    AND current_setting('server_version_num')::integer < 170000
    AND session_user = 'w2cpay_schema56_authorization_consumer_login'
    AND current_user = session_user
    AND current_database() = $1::name
    AND current_setting('application_name') =
        'w2cpay/schema56-external-authorization-consumer-candidate'
    AND current_setting('transaction_read_only') = 'off'
    AND NOT pg_catalog.pg_is_in_recovery()
    AND EXISTS (
        SELECT 1
        FROM pg_catalog.pg_stat_ssl AS ssl_state
        WHERE ssl_state.pid = pg_catalog.pg_backend_pid()
          AND ssl_state.ssl
    )
    AND pg_catalog.to_regclass('public.schema_migrations') IS NULL
    AND pg_catalog.to_regnamespace('w2cpay_schema56_control') IS NOT NULL
    AND pg_catalog.to_regclass(
        'w2cpay_schema56_control.process_death_authorizations_v1'
    ) IS NOT NULL
    AND pg_catalog.to_regprocedure(
        'w2cpay_schema56_control.consume_process_death_authorization_v1(bytea,bytea,bigint,bytea)'
    ) IS NOT NULL
    AND (
        SELECT count(*)
        FROM pg_catalog.pg_auth_members AS membership
        JOIN pg_catalog.pg_roles AS granted
          ON granted.oid = membership.roleid
        JOIN pg_catalog.pg_roles AS member
          ON member.oid = membership.member
        WHERE granted.rolname = 'w2cpay_schema56_authorization_consumer'
          AND member.rolname =
              'w2cpay_schema56_authorization_consumer_login'
          AND NOT membership.admin_option
          AND membership.inherit_option
          AND NOT membership.set_option
    ) = 1
    AND NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_auth_members AS membership
        JOIN pg_catalog.pg_roles AS granted
          ON granted.oid = membership.roleid
        JOIN pg_catalog.pg_roles AS member
          ON member.oid = membership.member
        WHERE (
            granted.rolname LIKE 'w2cpay_schema56_%'
            OR member.rolname LIKE 'w2cpay_schema56_%'
        )
          AND (granted.rolname, member.rolname) <>
              ('w2cpay_schema56_authorization_consumer',
               'w2cpay_schema56_authorization_consumer_login')
          AND member.rolname =
              'w2cpay_schema56_authorization_consumer_login'
    )
    AND NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_shdepend AS dependency
        JOIN pg_catalog.pg_roles AS role_state
          ON role_state.oid = dependency.refobjid
        WHERE dependency.refclassid = 'pg_catalog.pg_authid'::regclass
          AND role_state.rolname =
              'w2cpay_schema56_authorization_consumer_login'
          AND dependency.deptype IN ('a', 'o')
    )`
)

// The environment/deployment layer may map secret names to these paths, but
// this package-private candidate accepts only explicit files. It cannot read an
// environment variable, register a CLI, or select a migration target.
type schema56PostgresExternalAdminPlaneRuntimeFilesCandidate struct {
	authorizationDatabaseURLFile string
	consumerPrincipalSHA256File  string
	externalAuthoritySHA256File  string
}

type schema56PostgresExternalAdminPlaneRuntimeConfigCandidate struct {
	authorizationConfig *pgx.ConnConfig
	consumerPrincipal   [sha256.Size]byte
	externalAuthority   [sha256.Size]byte
	databaseName        string
}

// A runtime-capable external root must expose a stable identity comparator.
// The digest is not authority by itself; it only prevents a PostgreSQL row or
// secret file from silently naming a different external root.
type schema56PostgresExternalAdminPlaneRuntimeAuthorityRootCandidate interface {
	schema56PostgresExternalAdminPlaneRoot
	externalAuthorityIdentitySHA256() [sha256.Size]byte
}

// schema56PostgresExternalAdminPlaneRuntimeRootCandidate is the sole value
// handed to the process-death candidate. Root operations delegate to exactly
// one immutable external authority, while authorization consumption delegates
// to one consumer-only PostgreSQL pool owned and closed by this value.
type schema56PostgresExternalAdminPlaneRuntimeRootCandidate struct {
	authority schema56PostgresExternalAdminPlaneRuntimeAuthorityRootCandidate
	store     *schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore
	database  *sql.DB
	mu        sync.Mutex
	condition *sync.Cond
	active    uint32
	closing   bool
	closed    atomic.Bool
}

var (
	_ schema56PostgresExternalAdminPlaneRoot                               = (*schema56PostgresExternalAdminPlaneRuntimeRootCandidate)(nil)
	_ schema56PostgresExternalAdminPlaneProcessDeathAuthorizationAuthority = (*schema56PostgresExternalAdminPlaneRuntimeRootCandidate)(nil)
)

func loadSchema56PostgresExternalAdminPlaneRuntimeConfigCandidate(
	files schema56PostgresExternalAdminPlaneRuntimeFilesCandidate,
	targetDatabaseDSN string,
) (schema56PostgresExternalAdminPlaneRuntimeConfigCandidate, error) {
	if runtime.GOOS == "windows" {
		// Windows ACL evaluation is not implemented for production secret files.
		return schema56PostgresExternalAdminPlaneRuntimeConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	authorizationURLBytes, err := schema56PostgresExternalAdminPlaneReadRuntimeSecretFile(
		files.authorizationDatabaseURLFile,
		4096,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneRuntimeConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(authorizationURLBytes)
	consumerBytes, err := schema56PostgresExternalAdminPlaneReadRuntimeSecretFile(
		files.consumerPrincipalSHA256File,
		66,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneRuntimeConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(consumerBytes)
	authorityBytes, err := schema56PostgresExternalAdminPlaneReadRuntimeSecretFile(
		files.externalAuthoritySHA256File,
		66,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneRuntimeConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(authorityBytes)

	authorizationURL := strings.TrimSuffix(string(authorizationURLBytes), "\n")
	authorizationURL = strings.TrimSuffix(authorizationURL, "\r")
	targetURL := strings.TrimSpace(targetDatabaseDSN)
	if authorizationURL == "" || targetURL == "" {
		return schema56PostgresExternalAdminPlaneRuntimeConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	authorizationIdentity, err := schema56PostgresExternalAdminPlaneParseRuntimeURL(
		authorizationURL,
		true,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneRuntimeConfigCandidate{}, err
	}
	targetIdentity, err := schema56PostgresExternalAdminPlaneParseRuntimeURL(
		targetURL,
		false,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneRuntimeConfigCandidate{}, err
	}
	if authorizationIdentity.endpoint == targetIdentity.endpoint ||
		authorizationIdentity.database == targetIdentity.database ||
		authorizationIdentity.username == targetIdentity.username ||
		subtle.ConstantTimeCompare(
			[]byte(authorizationIdentity.password),
			[]byte(targetIdentity.password),
		) == 1 {
		return schema56PostgresExternalAdminPlaneRuntimeConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	consumerPrincipal, err := schema56PostgresExternalAdminPlaneParseRuntimeDigest(
		consumerBytes,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneRuntimeConfigCandidate{}, err
	}
	externalAuthority, err := schema56PostgresExternalAdminPlaneParseRuntimeDigest(
		authorityBytes,
	)
	if err != nil || consumerPrincipal == externalAuthority {
		return schema56PostgresExternalAdminPlaneRuntimeConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	parsed, err := pgx.ParseConfig(authorizationURL)
	if err != nil {
		return schema56PostgresExternalAdminPlaneRuntimeConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	parsed.RuntimeParams = map[string]string{
		"application_name": schema56PostgresExternalAdminPlaneRuntimeApplicationName,
		"search_path":      "pg_catalog",
	}
	parsed.StatementCacheCapacity = 0
	parsed.DescriptionCacheCapacity = 0
	parsed.DefaultQueryExecMode = pgx.QueryExecModeExec
	if parsed.User != schema56PostgresExternalAdminPlaneRuntimeConsumerLogin ||
		parsed.Database != authorizationIdentity.database || parsed.ConnectTimeout != 5*time.Second {
		return schema56PostgresExternalAdminPlaneRuntimeConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	return schema56PostgresExternalAdminPlaneRuntimeConfigCandidate{
		authorizationConfig: parsed,
		consumerPrincipal:   consumerPrincipal,
		externalAuthority:   externalAuthority,
		databaseName:        authorizationIdentity.database,
	}, nil
}

type schema56PostgresExternalAdminPlaneRuntimeURLIdentity struct {
	endpoint string
	database string
	username string
	password string
}

func schema56PostgresExternalAdminPlaneParseRuntimeURL(
	raw string,
	authorization bool,
) (schema56PostgresExternalAdminPlaneRuntimeURLIdentity, error) {
	parsed, err := url.ParseRequestURI(raw)
	if err != nil || parsed == nil || parsed.Opaque != "" || parsed.Fragment != "" ||
		(parsed.Scheme != "postgres" && parsed.Scheme != "postgresql") ||
		parsed.User == nil || strings.TrimSpace(parsed.Hostname()) == "" ||
		parsed.Port() == "" {
		return schema56PostgresExternalAdminPlaneRuntimeURLIdentity{},
			errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	port, err := strconv.ParseUint(parsed.Port(), 10, 16)
	if err != nil || port == 0 {
		return schema56PostgresExternalAdminPlaneRuntimeURLIdentity{},
			errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	username := parsed.User.Username()
	password, passwordOK := parsed.User.Password()
	database, databaseErr := url.PathUnescape(strings.TrimPrefix(parsed.EscapedPath(), "/"))
	if !passwordOK || len(password) < 32 || len(password) > 128 ||
		strings.TrimSpace(username) == "" || databaseErr != nil ||
		strings.TrimSpace(database) == "" || strings.Contains(database, "/") {
		return schema56PostgresExternalAdminPlaneRuntimeURLIdentity{},
			errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	if authorization {
		query := parsed.Query()
		rootCertificate := query.Get("sslrootcert")
		if username != schema56PostgresExternalAdminPlaneRuntimeConsumerLogin ||
			len(query) != 4 || query.Get("sslmode") != "verify-full" ||
			query.Get("connect_timeout") != "5" ||
			query.Get("target_session_attrs") != "read-write" ||
			!filepath.IsAbs(rootCertificate) ||
			schema56PostgresExternalAdminPlaneValidateRuntimeSecretFile(rootCertificate, 1<<20) != nil {
			return schema56PostgresExternalAdminPlaneRuntimeURLIdentity{},
				errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
		}
		for key, values := range query {
			if len(values) != 1 || (key != "sslmode" && key != "sslrootcert" &&
				key != "connect_timeout" && key != "target_session_attrs") {
				return schema56PostgresExternalAdminPlaneRuntimeURLIdentity{},
					errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
			}
		}
	}
	return schema56PostgresExternalAdminPlaneRuntimeURLIdentity{
		endpoint: net.JoinHostPort(strings.ToLower(parsed.Hostname()), parsed.Port()),
		database: database,
		username: username,
		password: password,
	}, nil
}

func schema56PostgresExternalAdminPlaneReadRuntimeSecretFile(
	path string,
	maximum int64,
) ([]byte, error) {
	if schema56PostgresExternalAdminPlaneValidateRuntimeSecretFile(path, maximum) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil || len(data) == 0 || int64(len(data)) > maximum ||
		strings.ContainsRune(string(data), '\x00') ||
		strings.Count(string(data), "\n") > 1 ||
		(strings.Contains(string(data), "\n") && !strings.HasSuffix(string(data), "\n")) {
		schema56PostgresExternalAdminPlaneWipeBytes(data)
		return nil, errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	return data, nil
}

func schema56PostgresExternalAdminPlaneValidateRuntimeSecretFile(
	path string,
	maximum int64,
) error {
	if runtime.GOOS == "windows" || maximum <= 0 || !filepath.IsAbs(path) {
		return errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	state, err := os.Lstat(filepath.Clean(path))
	if err != nil || !state.Mode().IsRegular() || state.Mode()&os.ModeSymlink != 0 ||
		state.Size() <= 0 || state.Size() > maximum || state.Mode().Perm()&0o077 != 0 {
		return errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	return nil
}

func schema56PostgresExternalAdminPlaneParseRuntimeDigest(
	data []byte,
) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	trimmed := data
	if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\n' {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\r' {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if len(trimmed) != sha256.Size*2 || string(trimmed) != strings.ToLower(string(trimmed)) {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	if _, err := hex.Decode(digest[:], trimmed); err != nil || digest == ([sha256.Size]byte{}) {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	return digest, nil
}

func schema56PostgresExternalAdminPlaneWipeBytes(data []byte) {
	for index := range data {
		data[index] = 0
	}
}

func newSchema56PostgresExternalAdminPlaneRuntimeRootCandidate(
	ctx context.Context,
	files schema56PostgresExternalAdminPlaneRuntimeFilesCandidate,
	targetDatabaseDSN string,
	authority schema56PostgresExternalAdminPlaneRuntimeAuthorityRootCandidate,
) (*schema56PostgresExternalAdminPlaneRuntimeRootCandidate, error) {
	if ctx == nil || ctx.Err() != nil || schema56PostgresExternalAdminPlaneNilInterface(authority) {
		return nil, errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	if _, splitAuthorization := any(authority).(schema56PostgresExternalAdminPlaneProcessDeathAuthorizationAuthority); splitAuthorization {
		return nil, errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	config, err := loadSchema56PostgresExternalAdminPlaneRuntimeConfigCandidate(
		files,
		targetDatabaseDSN,
	)
	authorityIdentity := authority.externalAuthorityIdentitySHA256()
	if err != nil || subtle.ConstantTimeCompare(
		config.externalAuthority[:],
		authorityIdentity[:],
	) != 1 {
		return nil, errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	database := stdlib.OpenDB(*config.authorizationConfig.Copy())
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
	pingContext, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := database.PingContext(pingContext); err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	var attested bool
	if err := database.QueryRowContext(
		pingContext,
		schema56PostgresExternalAdminPlaneRuntimeAttestationSQL,
		config.databaseName,
	).Scan(&attested); err != nil || !attested {
		return nil, errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	store, err := newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore(
		database,
		config.consumerPrincipal,
		config.externalAuthority,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	root := &schema56PostgresExternalAdminPlaneRuntimeRootCandidate{
		authority: authority,
		store:     store,
		database:  database,
	}
	root.condition = sync.NewCond(&root.mu)
	closeOnError = false
	return root, nil
}

func (root *schema56PostgresExternalAdminPlaneRuntimeRootCandidate) Close() error {
	if root == nil || root.database == nil || root.condition == nil {
		return errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	root.mu.Lock()
	defer root.mu.Unlock()
	for root.closing && !root.closed.Load() {
		root.condition.Wait()
	}
	if root.closed.Load() {
		return nil
	}
	root.closing = true
	for root.active != 0 {
		root.condition.Wait()
	}
	err := root.database.Close()
	root.closed.Store(true)
	root.condition.Broadcast()
	return err
}

func (root *schema56PostgresExternalAdminPlaneRuntimeRootCandidate) beginOperation() error {
	if root == nil || root.condition == nil {
		return errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	root.mu.Lock()
	defer root.mu.Unlock()
	if root.closing || root.closed.Load() || root.database == nil || root.store == nil ||
		root.store.database != root.database ||
		schema56PostgresExternalAdminPlaneNilInterface(root.authority) {
		return errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	root.active++
	return nil
}

func (root *schema56PostgresExternalAdminPlaneRuntimeRootCandidate) endOperation() {
	root.mu.Lock()
	root.active--
	if root.active == 0 {
		root.condition.Broadcast()
	}
	root.mu.Unlock()
}

func (root *schema56PostgresExternalAdminPlaneRuntimeRootCandidate) withExclusiveChangeLease(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
) error {
	if root.beginOperation() != nil {
		return errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	defer root.endOperation()
	return root.authority.withExclusiveChangeLease(ctx, selector, callback)
}

func (root *schema56PostgresExternalAdminPlaneRuntimeRootCandidate) fenceExactCredentialSet(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	if root.beginOperation() != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	defer root.endOperation()
	return root.authority.fenceExactCredentialSet(ctx, selector, evidence)
}

func (root *schema56PostgresExternalAdminPlaneRuntimeRootCandidate) closeExactHostAdmission(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	if root.beginOperation() != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	defer root.endOperation()
	return root.authority.closeExactHostAdmission(ctx, selector, evidence, credential)
}

func (root *schema56PostgresExternalAdminPlaneRuntimeRootCandidate) attestExactRolePasswordsNull(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	roleACL schema56PostgresRoleACLFenceReceipt,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	if root.beginOperation() != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	defer root.endOperation()
	return root.authority.attestExactRolePasswordsNull(ctx, selector, evidence, roleACL)
}

func (root *schema56PostgresExternalAdminPlaneRuntimeRootCandidate) pinnedAdminSessionIdentityCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (postgresControlSessionIdentity, error) {
	if root.beginOperation() != nil {
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	defer root.endOperation()
	authority, ok := root.authority.(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPinnedAdminAttestorCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(authority) {
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	return authority.pinnedAdminSessionIdentityCandidate(ctx, selector, evidence)
}

func (root *schema56PostgresExternalAdminPlaneRuntimeRootCandidate) terminateExactControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	if root.beginOperation() != nil {
		return errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	defer root.endOperation()
	authority, ok := root.authority.(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionTerminatorCandidate)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(authority) {
		return errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	return authority.terminateExactControlSessionsCandidate(ctx, selector, evidence, sessions)
}

func (root *schema56PostgresExternalAdminPlaneRuntimeRootCandidate) attestRolePasswordsNullCandidate(
	ctx context.Context,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	if root.beginOperation() != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	defer root.endOperation()
	authority, ok := root.authority.(interface {
		attestRolePasswordsNullCandidate(
			context.Context,
			schema56PostgresExternalAdminPlaneLeaseEvidence,
			schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
		) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error)
	})
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(authority) {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	return authority.attestRolePasswordsNullCandidate(ctx, evidence, request)
}

func (root *schema56PostgresExternalAdminPlaneRuntimeRootCandidate) withExclusiveCrashRecoveryOwner(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	stoppedReceiptSHA256 [sha256.Size]byte,
	callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
) error {
	if root.beginOperation() != nil {
		return errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	defer root.endOperation()
	return root.authority.withExclusiveCrashRecoveryOwner(
		ctx,
		selector,
		stoppedReceiptSHA256,
		callback,
	)
}

func (root *schema56PostgresExternalAdminPlaneRuntimeRootCandidate) terminateExactCrashControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	if root.beginOperation() != nil {
		return errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	defer root.endOperation()
	terminator, ok := root.authority.(schema56PostgresAdminPlaneProcessDeathControlSessionTerminator)
	if !ok || schema56PostgresExternalAdminPlaneNilInterface(terminator) {
		return errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	return terminator.terminateExactCrashControlSessionsCandidate(
		ctx, selector, evidence, append([]postgresControlSessionIdentity(nil), sessions...),
	)
}

func (root *schema56PostgresExternalAdminPlaneRuntimeRootCandidate) withAuthorizedProcessDeathObservation(
	ctx context.Context,
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	callback func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error,
) error {
	if root.beginOperation() != nil {
		return errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
	}
	defer root.endOperation()
	return root.store.withAuthorizedProcessDeathObservation(ctx, request, callback)
}

func (root *schema56PostgresExternalAdminPlaneRuntimeRootCandidate) String() string {
	return fmt.Sprintf("schema56-external-runtime-root(open=%t)", root != nil && !root.closed.Load())
}
