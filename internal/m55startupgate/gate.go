package m55startupgate

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgconn/ctxwatch"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	resetTimeout   = 2 * time.Second
	startupTimeout = 30 * time.Second
	factsSQL       = `WITH identity AS MATERIALIZED (SELECT * FROM infra.read_paid_reconciliation_runtime_identity_v2()),
control AS MATERIALIZED (SELECT * FROM pg_catalog.pg_control_system()), checkpoint AS MATERIALIZED (SELECT * FROM pg_catalog.pg_control_checkpoint()),
target_specs(nspname,proname,args) AS MATERIALIZED (VALUES ('infra','read_paid_reconciliation_runtime_identity_v2',''),('infra','enqueue_paid_reconciliation_request_v2','uuid, integer'),('infra','claim_paid_reconciliation_requests_v2','integer, uuid, interval'),('infra','heartbeat_paid_reconciliation_request_v2','uuid, bigint, bytea, bigint, interval'),('infra','mark_paid_reconciliation_resolving_v2','uuid, bigint, bytea, bigint'),('infra','requeue_paid_reconciliation_request_v2','uuid, bigint, bytea, bigint'),('infra','complete_paid_reconciliation_request_v2','uuid, bigint, bytea, bigint'),('infra','terminalize_paid_reconciliation_request_v2','uuid, bigint, bytea, bigint, text'),('infra','advance_paid_reconciliation_primary_epoch_v2','bigint, text'),('payments','process_paid_reconciliation_v2','uuid, integer'),('payments','lock_paid_reconciliation_request_v2','uuid'),('payments','resolve_paid_reconciliation_v2','uuid')),
target_functions(oid) AS MATERIALIZED (SELECT p.oid FROM target_specs s JOIN pg_catalog.pg_namespace n ON n.nspname=s.nspname JOIN pg_catalog.pg_proc p ON p.pronamespace=n.oid AND p.proname=s.proname AND pg_catalog.pg_get_function_identity_arguments(p.oid)=s.args),
target_relation_specs(nspname,relname) AS MATERIALIZED (VALUES ('infra','paid_reconciliation_primary_epoch_v2'),('infra','paid_reconciliation_request_journal_v2'),('infra','paid_reconciliation_request_journal_audit_v2'),('payments','paid_reconciliation_invocations_v2')),
target_relations(oid) AS MATERIALIZED (SELECT c.oid FROM target_relation_specs s JOIN pg_catalog.pg_namespace n ON n.nspname=s.nspname JOIN pg_catalog.pg_class c ON c.relnamespace=n.oid AND c.relname=s.relname),
catalog_document AS MATERIALIZED (SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(n.nspname,p.proname,l.lanname,p.prokind,p.proretset,p.pronargs,p.pronargdefaults,p.prorettype,p.proargtypes,p.proallargtypes,p.proargmodes,p.proargnames,p.provariadic,pg_catalog.pg_get_function_identity_arguments(p.oid),pg_catalog.pg_get_function_result(p.oid),o.rolname,p.prosecdef,p.proleakproof,p.proisstrict,p.provolatile,p.proparallel,p.procost,p.prorows,p.proconfig,pg_catalog.pg_get_functiondef(p.oid)) ORDER BY n.nspname,p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid))::text value FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace JOIN pg_catalog.pg_roles o ON o.oid=p.proowner JOIN pg_catalog.pg_language l ON l.oid=p.prolang WHERE p.oid IN(SELECT oid FROM target_functions)),
acl_document AS MATERIALIZED (SELECT pg_catalog.jsonb_build_object(
'function_acl',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(n.nspname,p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid),gr.rolname,COALESCE(g.rolname,'PUBLIC'),a.privilege_type,a.is_grantable) ORDER BY n.nspname,p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid),gr.rolname,COALESCE(g.rolname,'PUBLIC'),a.privilege_type) FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))) a JOIN pg_catalog.pg_roles gr ON gr.oid=a.grantor LEFT JOIN pg_catalog.pg_roles g ON g.oid=a.grantee WHERE p.oid IN(SELECT oid FROM target_functions)),
'relation_acl',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(n.nspname,c.relname,c.relkind,o.rolname,gr.rolname,COALESCE(g.rolname,'PUBLIC'),a.privilege_type,a.is_grantable) ORDER BY n.nspname,c.relname,gr.rolname,COALESCE(g.rolname,'PUBLIC'),a.privilege_type) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace JOIN pg_catalog.pg_roles o ON o.oid=c.relowner CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(c.relacl,pg_catalog.acldefault(CASE WHEN c.relkind='S' THEN 'S'::pg_catalog."char" ELSE 'r'::pg_catalog."char" END,c.relowner))) a JOIN pg_catalog.pg_roles gr ON gr.oid=a.grantor LEFT JOIN pg_catalog.pg_roles g ON g.oid=a.grantee WHERE c.oid IN(SELECT oid FROM target_relations)),
'schema_acl',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(n.nspname,o.rolname,gr.rolname,COALESCE(g.rolname,'PUBLIC'),a.privilege_type,a.is_grantable) ORDER BY n.nspname,gr.rolname,COALESCE(g.rolname,'PUBLIC'),a.privilege_type) FROM pg_catalog.pg_namespace n JOIN pg_catalog.pg_roles o ON o.oid=n.nspowner CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(n.nspacl,pg_catalog.acldefault('n',n.nspowner))) a JOIN pg_catalog.pg_roles gr ON gr.oid=a.grantor LEFT JOIN pg_catalog.pg_roles g ON g.oid=a.grantee WHERE n.nspname IN('infra','payments')),
'column_acl',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(n.nspname,c.relname,a.attnum,a.attname,a.atttypid,a.attnotnull,a.attisdropped,a.attacl) ORDER BY n.nspname,c.relname,a.attnum) FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.oid IN(SELECT oid FROM target_relations) AND a.attnum>0),
'table_security',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(n.nspname,c.relname,o.rolname,c.relrowsecurity,c.relforcerowsecurity,c.relreplident) ORDER BY n.nspname,c.relname) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace JOIN pg_catalog.pg_roles o ON o.oid=c.relowner WHERE c.oid IN(SELECT oid FROM target_relations)),
'database_acl',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(d.datname,o.rolname,d.datallowconn,d.datconnlimit,gr.rolname,COALESCE(g.rolname,'PUBLIC'),a.privilege_type,a.is_grantable) ORDER BY gr.rolname,COALESCE(g.rolname,'PUBLIC'),a.privilege_type) FROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles o ON o.oid=d.datdba CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(d.datacl,pg_catalog.acldefault('d',d.datdba))) a JOIN pg_catalog.pg_roles gr ON gr.oid=a.grantor LEFT JOIN pg_catalog.pg_roles g ON g.oid=a.grantee WHERE d.datname=pg_catalog.current_database()),
'default_acl',(SELECT COALESCE(pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(o.rolname,COALESCE(n.nspname,''),d.defaclobjtype,gr.rolname,COALESCE(g.rolname,'PUBLIC'),a.privilege_type,a.is_grantable) ORDER BY o.rolname,COALESCE(n.nspname,''),d.defaclobjtype,gr.rolname,COALESCE(g.rolname,'PUBLIC'),a.privilege_type),'[]'::jsonb) FROM pg_catalog.pg_default_acl d JOIN pg_catalog.pg_roles o ON o.oid=d.defaclrole LEFT JOIN pg_catalog.pg_namespace n ON n.oid=d.defaclnamespace CROSS JOIN LATERAL pg_catalog.aclexplode(d.defaclacl) a JOIN pg_catalog.pg_roles gr ON gr.oid=a.grantor LEFT JOIN pg_catalog.pg_roles g ON g.oid=a.grantee WHERE n.nspname IN('infra','payments') OR o.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter','w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login')),
'roles',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(r.rolname,r.rolcanlogin,r.rolinherit,r.rolsuper,r.rolcreatedb,r.rolcreaterole,r.rolreplication,r.rolbypassrls,r.rolconnlimit,r.rolvaliduntil,r.rolconfig) ORDER BY r.rolname) FROM pg_catalog.pg_roles r WHERE r.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter','w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login')),
'db_role_settings',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(COALESCE(d.datname,''),COALESCE(r.rolname,''),s.setconfig) ORDER BY COALESCE(d.datname,''),COALESCE(r.rolname,'')) FROM pg_catalog.pg_db_role_setting s LEFT JOIN pg_catalog.pg_database d ON d.oid=s.setdatabase LEFT JOIN pg_catalog.pg_roles r ON r.oid=s.setrole WHERE r.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter','w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login') OR s.setdatabase=(SELECT oid FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database())),
'memberships',(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(mr.rolname,cr.rolname,gr.rolname,m.admin_option,m.inherit_option,m.set_option) ORDER BY mr.rolname,cr.rolname,gr.rolname) FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles mr ON mr.oid=m.member JOIN pg_catalog.pg_roles cr ON cr.oid=m.roleid JOIN pg_catalog.pg_roles gr ON gr.oid=m.grantor WHERE mr.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter','w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login') OR cr.rolname IN('w2cpay_table_owner','w2cpay_state_owner','w2cpay_m55_request_dispatcher','w2cpay_m55_reconciler','w2cpay_m55_primary_promoter','w2cpay_m55_dispatcher_login','w2cpay_m55_reconciler_login','w2cpay_m55_primary_promoter_login')))::text value),
membership AS MATERIALIZED (SELECT pg_catalog.count(*) count,COALESCE(pg_catalog.bool_and(cr.rolname=$2 AND NOT m.admin_option AND m.inherit_option AND NOT m.set_option),false) ok FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles mr ON mr.oid=m.member JOIN pg_catalog.pg_roles cr ON cr.oid=m.roleid WHERE mr.rolname=session_user),
role_check AS MATERIALIZED (SELECT pg_catalog.count(*)=2 AND pg_catalog.bool_and(CASE WHEN r.rolname=$1 THEN r.rolcanlogin AND r.rolinherit ELSE NOT r.rolcanlogin AND NOT r.rolinherit END AND NOT r.rolsuper AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolreplication AND NOT r.rolbypassrls) ok FROM pg_catalog.pg_roles r WHERE r.rolname IN($1,$2)),
function_check AS MATERIALIZED (SELECT pg_catalog.count(*)=12 AND pg_catalog.bool_and(o.rolname='w2cpay_state_owner' AND p.prosecdef AND NOT p.proleakproof AND NOT p.proisstrict AND p.proparallel='u' AND p.pronargdefaults=0 AND p.provariadic=0) AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc extra JOIN pg_catalog.pg_namespace en ON en.oid=extra.pronamespace WHERE en.nspname IN('infra','payments') AND extra.proname IN(SELECT target.proname FROM pg_catalog.pg_proc target WHERE target.oid IN(SELECT oid FROM target_functions)) AND extra.oid NOT IN(SELECT oid FROM target_functions)) AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_proc extra JOIN pg_catalog.pg_namespace en ON en.oid=extra.pronamespace WHERE en.nspname IN('infra','payments') AND extra.oid NOT IN(SELECT oid FROM target_functions) AND pg_catalog.has_schema_privilege(session_user,en.oid,'USAGE') AND pg_catalog.has_function_privilege(session_user,extra.oid,'EXECUTE')) ok FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_roles o ON o.oid=p.proowner WHERE p.oid IN(SELECT oid FROM target_functions)),
acl_check AS MATERIALIZED (SELECT NOT pg_catalog.has_schema_privilege(session_user,'infra','CREATE') AND NOT pg_catalog.has_schema_privilege(session_user,'payments','CREATE') AND NOT pg_catalog.has_database_privilege(session_user,pg_catalog.current_database(),'CREATE') AND NOT pg_catalog.has_database_privilege(session_user,pg_catalog.current_database(),'TEMP') AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname IN('infra','payments') AND c.relkind IN('r','S') AND (pg_catalog.has_any_column_privilege(session_user,c.oid,'SELECT,INSERT,UPDATE,REFERENCES') OR pg_catalog.has_table_privilege(session_user,c.oid,'DELETE,TRUNCATE,TRIGGER') OR (c.relkind='S' AND pg_catalog.has_sequence_privilege(session_user,c.oid,'USAGE,SELECT,UPDATE')))) ok)
SELECT session_user::text AS session_login,current_user::text AS current_role,pg_catalog.current_database()::text AS database_name,(SELECT oid::bigint FROM pg_catalog.pg_database WHERE datname=pg_catalog.current_database()) AS database_oid,(pg_catalog.current_setting('server_version_num')::integer/10000)::integer AS server_major,pg_catalog.pg_is_in_recovery() AS in_recovery,(pg_catalog.current_setting('transaction_read_only')='on') AS transaction_read_only,pg_catalog.current_setting('search_path') AS search_path,pg_catalog.current_setting('application_name') AS application_name,control.system_identifier AS system_identifier,checkpoint.timeline_id AS timeline_id,checkpoint.prev_timeline_id AS previous_timeline_id,COALESCE((SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid=pg_catalog.pg_backend_pid()),false) AS tls_in_use,identity.cluster_identity AS cluster_identity,identity.cluster_epoch AS deployment_epoch,identity.catalog_version AS catalog_version,identity.observed_at AS identity_observed_at,membership.count AS membership_count,(membership.ok AND role_check.ok) AS role_graph_ok,function_check.ok AS function_catalog_ok,acl_check.ok AS acl_surface_ok,pg_catalog.sha256(pg_catalog.convert_to(catalog_document.value,'UTF8')) AS catalog_digest,pg_catalog.sha256(pg_catalog.convert_to(acl_document.value,'UTF8')) AS acl_digest,(pg_catalog.current_setting('default_transaction_read_only')='on') AS default_transaction_read_only,pg_catalog.current_setting('TimeZone') AS timezone,pg_catalog.current_setting('DateStyle') AS datestyle,pg_catalog.current_setting('client_encoding') AS client_encoding,pg_catalog.current_setting('row_security') AS row_security,pg_catalog.current_setting('statement_timeout') AS statement_timeout,pg_catalog.current_setting('lock_timeout') AS lock_timeout,pg_catalog.current_setting('idle_in_transaction_session_timeout') AS idle_in_transaction_session_timeout FROM identity CROSS JOIN control CROSS JOIN checkpoint CROSS JOIN catalog_document CROSS JOIN acl_document CROSS JOIN membership CROSS JOIN role_check CROSS JOIN function_check CROSS JOIN acl_check`
)

type cohortPin struct {
	databaseOID uint32
	systemID    int64
	timeline    int32
	clusterID   [16]byte
	epoch       int64
	catalog     int32
	catalogSum  [32]byte
	aclSum      [32]byte
}

type gateState struct {
	expected Expected
	slot     slot
	pin      atomic.Pointer[cohortPin]
}

type facts struct {
	session, current, database, searchPath, application string
	databaseOID                                         int64
	serverMajor                                         int32
	recovery, readOnly, tls                             bool
	systemID                                            int64
	timeline, previousTimeline                          int32
	clusterID                                           [16]byte
	epoch                                               int64
	catalogVersion                                      int32
	observedAt                                          time.Time
	membershipCount                                     int64
	roleGraphOK, functionCatalogOK, aclSurfaceOK        bool
	defaultReadOnly                                     bool
	timeZone, dateStyle, clientEncoding, rowSecurity    string
	statementTimeout, lockTimeout, idleTxTimeout        string
	catalogDigest, aclDigest                            [32]byte
	backendPID                                          uint32
}

func Open(ctx context.Context, inputs Inputs, expected Expected) (_ *Capabilities, retErr error) {
	if ctx == nil {
		return nil, ErrInvalidConfiguration
	}
	ctx, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	slots, err := validateInputs(inputs, expected)
	if err != nil {
		return nil, err
	}
	specs := []ConnectionSpec{inputs.Dispatcher, inputs.Reconciler, inputs.Promoter}
	owner := &cohortOwner{}
	success := false
	defer func() {
		if !success {
			for _, pool := range owner.pools {
				if pool != nil {
					pool.Close()
				}
			}
		}
	}()
	states := make([]*gateState, 3)
	secrets, err := loadSecrets(ctx, specs)
	if err != nil {
		return nil, err
	}
	defer func() {
		for i := range secrets {
			clear(secrets[i])
		}
	}()
	for i := range slots {
		state := &gateState{expected: expected, slot: slots[i]}
		config, err := buildConfig(inputs.Template, specs[i], secrets[i], slots[i], state)
		if err != nil {
			return nil, err
		}
		pool, err := newPoolWithConfig(ctx, config)
		if err != nil {
			return nil, preserveContext(ctx, err)
		}
		owner.pools[i] = pool
		states[i] = state
	}
	conns, initial, err := collect(ctx, owner.pools, states)
	if err != nil {
		return nil, err
	}
	defer func() { releaseAll(conns) }()
	rechecked, err := attestAll(ctx, conns, states)
	if err != nil || !sameCohort(initial) || !sameEvidence(initial, rechecked) {
		return nil, ErrCapabilityRejected
	}
	pin := pinOf(initial[0])
	for _, state := range states {
		state.pin.Store(&pin)
	}
	success = true
	return &Capabilities{Dispatcher: DispatcherCapability{owner}, Reconciler: ReconcilerCapability{owner}, Promoter: PromoterCapability{owner}, epoch: expected.DeploymentEpoch, owner: owner}, nil
}

func buildConfig(template *ConfigTemplate, spec ConnectionSpec, secret []byte, s slot, state *gateState) (*pgxpool.Config, error) {
	if template == nil || template.config == nil || template.config.ConnConfig == nil {
		return nil, ErrInvalidConfiguration
	}
	config := template.config.Copy()
	config.ConnConfig.Host = spec.Host
	config.ConnConfig.Port = spec.Port
	config.ConnConfig.Database = spec.Database
	config.ConnConfig.User = spec.User
	config.ConnConfig.Password = string(secret)
	config.ConnConfig.BuildContextWatcherHandler = func(pgConn *pgconn.PgConn) ctxwatch.Handler {
		// Deadline-only cancellation stays on the already authenticated TLS
		// socket. PostgreSQL CancelRequest opens a separate non-TLS connection
		// carrying the backend PID and secret key, so it is intentionally banned.
		return &pgconn.DeadlineContextWatcherHandler{Conn: pgConn.Conn(), DeadlineDelay: 0}
	}
	config.ConnConfig.TLSConfig = &tls.Config{RootCAs: spec.Trust.roots.Clone(), ServerName: spec.TLSServerName, MinVersion: tls.VersionTLS12}
	config.ConnConfig.ConnectTimeout = spec.ConnectTimeout
	config.ConnConfig.Fallbacks = nil
	dialer := &net.Dialer{Timeout: spec.ConnectTimeout}
	config.ConnConfig.DialFunc = dialer.DialContext
	resolver := &net.Resolver{PreferGo: true, StrictErrors: true}
	config.ConnConfig.LookupFunc = resolver.LookupHost
	config.ConnConfig.ValidateConnect = nil
	config.ConnConfig.AfterConnect = nil
	config.ConnConfig.BuildFrontend = func(r io.Reader, w io.Writer) *pgproto3.Frontend { return pgproto3.NewFrontend(r, w) }
	config.ConnConfig.SSLNegotiation = "postgres"
	config.ConnConfig.KerberosSrvName = ""
	config.ConnConfig.KerberosSpn = ""
	config.ConnConfig.OnNotice = nil
	config.ConnConfig.OnNotification = nil
	config.ConnConfig.OnPgError = func(_ *pgconn.PgConn, err *pgconn.PgError) bool {
		return err != nil && !strings.EqualFold(err.Severity, "FATAL") && !strings.EqualFold(err.Severity, "PANIC")
	}
	config.ConnConfig.Tracer = nil
	config.ConnConfig.StatementCacheCapacity = 0
	config.ConnConfig.DescriptionCacheCapacity = 0
	config.ConnConfig.DefaultQueryExecMode = pgx.QueryExecModeDescribeExec
	config.ConnConfig.RuntimeParams = map[string]string{"application_name": s.app, "search_path": "pg_catalog", "TimeZone": "UTC", "DateStyle": "ISO, YMD", "client_encoding": "UTF8", "row_security": "on", "default_transaction_read_only": "off", "statement_timeout": "5000", "lock_timeout": "2000", "idle_in_transaction_session_timeout": "5000"}
	config.MinConns, config.MaxConns = spec.MinConns, spec.MaxConns
	config.MinIdleConns = 0
	config.MaxConnLifetime, config.MaxConnIdleTime, config.HealthCheckPeriod = spec.MaxConnLifetime, spec.MaxConnIdleTime, spec.HealthCheckPeriod
	config.MaxConnLifetimeJitter = 0
	config.BeforeConnect = nil
	config.BeforeAcquire = nil
	config.BeforeClose = nil
	config.ShouldPing = func(context.Context, pgxpool.ShouldPingParams) bool { return true }
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		f, err := attest(ctx, conn, state.slot, state.expected)
		if err != nil || !matchesPin(f, state.pin.Load()) {
			return ErrCapabilityRejected
		}
		return nil
	}
	config.PrepareConn = func(ctx context.Context, conn *pgx.Conn) (bool, error) {
		f, err := attest(ctx, conn, state.slot, state.expected)
		if err != nil || !matchesPin(f, state.pin.Load()) {
			return false, ErrCapabilityRejected
		}
		return true, nil
	}
	config.AfterRelease = func(conn *pgx.Conn) bool {
		ctx, cancel := context.WithTimeout(context.Background(), resetTimeout)
		defer cancel()
		if err := conn.DeallocateAll(ctx); err != nil {
			return false
		}
		if _, err := conn.Exec(ctx, `DISCARD ALL`); err != nil {
			return false
		}
		_, err := conn.Exec(ctx, `SELECT set_config('application_name',$1,false),set_config('search_path','pg_catalog',false),set_config('TimeZone','UTC',false),set_config('DateStyle','ISO, YMD',false),set_config('client_encoding','UTF8',false),set_config('row_security','on',false),set_config('default_transaction_read_only','off',false),set_config('statement_timeout','5000',false),set_config('lock_timeout','2000',false),set_config('idle_in_transaction_session_timeout','5000',false)`, pgx.QueryExecModeSimpleProtocol, state.slot.app)
		return err == nil
	}
	if !validEffectiveConfig(config, spec, s, string(secret)) {
		return nil, ErrInvalidConfiguration
	}
	return config, nil
}

func newPoolWithConfig(ctx context.Context, config *pgxpool.Config) (pool *pgxpool.Pool, err error) {
	defer func() {
		if recover() != nil {
			pool = nil
			err = ErrInvalidConfiguration
		}
	}()
	return pgxpool.NewWithConfig(ctx, config)
}

func validEffectiveConfig(c *pgxpool.Config, spec ConnectionSpec, s slot, password string) bool {
	if c == nil || c.ConnConfig == nil || c.ConnConfig.Host != spec.Host || c.ConnConfig.Port != spec.Port || c.ConnConfig.Database != spec.Database || c.ConnConfig.User != spec.User || c.ConnConfig.Password != password || password == "" || c.ConnConfig.ConnectTimeout != spec.ConnectTimeout || c.ConnConfig.TLSConfig == nil || c.ConnConfig.TLSConfig.InsecureSkipVerify || c.ConnConfig.TLSConfig.ServerName != spec.TLSServerName || c.ConnConfig.TLSConfig.MinVersion != tls.VersionTLS12 || c.ConnConfig.TLSConfig.RootCAs == nil || len(c.ConnConfig.Fallbacks) != 0 {
		return false
	}
	if c.ConnConfig.DialFunc == nil || c.ConnConfig.LookupFunc == nil || c.ConnConfig.BuildFrontend == nil || c.ConnConfig.BuildContextWatcherHandler == nil || c.ConnConfig.ValidateConnect != nil || c.ConnConfig.AfterConnect != nil || c.ConnConfig.OnNotice != nil || c.ConnConfig.OnNotification != nil || c.ConnConfig.OnPgError == nil || c.ConnConfig.Tracer != nil || c.ConnConfig.KerberosSrvName != "" || c.ConnConfig.KerberosSpn != "" || c.ConnConfig.SSLNegotiation != "postgres" || c.ConnConfig.StatementCacheCapacity != 0 || c.ConnConfig.DescriptionCacheCapacity != 0 || c.ConnConfig.DefaultQueryExecMode != pgx.QueryExecModeDescribeExec {
		return false
	}
	wantRuntime := map[string]string{"application_name": s.app, "search_path": "pg_catalog", "TimeZone": "UTC", "DateStyle": "ISO, YMD", "client_encoding": "UTF8", "row_security": "on", "default_transaction_read_only": "off", "statement_timeout": "5000", "lock_timeout": "2000", "idle_in_transaction_session_timeout": "5000"}
	if len(c.ConnConfig.RuntimeParams) != len(wantRuntime) {
		return false
	}
	for key, value := range wantRuntime {
		if c.ConnConfig.RuntimeParams[key] != value {
			return false
		}
	}
	return c.BeforeConnect == nil && c.AfterConnect != nil && c.BeforeAcquire == nil && c.PrepareConn != nil && c.AfterRelease != nil && c.BeforeClose == nil && c.ShouldPing != nil && c.MaxConnLifetime == spec.MaxConnLifetime && c.MaxConnLifetimeJitter == 0 && c.MaxConnIdleTime == spec.MaxConnIdleTime && c.MaxConns == spec.MaxConns && c.MinConns == spec.MinConns && c.MinIdleConns == 0 && c.HealthCheckPeriod == spec.HealthCheckPeriod
}

func loadSecrets(ctx context.Context, specs []ConnectionSpec) ([3][]byte, error) {
	var out [3][]byte
	for i := range specs {
		secret, err := specs[i].Secret.take()
		if err != nil || len(secret) < 16 || len(secret) > 1024 || allZero(secret) {
			clear(secret)
			for j := range out {
				clear(out[j])
			}
			return out, preserveContext(ctx, err)
		}
		out[i] = secret
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if len(out[i]) == len(out[j]) && subtle.ConstantTimeCompare(out[i], out[j]) == 1 {
				for k := range out {
					clear(out[k])
				}
				return out, ErrInvalidConfiguration
			}
		}
	}
	return out, nil
}

func attest(ctx context.Context, q *pgx.Conn, s slot, expected Expected) (result facts, retErr error) {
	tx, err := q.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return facts{}, preserveContext(ctx, err)
	}
	committed := false
	defer func() {
		if !committed {
			rbCtx, cancel := context.WithTimeout(context.Background(), resetTimeout)
			if rbErr := tx.Rollback(rbCtx); rbErr != nil && retErr == nil {
				result = facts{}
				retErr = ErrCapabilityRejected
			}
			cancel()
		}
	}()
	rows, err := tx.Query(ctx, factsSQL, s.login, s.capability)
	if err != nil {
		return facts{}, preserveContext(ctx, err)
	}
	defer rows.Close()
	f, ok := readFactsRows(rows)
	if !ok {
		return facts{}, ErrCapabilityRejected
	}
	rows.Close()
	f.backendPID = q.PgConn().PID()
	if !validFacts(f, s, expected) {
		return f, ErrCapabilityRejected
	}
	if err = tx.Commit(ctx); err != nil {
		return facts{}, preserveContext(ctx, err)
	}
	committed = true
	return f, nil
}

func validFacts(f facts, s slot, e Expected) bool {
	return f.session == s.login && f.current == s.login && f.database == e.Database && f.databaseOID == int64(e.DatabaseOID) && f.serverMajor == 16 && !f.recovery && f.readOnly && !f.defaultReadOnly && f.searchPath == "pg_catalog" && f.application == s.app && f.timeZone == "UTC" && f.dateStyle == "ISO, YMD" && f.clientEncoding == "UTF8" && f.rowSecurity == "on" && f.statementTimeout == "5s" && f.lockTimeout == "2s" && f.idleTxTimeout == "5s" && f.systemID == e.SystemIdentifier && f.timeline == e.TimelineID && f.previousTimeline >= 0 && f.tls && f.clusterID == e.ClusterIdentity && f.epoch == e.DeploymentEpoch && f.catalogVersion == e.CatalogVersion && !f.observedAt.IsZero() && f.membershipCount == 1 && f.roleGraphOK && f.functionCatalogOK && f.aclSurfaceOK && subtle.ConstantTimeCompare(f.catalogDigest[:], e.CatalogDigest[:]) == 1 && subtle.ConstantTimeCompare(f.aclDigest[:], e.ACLDigest[:]) == 1 && f.backendPID > 0
}

func matchesPin(f facts, p *cohortPin) bool { return p == nil || pinOf(f) == *p }
func pinOf(f facts) cohortPin {
	return cohortPin{uint32(f.databaseOID), f.systemID, f.timeline, f.clusterID, f.epoch, f.catalogVersion, f.catalogDigest, f.aclDigest}
}
func sameCohort(f []facts) bool {
	return len(f) == 3 && pinOf(f[0]) == pinOf(f[1]) && pinOf(f[0]) == pinOf(f[2]) && f[0].backendPID != f[1].backendPID && f[0].backendPID != f[2].backendPID && f[1].backendPID != f[2].backendPID
}
func sameEvidence(a, b []facts) bool {
	return sameCohort(a) && sameCohort(b) && pinOf(a[0]) == pinOf(b[0])
}

func collect(ctx context.Context, pools [3]*pgxpool.Pool, states []*gateState) ([]*pgxpool.Conn, []facts, error) {
	conns := make([]*pgxpool.Conn, 0, 3)
	for i, pool := range pools {
		conn, err := pool.Acquire(ctx)
		if err != nil {
			releaseAll(conns)
			return nil, nil, preserveContext(ctx, err)
		}
		conns = append(conns, conn)
		_ = i
	}
	f, err := attestAll(ctx, conns, states)
	if err != nil {
		releaseAll(conns)
		return nil, nil, err
	}
	return conns, f, nil
}

func attestAll(ctx context.Context, conns []*pgxpool.Conn, states []*gateState) ([]facts, error) {
	result := make([]facts, len(conns))
	for i := range conns {
		f, err := attest(ctx, conns[i].Conn(), states[i].slot, states[i].expected)
		if err != nil {
			return nil, err
		}
		result[i] = f
	}
	return result, nil
}
func releaseAll(conns []*pgxpool.Conn) {
	for _, conn := range conns {
		if conn != nil {
			conn.Release()
		}
	}
}
