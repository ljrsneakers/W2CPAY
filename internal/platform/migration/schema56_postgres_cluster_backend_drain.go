package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"sort"
	"time"
)

const (
	schema56PostgresClusterBackendDrainTotalTimeout      = 30 * time.Second
	schema56PostgresClusterBackendDrainPollInterval      = 100 * time.Millisecond
	schema56PostgresClusterBackendDrainZeroRounds        = 2
	schema56PostgresClusterBackendDrainClassifierVersion = "pg16-core-auxiliary-exact-six-v2"
	schema56PostgresClusterBackendDrainProfileVersion    = "pg16-dedicated-zero-writers-exact-six-v2"
)

var (
	ErrSchema56PostgresClusterBackendDrainInput       = errors.New("schema56 cluster backend drain input is invalid")
	ErrSchema56PostgresClusterBackendDrainFailStopped = errors.New("schema56 cluster backend drain failed stopped")
	ErrSchema56PostgresClusterBackendDrainReceipt     = errors.New("schema56 cluster backend drain receipt is invalid")
)

// schema56PostgresClusterBackendDrainError deliberately retains neither SQL,
// database/role names nor a driver error. After admission is fenced, every
// failure is fail-stopped and must be investigated out of band.
type schema56PostgresClusterBackendDrainError struct{ stage string }

func (failure *schema56PostgresClusterBackendDrainError) Error() string {
	if failure == nil || failure.stage == "" {
		return "schema56 cluster backend drain failed stopped"
	}
	return "schema56 cluster backend drain failed stopped at " + failure.stage
}

func (failure *schema56PostgresClusterBackendDrainError) Is(target error) bool {
	return failure != nil && target == ErrSchema56PostgresClusterBackendDrainFailStopped
}

// All cluster/database authority other than the two already-held target
// sessions is derived from the admission receipt; a caller cannot substitute
// C1, C2, K, the database roster, owner, or system identifier.
type schema56PostgresClusterBackendDrainInput struct {
	ClusterAdmissionFenceReceipt schema56PostgresClusterAdmissionFenceReceipt
	OuterOperationLock           postgresControlSessionIdentity
	MigrationDriver              postgresControlSessionIdentity
	HostAdminSession             postgresControlSessionIdentity
	HostAdminSessionSHA256       [sha256.Size]byte
}

type schema56PostgresClusterBackendDrainLiveSession struct {
	Identity                    postgresControlSessionIdentity
	Readiness                   schema56DatabaseConnectionFenceSessionReadiness
	ObservedAt                  time.Time
	MaxParallelWorkersPerGather int32
}

type schema56PostgresClusterBackendDrainSessionObservation struct {
	Name            postgresControlSessionName
	PID             int32
	BackendStart    time.Time
	ApplicationName string
	RoleName        string
	DatabaseOID     uint32
	DatabaseName    string
}

type schema56PostgresClusterBackendDrainServerProfile struct {
	MaxPreparedTransactions       int32
	MaxWorkerProcesses            int32
	MaxParallelWorkers            int32
	MaxParallelMaintenanceWorkers int32
	MaxParallelWorkersPerGather   int32
	MaxWALSenders                 int32
	MaxReplicationSlots           int32
	Autovacuum                    bool
	AutovacuumMaxWorkers          int32
	SharedPreloadLibraries        string
	SessionPreloadLibraries       string
	LocalPreloadLibraries         string
	ArchiveMode                   string
	TrackActivities               bool
}

type schema56PostgresClusterBackendDrainCandidate struct {
	PID             int32
	BackendStart    time.Time
	ApplicationName string
	RoleOID         uint32
	RoleName        string
	DatabaseOID     uint32
	DatabaseName    string
}

// One observation is the complete decoded result of exactly one execution of
// schema56PostgresClusterBackendDrainObserveSQL. Slices must not be reused by an
// adapter after return.
type schema56PostgresClusterBackendDrainObservation struct {
	DatabaseRoster          []schema56PostgresClusterAdmissionFenceDatabaseRow
	AllowlistedSessions     []schema56PostgresClusterBackendDrainSessionObservation
	SignalIdentity          postgresControlSessionIdentity
	SignalReadiness         schema56DatabaseConnectionFenceSessionReadiness
	SignalObservedAt        time.Time
	ClusterSystemIdentifier string
	Profile                 schema56PostgresClusterBackendDrainServerProfile
	MarkerRowCount          int64
	MarkerVersion           int64
	MarkerDirty             bool
	PreparedTransactions    int64
	ReplicationSlots        int64
	Subscriptions           int64
	NonClientHazards        int64
	ClientBackendCount      int64
	CandidateBackends       int64
	Candidates              []schema56PostgresClusterBackendDrainCandidate
	SafeToSignal            bool
	ActivityExactSix        bool
}

type schema56PostgresClusterBackendDrainSignalObservation struct {
	Candidate               schema56PostgresClusterBackendDrainCandidate
	SignalIdentity          postgresControlSessionIdentity
	SignalReadiness         schema56DatabaseConnectionFenceSessionReadiness
	SignalObservedAt        time.Time
	ClusterSystemIdentifier string
	Matched                 int64
	TerminationAttempts     int64
	TerminationFailures     int64
	SafeToSignal            bool
}

type schema56PostgresClusterBackendDrainExecutor interface {
	ReadFreshAllowlistedSessions(context.Context) ([]schema56PostgresClusterBackendDrainLiveSession, error)
	ObserveFreshClusterBackendDrainRound(context.Context, string, ...any) (schema56PostgresClusterBackendDrainObservation, error)
	SignalExactClusterBackendCandidate(context.Context, string, ...any) (schema56PostgresClusterBackendDrainSignalObservation, error)
	WaitForNextClusterBackendDrainRound(context.Context, time.Duration) error
}

type schema56PostgresClusterBackendDrainZeroEvidence struct {
	ObservedAt  time.Time
	FactsSHA256 [sha256.Size]byte
}

// This receipt is drain-only evidence. It is not role/ACL authority, a
// stopped55/forwardStopReceipt, re-admission authority, or proof that any
// phase/operation lease remains held.
type schema56PostgresClusterBackendDrainReceipt struct {
	clusterAdmissionFenceReceipt schema56PostgresClusterAdmissionFenceReceipt
	outerOperationLock           postgresControlSessionIdentity
	migrationDriver              postgresControlSessionIdentity
	hostAdminSession             postgresControlSessionIdentity
	hostAdminSessionSHA256       [sha256.Size]byte
	databaseRoster               []schema56PostgresClusterAdmissionFenceDatabaseRow
	allowlistedSessions          []postgresControlSessionIdentity
	observeQuerySHA256           [sha256.Size]byte
	signalQuerySHA256            [sha256.Size]byte
	classifierVersion            string
	profileVersion               string
	zeroEvidence                 [schema56PostgresClusterBackendDrainZeroRounds]schema56PostgresClusterBackendDrainZeroEvidence
	confirmedFreshZeroRounds     uint8
	factsSHA256                  [sha256.Size]byte
}

// The statement takes one fresh catalog/activity snapshot, validates the
// exact four-database admission fence and six expected control backends, and
// classifies every other backend without side effects. It never contains a
// path which sets ALLOW_CONNECTIONS true.
const schema56PostgresClusterBackendDrainObserveSQL = `
WITH snapshot AS MATERIALIZED (
	SELECT pg_catalog.pg_stat_clear_snapshot()
), control AS MATERIALIZED (
	SELECT system_identifier::text AS system_identifier
	FROM pg_catalog.pg_control_system()
), signal_self AS MATERIALIZED (
	SELECT a.pid, a.backend_start, a.application_name,
		session_user::text AS session_user_name,
		current_user::text AS current_user_name,
		a.datid, a.datname
	FROM pg_catalog.pg_stat_activity AS a CROSS JOIN snapshot
	WHERE a.pid = pg_catalog.pg_backend_pid() AND a.backend_type = 'client backend'
), state AS MATERIALIZED (
	SELECT pg_catalog.current_setting('server_version_num')::integer AS server_version_number,
		pg_catalog.pg_is_in_recovery() AS in_recovery,
		pg_catalog.current_setting('transaction_isolation')::text AS transaction_isolation,
		(pg_catalog.current_setting('transaction_read_only') = 'on') AS transaction_read_only,
		pg_catalog.current_setting('synchronous_commit')::text AS synchronous_commit,
		pg_catalog.clock_timestamp() AS observed_at,
		pg_catalog.current_setting('max_prepared_transactions')::integer AS max_prepared_transactions,
		pg_catalog.current_setting('max_worker_processes')::integer AS max_worker_processes,
		pg_catalog.current_setting('max_parallel_workers')::integer AS max_parallel_workers,
		pg_catalog.current_setting('max_parallel_maintenance_workers')::integer AS max_parallel_maintenance_workers,
		pg_catalog.current_setting('max_parallel_workers_per_gather')::integer AS max_parallel_workers_per_gather,
		pg_catalog.current_setting('max_wal_senders')::integer AS max_wal_senders,
		pg_catalog.current_setting('max_replication_slots')::integer AS max_replication_slots,
		(pg_catalog.current_setting('autovacuum') = 'on') AS autovacuum,
		pg_catalog.current_setting('autovacuum_max_workers')::integer AS autovacuum_max_workers,
		pg_catalog.current_setting('shared_preload_libraries')::text AS shared_preload_libraries,
		pg_catalog.current_setting('session_preload_libraries')::text AS session_preload_libraries,
		pg_catalog.current_setting('local_preload_libraries')::text AS local_preload_libraries,
		pg_catalog.current_setting('archive_mode')::text AS archive_mode,
		(pg_catalog.current_setting('track_activities') = 'on') AS track_activities
), expected_database(database_oid,database_name,owner_name,is_template) AS (VALUES
	($2::oid,$3::name,$4::name,$5::boolean),
	($6::oid,$7::name,$8::name,$9::boolean),
	($10::oid,$11::name,$12::name,$13::boolean),
	($14::oid,$15::name,$16::name,$17::boolean)
), database_roster AS MATERIALIZED (
	SELECT d.oid, d.datname, r.rolname AS owner_name, d.datallowconn, d.datistemplate
	FROM pg_catalog.pg_database AS d
	JOIN pg_catalog.pg_roles AS r ON r.oid = d.datdba
	CROSS JOIN snapshot
), expected_session(slot_name,pid,backend_start,application_name,role_name,database_oid,database_name) AS (VALUES
	($18::text,$19::integer,$20::timestamptz,$21::text,$22::name,$23::oid,$24::name),
	($25::text,$26::integer,$27::timestamptz,$28::text,$29::name,$30::oid,$31::name),
	($32::text,$33::integer,$34::timestamptz,$35::text,$36::name,$37::oid,$38::name),
	($39::text,$40::integer,$41::timestamptz,$42::text,$43::name,$44::oid,$45::name),
	($46::text,$47::integer,$48::timestamptz,$49::text,$50::name,$51::oid,$52::name),
	($53::text,$54::integer,$55::timestamptz,$56::text,$57::name,$58::oid,$59::name)
), activity AS MATERIALIZED (
	SELECT a.pid,a.backend_start,a.application_name,a.usesysid,a.usename,a.datid,a.datname,a.backend_type
	FROM pg_catalog.pg_stat_activity AS a CROSS JOIN snapshot
), observed_allowlist AS MATERIALIZED (
	SELECT e.slot_name,a.pid,a.backend_start,a.application_name,a.usename,a.datid,a.datname,a.backend_type,
		COALESCE(a.pid=e.pid AND a.backend_start=e.backend_start
		AND a.application_name=e.application_name AND a.usename=e.role_name
		AND a.datid=e.database_oid AND a.datname=e.database_name
		AND a.backend_type='client backend',false) AS exact_match
	FROM expected_session AS e LEFT JOIN activity AS a ON a.pid=e.pid
), catalog_gate AS MATERIALIZED (
	SELECT pg_catalog.count(*)=4
		AND pg_catalog.bool_and(NOT d.datallowconn)
		AND pg_catalog.bool_and(EXISTS (
			SELECT 1 FROM expected_database AS e
			WHERE e.database_oid=d.oid AND e.database_name=d.datname
			AND e.owner_name=d.owner_name AND e.is_template=d.datistemplate
		)) AS exact
	FROM database_roster AS d
), hazards AS MATERIALIZED (
	SELECT
		(SELECT pg_catalog.count(*)::bigint FROM pg_catalog.pg_prepared_xacts) AS prepared_xacts,
		(SELECT pg_catalog.count(*)::bigint FROM pg_catalog.pg_replication_slots) AS replication_slots,
		(SELECT pg_catalog.count(*)::bigint FROM pg_catalog.pg_subscription) AS subscriptions,
		(SELECT pg_catalog.count(*)::bigint FROM activity AS a
		 WHERE a.backend_type <> 'client backend'
		 AND (a.backend_type NOT IN ('autovacuum launcher','background writer','checkpointer','walwriter')
		      OR a.datid IS NOT NULL OR a.datname IS NOT NULL)) AS nonclient_hazards
), candidates AS MATERIALIZED (
	SELECT a.pid,a.backend_start,a.application_name,a.usesysid,a.usename,a.datid,a.datname
	FROM activity AS a
	WHERE a.backend_type='client backend' AND NOT EXISTS (
		SELECT 1 FROM expected_session AS e
		WHERE e.pid=a.pid AND e.backend_start=a.backend_start
		AND e.application_name=a.application_name AND e.role_name=a.usename
		AND e.database_oid=a.datid AND e.database_name=a.datname
	)
), marker AS MATERIALIZED (
	SELECT pg_catalog.count(*)::bigint AS row_count,
		COALESCE(pg_catalog.max(version)::bigint,-1) AS version,
		COALESCE(pg_catalog.bool_or(dirty),true) AS dirty
	FROM public.schema_migrations
), gate AS MATERIALIZED (
	SELECT catalog_gate.exact
		AND (SELECT pg_catalog.count(*)=6 AND pg_catalog.bool_and(exact_match) FROM observed_allowlist)
		AND control.system_identifier=$1::text
		AND state.server_version_number/10000=16 AND NOT state.in_recovery
		AND state.transaction_isolation='read committed' AND NOT state.transaction_read_only
		AND state.synchronous_commit='on'
		AND state.max_prepared_transactions=0 AND state.max_worker_processes=0
		AND state.max_parallel_workers=0 AND state.max_parallel_maintenance_workers=0
		AND state.max_parallel_workers_per_gather=0
		AND state.max_wal_senders=0 AND state.max_replication_slots=0
		AND NOT state.autovacuum
		AND state.shared_preload_libraries='' AND state.session_preload_libraries=''
		AND state.local_preload_libraries='' AND state.archive_mode='off'
		AND state.track_activities AND hazards.prepared_xacts=0
		AND hazards.replication_slots=0 AND hazards.subscriptions=0
		AND hazards.nonclient_hazards=0
		AND marker.row_count=1 AND marker.version=55 AND NOT marker.dirty
		AND EXISTS (SELECT 1 FROM signal_self AS s JOIN expected_session AS e
		 ON e.slot_name='migration_driver' AND s.pid=e.pid
		 AND s.backend_start=e.backend_start AND s.application_name=e.application_name
		 AND s.session_user_name=e.role_name AND s.current_user_name=e.role_name
		 AND s.datid=e.database_oid AND s.datname=e.database_name) AS safe_to_signal
	FROM catalog_gate CROSS JOIN control CROSS JOIN state CROSS JOIN hazards CROSS JOIN marker
)
SELECT
	(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
		'database_oid',oid::bigint,'database_name',datname,'database_owner',owner_name,
		'allow_connections',datallowconn,'is_template',datistemplate)
	 ORDER BY datname COLLATE "C",oid) FROM database_roster) AS database_roster,
	(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
		'name',slot_name,'pid',pid,'backend_start',backend_start,
		'application_name',application_name,'role_name',usename,
		'database_oid',datid::bigint,'database_name',datname)
	 ORDER BY slot_name COLLATE "C") FROM observed_allowlist) AS allowlisted_sessions,
	s.pid::bigint,s.backend_start,s.application_name::text,s.session_user_name,
	s.current_user_name,s.datid::bigint,s.datname::text,control.system_identifier,
	state.server_version_number,state.in_recovery,state.transaction_isolation,
	state.transaction_read_only,state.synchronous_commit,state.observed_at,
	state.max_prepared_transactions,state.max_worker_processes,state.max_parallel_workers,
	state.max_parallel_maintenance_workers,state.max_parallel_workers_per_gather,
	state.max_wal_senders,state.max_replication_slots,state.autovacuum,state.autovacuum_max_workers,
	state.shared_preload_libraries,state.session_preload_libraries,state.local_preload_libraries,
	state.archive_mode,state.track_activities,
	marker.row_count,marker.version,marker.dirty,
	hazards.prepared_xacts,hazards.replication_slots,hazards.subscriptions,hazards.nonclient_hazards,
	(SELECT pg_catalog.count(*)::bigint FROM activity WHERE backend_type='client backend') AS client_backends,
	(SELECT pg_catalog.count(*)::bigint FROM candidates) AS candidates,
	(SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_object(
		'pid',pid,'backend_start',backend_start,'application_name',application_name,
		'role_oid',usesysid::bigint,'role_name',usename,
		'database_oid',datid::bigint,'database_name',datname)
	 ORDER BY pid,backend_start,application_name COLLATE "C") FROM candidates) AS candidate_fingerprints,
	gate.safe_to_signal,
	((SELECT pg_catalog.count(*) FROM activity WHERE backend_type='client backend')=6
	 AND (SELECT pg_catalog.count(*) FROM candidates)=0) AS activity_exact_six
FROM signal_self AS s CROSS JOIN control CROSS JOIN state CROSS JOIN hazards CROSS JOIN marker CROSS JOIN gate`

// The signal statement re-reads every safety fact and matches the complete
// candidate fingerprint immediately before calling pg_terminate_backend. A
// disappeared or changed candidate is reported as matched=0 and is never
// signalled. The 5000ms server-side join is part of the frozen statement.
const schema56PostgresClusterBackendDrainSignalSQL = `
WITH snapshot AS MATERIALIZED (SELECT pg_catalog.pg_stat_clear_snapshot()),
control AS MATERIALIZED (
	SELECT system_identifier::text AS system_identifier FROM pg_catalog.pg_control_system()
), signal_self AS MATERIALIZED (
	SELECT a.pid,a.backend_start,a.application_name,session_user::text AS session_user_name,
		current_user::text AS current_user_name,a.datid,a.datname
	FROM pg_catalog.pg_stat_activity AS a CROSS JOIN snapshot
	WHERE a.pid=pg_catalog.pg_backend_pid() AND a.backend_type='client backend'
), state AS MATERIALIZED (
	SELECT pg_catalog.current_setting('server_version_num')::integer AS server_version_number,
		pg_catalog.pg_is_in_recovery() AS in_recovery,
		pg_catalog.current_setting('transaction_isolation')::text AS transaction_isolation,
		(pg_catalog.current_setting('transaction_read_only')='on') AS transaction_read_only,
		pg_catalog.current_setting('synchronous_commit')::text AS synchronous_commit,
		pg_catalog.clock_timestamp() AS observed_at,
		pg_catalog.current_setting('max_prepared_transactions')::integer AS max_prepared_transactions,
		pg_catalog.current_setting('max_worker_processes')::integer AS max_worker_processes,
		pg_catalog.current_setting('max_parallel_workers')::integer AS max_parallel_workers,
		pg_catalog.current_setting('max_parallel_maintenance_workers')::integer AS max_parallel_maintenance_workers,
		pg_catalog.current_setting('max_parallel_workers_per_gather')::integer AS max_parallel_workers_per_gather,
		pg_catalog.current_setting('max_wal_senders')::integer AS max_wal_senders,
		pg_catalog.current_setting('max_replication_slots')::integer AS max_replication_slots,
		(pg_catalog.current_setting('autovacuum')='on') AS autovacuum,
		pg_catalog.current_setting('shared_preload_libraries')::text AS shared_preload_libraries,
		pg_catalog.current_setting('session_preload_libraries')::text AS session_preload_libraries,
		pg_catalog.current_setting('local_preload_libraries')::text AS local_preload_libraries,
		pg_catalog.current_setting('archive_mode')::text AS archive_mode,
		(pg_catalog.current_setting('track_activities')='on') AS track_activities
), expected_database(database_oid,database_name,owner_name,is_template) AS (VALUES
	($2::oid,$3::name,$4::name,$5::boolean),($6::oid,$7::name,$8::name,$9::boolean),
	($10::oid,$11::name,$12::name,$13::boolean),($14::oid,$15::name,$16::name,$17::boolean)
), database_roster AS MATERIALIZED (
	SELECT d.oid,d.datname,r.rolname AS owner_name,d.datallowconn,d.datistemplate
	FROM pg_catalog.pg_database AS d JOIN pg_catalog.pg_roles AS r ON r.oid=d.datdba CROSS JOIN snapshot
), expected_session(slot_name,pid,backend_start,application_name,role_name,database_oid,database_name) AS (VALUES
	($18::text,$19::integer,$20::timestamptz,$21::text,$22::name,$23::oid,$24::name),
	($25::text,$26::integer,$27::timestamptz,$28::text,$29::name,$30::oid,$31::name),
	($32::text,$33::integer,$34::timestamptz,$35::text,$36::name,$37::oid,$38::name),
	($39::text,$40::integer,$41::timestamptz,$42::text,$43::name,$44::oid,$45::name),
	($46::text,$47::integer,$48::timestamptz,$49::text,$50::name,$51::oid,$52::name),
	($53::text,$54::integer,$55::timestamptz,$56::text,$57::name,$58::oid,$59::name)
), activity AS MATERIALIZED (
	SELECT a.pid,a.backend_start,a.application_name,a.usesysid,a.usename,a.datid,a.datname,a.backend_type
	FROM pg_catalog.pg_stat_activity AS a CROSS JOIN snapshot
), observed_allowlist AS MATERIALIZED (
	SELECT e.slot_name,COALESCE(a.pid=e.pid AND a.backend_start=e.backend_start
		AND a.application_name=e.application_name AND a.usename=e.role_name
		AND a.datid=e.database_oid AND a.datname=e.database_name
		AND a.backend_type='client backend',false) AS exact_match
	FROM expected_session AS e LEFT JOIN activity AS a ON a.pid=e.pid
), catalog_gate AS MATERIALIZED (
	SELECT pg_catalog.count(*)=4 AND pg_catalog.bool_and(NOT d.datallowconn)
		AND pg_catalog.bool_and(EXISTS (SELECT 1 FROM expected_database AS e
		 WHERE e.database_oid=d.oid AND e.database_name=d.datname
		 AND e.owner_name=d.owner_name AND e.is_template=d.datistemplate)) AS exact
	FROM database_roster AS d
), marker AS MATERIALIZED (
	SELECT pg_catalog.count(*)::bigint AS row_count,
		COALESCE(pg_catalog.max(version)::bigint,-1) AS version,
		COALESCE(pg_catalog.bool_or(dirty),true) AS dirty FROM public.schema_migrations
), hazards AS MATERIALIZED (
	SELECT (SELECT pg_catalog.count(*)::bigint FROM pg_catalog.pg_prepared_xacts) AS prepared_xacts,
		(SELECT pg_catalog.count(*)::bigint FROM pg_catalog.pg_replication_slots) AS replication_slots,
		(SELECT pg_catalog.count(*)::bigint FROM pg_catalog.pg_subscription) AS subscriptions,
		(SELECT pg_catalog.count(*)::bigint FROM activity AS a WHERE a.backend_type<>'client backend'
		 AND (a.backend_type NOT IN ('autovacuum launcher','background writer','checkpointer','walwriter')
		      OR a.datid IS NOT NULL OR a.datname IS NOT NULL)) AS nonclient_hazards
), exact_candidate AS MATERIALIZED (
	SELECT a.pid,a.backend_start,a.application_name,a.usesysid,a.usename,a.datid,a.datname
	FROM activity AS a
	WHERE a.pid=$60::integer AND a.backend_start=$61::timestamptz
	  AND a.application_name=$62::text AND a.usesysid=$63::oid AND a.usename=$64::name
	  AND a.datid=$65::oid AND a.datname=$66::name AND a.backend_type='client backend'
	  AND NOT EXISTS (SELECT 1 FROM expected_session AS e
	    WHERE e.pid=a.pid AND e.backend_start=a.backend_start
	      AND e.application_name=a.application_name AND e.role_name=a.usename
	      AND e.database_oid=a.datid AND e.database_name=a.datname)
), gate AS MATERIALIZED (
	SELECT catalog_gate.exact
		AND (SELECT pg_catalog.count(*)=6 AND pg_catalog.bool_and(exact_match) FROM observed_allowlist)
		AND control.system_identifier=$1::text
		AND state.server_version_number/10000=16 AND NOT state.in_recovery
		AND state.transaction_isolation='read committed' AND NOT state.transaction_read_only
		AND state.synchronous_commit='on' AND state.max_prepared_transactions=0
		AND state.max_worker_processes=0 AND state.max_parallel_workers=0
		AND state.max_parallel_maintenance_workers=0 AND state.max_parallel_workers_per_gather=0
		AND state.max_wal_senders=0 AND state.max_replication_slots=0 AND NOT state.autovacuum
		AND state.shared_preload_libraries='' AND state.session_preload_libraries=''
		AND state.local_preload_libraries='' AND state.archive_mode='off' AND state.track_activities
		AND marker.row_count=1 AND marker.version=55 AND NOT marker.dirty
		AND hazards.prepared_xacts=0 AND hazards.replication_slots=0
		AND hazards.subscriptions=0 AND hazards.nonclient_hazards=0
		AND EXISTS (SELECT 1 FROM signal_self AS s JOIN expected_session AS e
		 ON e.slot_name='migration_driver' AND s.pid=e.pid AND s.backend_start=e.backend_start
		 AND s.application_name=e.application_name AND s.session_user_name=e.role_name
		 AND s.current_user_name=e.role_name AND s.datid=e.database_oid AND s.datname=e.database_name)
		AS safe_to_signal
	FROM catalog_gate CROSS JOIN control CROSS JOIN state CROSS JOIN marker CROSS JOIN hazards
), termination AS MATERIALIZED (
	SELECT c.pid,pg_catalog.pg_terminate_backend(c.pid,5000::bigint) AS terminated
	FROM exact_candidate AS c CROSS JOIN gate WHERE gate.safe_to_signal
)
SELECT $60::bigint,$61::timestamptz,$62::text,$63::bigint,$64::text,$65::bigint,$66::text,
	s.pid::bigint,s.backend_start,s.application_name::text,s.session_user_name,s.current_user_name,
	s.datid::bigint,s.datname::text,control.system_identifier,
	state.server_version_number,state.in_recovery,state.transaction_isolation,
	state.transaction_read_only,state.synchronous_commit,state.observed_at,
	(SELECT pg_catalog.count(*)::bigint FROM exact_candidate) AS matched,
	(SELECT pg_catalog.count(*)::bigint FROM termination) AS termination_attempts,
	(SELECT pg_catalog.count(*)::bigint FROM termination WHERE terminated IS DISTINCT FROM true) AS termination_failures,
	gate.safe_to_signal
FROM signal_self AS s CROSS JOIN control CROSS JOIN state CROSS JOIN gate`

func schema56PostgresClusterBackendDrainApply(
	ctx context.Context,
	input schema56PostgresClusterBackendDrainInput,
	executor schema56PostgresClusterBackendDrainExecutor,
) (schema56PostgresClusterBackendDrainReceipt, error) {
	if err := schema56PostgresClusterBackendDrainValidateAdmission(input.ClusterAdmissionFenceReceipt); err != nil {
		return schema56PostgresClusterBackendDrainReceipt{}, ErrSchema56PostgresClusterBackendDrainInput
	}
	if ctx == nil || schema56PostgresClusterBackendDrainNil(executor) ||
		schema56PostgresClusterBackendDrainValidateInput(input) != nil {
		return schema56PostgresClusterBackendDrainReceipt{}, schema56PostgresClusterBackendDrainFailure("post-admission input")
	}
	drainCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), schema56PostgresClusterBackendDrainTotalTimeout)
	defer cancel()
	arguments := schema56PostgresClusterBackendDrainArguments(input)
	var zero []schema56PostgresClusterBackendDrainZeroEvidence
	var previousAfter []schema56PostgresClusterBackendDrainLiveSession
	for {
		before, err := executor.ReadFreshAllowlistedSessions(drainCtx)
		if err != nil {
			return schema56PostgresClusterBackendDrainReceipt{}, schema56PostgresClusterBackendDrainFailure("pre-round identities")
		}
		before, err = schema56PostgresClusterBackendDrainValidateLiveSessions(input, before, time.Time{})
		if err != nil || (previousAfter != nil && !schema56PostgresClusterBackendDrainLiveSequence(previousAfter, before)) {
			return schema56PostgresClusterBackendDrainReceipt{}, schema56PostgresClusterBackendDrainFailure("pre-round identities")
		}

		observation, observeErr := executor.ObserveFreshClusterBackendDrainRound(
			drainCtx,
			schema56PostgresClusterBackendDrainObserveSQL,
			arguments...,
		)
		if observeErr != nil {
			after, afterErr := schema56PostgresClusterBackendDrainReadAndValidateAfter(
				drainCtx, input, executor, before, time.Time{},
			)
			if afterErr != nil {
				return schema56PostgresClusterBackendDrainReceipt{}, schema56PostgresClusterBackendDrainFailure("post-observe identities")
			}
			previousAfter = after
			zero = zero[:0]
			if err := executor.WaitForNextClusterBackendDrainRound(drainCtx, schema56PostgresClusterBackendDrainPollInterval); err != nil {
				return schema56PostgresClusterBackendDrainReceipt{}, schema56PostgresClusterBackendDrainFailure("bounded wait")
			}
			continue
		}
		if schema56PostgresClusterBackendDrainValidateObservationFacts(input, observation) != nil ||
			!schema56PostgresClusterBackendDrainObservedStrictlyAfter(before, observation.SignalObservedAt) {
			return schema56PostgresClusterBackendDrainReceipt{}, schema56PostgresClusterBackendDrainFailure("fresh round assertion")
		}

		if observation.CandidateBackends > 0 {
			lastSignalAt := observation.SignalObservedAt
			signalUnknown := false
			signalBoundary := before
			for _, candidate := range observation.Candidates {
				// pg_stat_activity cannot attest current_user after SET ROLE.
				// Therefore every individual destructive statement is enclosed
				// by five direct, strictly fresh self-attestations.
				signalBefore, signalBeforeErr := schema56PostgresClusterBackendDrainReadAndValidateAfter(
					drainCtx, input, executor, signalBoundary, lastSignalAt,
				)
				if signalBeforeErr != nil {
					return schema56PostgresClusterBackendDrainReceipt{}, schema56PostgresClusterBackendDrainFailure("pre-signal identities")
				}
				signalArguments := schema56PostgresClusterBackendDrainSignalArguments(arguments, candidate)
				signal, signalErr := executor.SignalExactClusterBackendCandidate(
					drainCtx,
					schema56PostgresClusterBackendDrainSignalSQL,
					signalArguments...,
				)
				signalTime := time.Time{}
				if signalErr != nil ||
					schema56PostgresClusterBackendDrainValidateSignal(input, candidate, lastSignalAt, signal) != nil ||
					!schema56PostgresClusterBackendDrainObservedStrictlyAfter(signalBefore, signal.SignalObservedAt) {
					// The statement may already have signalled a backend even when
					// its decoded result is malformed. Treat this exactly like an
					// unknown driver result and force post-live plus fresh truth.
					signalUnknown = true
				} else {
					signalTime = signal.SignalObservedAt
					lastSignalAt = signalTime
				}
				signalAfter, signalAfterErr := schema56PostgresClusterBackendDrainReadAndValidateAfter(
					drainCtx, input, executor, signalBefore, signalTime,
				)
				if signalAfterErr != nil {
					return schema56PostgresClusterBackendDrainReceipt{}, schema56PostgresClusterBackendDrainFailure("post-signal identities")
				}
				signalBoundary = signalAfter
				if signalUnknown {
					break
				}
			}

			postSignal := signalBoundary
			fresh, freshErr := executor.ObserveFreshClusterBackendDrainRound(
				drainCtx,
				schema56PostgresClusterBackendDrainObserveSQL,
				arguments...,
			)
			freshAt := time.Time{}
			if freshErr == nil {
				freshAt = fresh.SignalObservedAt
				if schema56PostgresClusterBackendDrainValidateObservationFacts(input, fresh) != nil ||
					!schema56PostgresClusterBackendDrainObservedStrictlyAfter(postSignal, freshAt) {
					return schema56PostgresClusterBackendDrainReceipt{}, schema56PostgresClusterBackendDrainFailure("post-signal fresh assertion")
				}
			}
			finalAfter, finalAfterErr := schema56PostgresClusterBackendDrainReadAndValidateAfter(
				drainCtx, input, executor, postSignal, freshAt,
			)
			if finalAfterErr != nil {
				return schema56PostgresClusterBackendDrainReceipt{}, schema56PostgresClusterBackendDrainFailure("post-signal final identities")
			}
			previousAfter = finalAfter
			zero = zero[:0]
			_ = signalUnknown // Unknown and known signal rounds are both non-zero evidence.
			if err := executor.WaitForNextClusterBackendDrainRound(drainCtx, schema56PostgresClusterBackendDrainPollInterval); err != nil {
				return schema56PostgresClusterBackendDrainReceipt{}, schema56PostgresClusterBackendDrainFailure("bounded wait")
			}
			continue
		}

		after, afterErr := schema56PostgresClusterBackendDrainReadAndValidateAfter(
			drainCtx, input, executor, before, observation.SignalObservedAt,
		)
		if afterErr != nil {
			return schema56PostgresClusterBackendDrainReceipt{}, schema56PostgresClusterBackendDrainFailure("post-zero identities")
		}
		previousAfter = after
		if schema56PostgresClusterBackendDrainValidateObservation(input, observation, before, after) != nil {
			return schema56PostgresClusterBackendDrainReceipt{}, schema56PostgresClusterBackendDrainFailure("zero round assertion")
		}
		if observation.CandidateBackends == 0 {
			zero = append(zero, schema56PostgresClusterBackendDrainZeroEvidence{
				ObservedAt:  observation.SignalObservedAt,
				FactsSHA256: schema56PostgresClusterBackendDrainRoundHash(before, observation, nil, after),
			})
			if len(zero) == schema56PostgresClusterBackendDrainZeroRounds {
				receipt := schema56PostgresClusterBackendDrainNewReceipt(input, zero)
				if schema56PostgresClusterBackendDrainValidateReceipt(receipt) != nil {
					return schema56PostgresClusterBackendDrainReceipt{}, schema56PostgresClusterBackendDrainFailure("receipt")
				}
				return receipt, nil
			}
		}
		if err := executor.WaitForNextClusterBackendDrainRound(drainCtx, schema56PostgresClusterBackendDrainPollInterval); err != nil {
			return schema56PostgresClusterBackendDrainReceipt{}, schema56PostgresClusterBackendDrainFailure("bounded wait")
		}
	}
}

func schema56PostgresClusterBackendDrainValidateAdmission(receipt schema56PostgresClusterAdmissionFenceReceipt) error {
	if schema56PostgresClusterAdmissionFenceValidateReceipt(receipt) != nil {
		return ErrSchema56PostgresClusterBackendDrainInput
	}
	outcome, err := receipt.outcome()
	if err != nil || outcome != schema56PostgresClusterAdmissionFenceKnownCommitted {
		return ErrSchema56PostgresClusterBackendDrainInput
	}
	return nil
}

func schema56PostgresClusterBackendDrainValidateInput(input schema56PostgresClusterBackendDrainInput) error {
	r := input.ClusterAdmissionFenceReceipt
	if schema56PostgresClusterBackendDrainValidateAdmission(r) != nil {
		return ErrSchema56PostgresClusterBackendDrainInput
	}
	sessions, err := schema56PostgresClusterBackendDrainExpectedSessions(input)
	if err != nil || len(sessions) != 6 {
		return ErrSchema56PostgresClusterBackendDrainInput
	}
	target := r.targetConnectionFenceReceipt
	for _, identity := range []postgresControlSessionIdentity{input.OuterOperationLock, input.MigrationDriver} {
		if identity.DatabaseOID != target.targetDatabaseOID || identity.DatabaseName != target.targetDatabaseName ||
			identity.SessionUser != target.targetDatabaseOwner || identity.CurrentUser != target.targetDatabaseOwner ||
			identity.ClusterSystemIdentifier != r.clusterSystemIdentifier {
			return ErrSchema56PostgresClusterBackendDrainInput
		}
	}
	return nil
}

func schema56PostgresClusterBackendDrainExpectedSessions(input schema56PostgresClusterBackendDrainInput) ([]postgresControlSessionIdentity, error) {
	r := input.ClusterAdmissionFenceReceipt
	set, err := newPostgresControlSessionSet(input.OuterOperationLock, input.MigrationDriver, r.preflightControlA, r.preflightControlB, r.clusterControl)
	if err != nil || set.require(postgresControlSessionOuterOperationLock, postgresControlSessionMigrationDriver,
		postgresControlSessionPreflightControlA, postgresControlSessionPreflightControlB, postgresControlSessionClusterControl) != nil {
		return nil, ErrSchema56PostgresClusterBackendDrainInput
	}
	if input.HostAdminSession == (postgresControlSessionIdentity{}) || input.HostAdminSessionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateOptionalHostAdminSessionCandidate(
			input.HostAdminSession,
			input.HostAdminSessionSHA256,
			r.clusterSystemIdentifier,
			r.targetConnectionFenceReceipt.targetDatabaseOID,
			r.targetConnectionFenceReceipt.targetDatabaseName,
		) != nil {
		return nil, ErrSchema56PostgresClusterBackendDrainInput
	}
	sessions := append(set.all(), input.HostAdminSession)
	seenPID := make(map[int32]struct{}, len(sessions))
	for _, identity := range sessions {
		if _, duplicate := seenPID[identity.PID]; duplicate {
			return nil, ErrSchema56PostgresClusterBackendDrainInput
		}
		seenPID[identity.PID] = struct{}{}
	}
	sort.Slice(sessions, func(i, j int) bool { return sessions[i].Name < sessions[j].Name })
	return sessions, nil
}

func schema56PostgresClusterBackendDrainValidateLiveSessions(input schema56PostgresClusterBackendDrainInput, live []schema56PostgresClusterBackendDrainLiveSession, notBefore time.Time) ([]schema56PostgresClusterBackendDrainLiveSession, error) {
	expected, err := schema56PostgresClusterBackendDrainExpectedSessions(input)
	if err != nil || len(live) != 6 {
		return nil, ErrSchema56PostgresClusterBackendDrainFailStopped
	}
	copyLive := append([]schema56PostgresClusterBackendDrainLiveSession(nil), live...)
	sort.Slice(copyLive, func(i, j int) bool { return copyLive[i].Identity.Name < copyLive[j].Identity.Name })
	minimum := input.ClusterAdmissionFenceReceipt.clusterObserved
	if input.ClusterAdmissionFenceReceipt.preflightAObserved.After(minimum) {
		minimum = input.ClusterAdmissionFenceReceipt.preflightAObserved
	}
	if notBefore.After(minimum) {
		minimum = notBefore
	}
	for i := range copyLive {
		if !schema56DatabaseConnectionFenceSameIdentity(copyLive[i].Identity, expected[i]) ||
			schema56DatabaseConnectionFenceValidateReadiness(copyLive[i].Readiness) != nil ||
			copyLive[i].MaxParallelWorkersPerGather != 0 || copyLive[i].ObservedAt.IsZero() || !copyLive[i].ObservedAt.After(minimum) {
			return nil, ErrSchema56PostgresClusterBackendDrainFailStopped
		}
	}
	return copyLive, nil
}

func schema56PostgresClusterBackendDrainLiveSequence(before, after []schema56PostgresClusterBackendDrainLiveSession) bool {
	if len(before) != 6 || len(after) != 6 {
		return false
	}
	for i := range before {
		if !schema56DatabaseConnectionFenceSameIdentity(before[i].Identity, after[i].Identity) || !after[i].ObservedAt.After(before[i].ObservedAt) {
			return false
		}
	}
	return true
}

func schema56PostgresClusterBackendDrainObservedStrictlyAfter(
	live []schema56PostgresClusterBackendDrainLiveSession,
	observedAt time.Time,
) bool {
	if observedAt.IsZero() || len(live) != 6 {
		return false
	}
	for _, session := range live {
		if !observedAt.After(session.ObservedAt) {
			return false
		}
	}
	return true
}

func schema56PostgresClusterBackendDrainReadAndValidateAfter(
	ctx context.Context,
	input schema56PostgresClusterBackendDrainInput,
	executor schema56PostgresClusterBackendDrainExecutor,
	before []schema56PostgresClusterBackendDrainLiveSession,
	notBefore time.Time,
) ([]schema56PostgresClusterBackendDrainLiveSession, error) {
	after, err := executor.ReadFreshAllowlistedSessions(ctx)
	if err != nil {
		return nil, ErrSchema56PostgresClusterBackendDrainFailStopped
	}
	after, err = schema56PostgresClusterBackendDrainValidateLiveSessions(input, after, notBefore)
	if err != nil || !schema56PostgresClusterBackendDrainLiveSequence(before, after) {
		return nil, ErrSchema56PostgresClusterBackendDrainFailStopped
	}
	return after, nil
}

func schema56PostgresClusterBackendDrainValidateObservationFacts(
	input schema56PostgresClusterBackendDrainInput,
	observation schema56PostgresClusterBackendDrainObservation,
) error {
	r := input.ClusterAdmissionFenceReceipt
	profile := observation.Profile
	if !schema56DatabaseConnectionFenceSameIdentity(observation.SignalIdentity, input.MigrationDriver) ||
		schema56DatabaseConnectionFenceValidateReadiness(observation.SignalReadiness) != nil || observation.SignalObservedAt.IsZero() ||
		observation.ClusterSystemIdentifier != r.clusterSystemIdentifier ||
		profile.MaxPreparedTransactions != 0 || profile.MaxWorkerProcesses != 0 ||
		profile.MaxParallelWorkers != 0 || profile.MaxParallelMaintenanceWorkers != 0 ||
		profile.MaxParallelWorkersPerGather != 0 || profile.MaxWALSenders != 0 ||
		profile.MaxReplicationSlots != 0 || profile.Autovacuum || profile.AutovacuumMaxWorkers <= 0 ||
		profile.SharedPreloadLibraries != "" || profile.SessionPreloadLibraries != "" ||
		profile.LocalPreloadLibraries != "" || profile.ArchiveMode != "off" || !profile.TrackActivities ||
		observation.MarkerRowCount != 1 || observation.MarkerVersion != 55 || observation.MarkerDirty ||
		observation.PreparedTransactions != 0 || observation.ReplicationSlots != 0 || observation.Subscriptions != 0 || observation.NonClientHazards != 0 ||
		observation.ClientBackendCount < 6 || observation.CandidateBackends < 0 || observation.ClientBackendCount != 6+observation.CandidateBackends ||
		int64(len(observation.Candidates)) != observation.CandidateBackends || !observation.SafeToSignal ||
		observation.ActivityExactSix != (observation.CandidateBackends == 0) {
		return ErrSchema56PostgresClusterBackendDrainFailStopped
	}
	if !schema56PostgresClusterAdmissionFenceSameRows(observation.DatabaseRoster, r.finalRoster) || len(observation.AllowlistedSessions) != 6 {
		return ErrSchema56PostgresClusterBackendDrainFailStopped
	}
	expected, _ := schema56PostgresClusterBackendDrainExpectedSessions(input)
	for i, row := range observation.AllowlistedSessions {
		want := expected[i]
		if row.Name != want.Name || row.PID != want.PID || !row.BackendStart.Equal(want.BackendStart) || row.ApplicationName != want.ApplicationName || row.RoleName != want.SessionUser || row.DatabaseOID != want.DatabaseOID || row.DatabaseName != want.DatabaseName {
			return ErrSchema56PostgresClusterBackendDrainFailStopped
		}
	}
	seenCandidatePID := make(map[int32]struct{}, len(observation.Candidates))
	for index, candidate := range observation.Candidates {
		if candidate.PID <= 0 || candidate.BackendStart.IsZero() || candidate.RoleOID == 0 ||
			candidate.RoleName == "" || candidate.DatabaseOID == 0 || candidate.DatabaseName == "" {
			return ErrSchema56PostgresClusterBackendDrainFailStopped
		}
		if _, duplicate := seenCandidatePID[candidate.PID]; duplicate {
			return ErrSchema56PostgresClusterBackendDrainFailStopped
		}
		seenCandidatePID[candidate.PID] = struct{}{}
		if index > 0 && candidate.PID <= observation.Candidates[index-1].PID {
			return ErrSchema56PostgresClusterBackendDrainFailStopped
		}
		for _, identity := range expected {
			if candidate.PID == identity.PID {
				return ErrSchema56PostgresClusterBackendDrainFailStopped
			}
		}
	}
	return nil
}

func schema56PostgresClusterBackendDrainValidateObservation(
	input schema56PostgresClusterBackendDrainInput,
	observation schema56PostgresClusterBackendDrainObservation,
	before, after []schema56PostgresClusterBackendDrainLiveSession,
) error {
	if schema56PostgresClusterBackendDrainValidateObservationFacts(input, observation) != nil {
		return ErrSchema56PostgresClusterBackendDrainFailStopped
	}
	for _, live := range before {
		if !observation.SignalObservedAt.After(live.ObservedAt) {
			return ErrSchema56PostgresClusterBackendDrainFailStopped
		}
	}
	for _, live := range after {
		if !live.ObservedAt.After(observation.SignalObservedAt) {
			return ErrSchema56PostgresClusterBackendDrainFailStopped
		}
	}
	return nil
}

func schema56PostgresClusterBackendDrainValidateSignal(
	input schema56PostgresClusterBackendDrainInput,
	expected schema56PostgresClusterBackendDrainCandidate,
	notBefore time.Time,
	observation schema56PostgresClusterBackendDrainSignalObservation,
) error {
	if !schema56PostgresClusterBackendDrainSameCandidate(observation.Candidate, expected) ||
		!schema56DatabaseConnectionFenceSameIdentity(observation.SignalIdentity, input.MigrationDriver) ||
		schema56DatabaseConnectionFenceValidateReadiness(observation.SignalReadiness) != nil ||
		observation.ClusterSystemIdentifier != input.ClusterAdmissionFenceReceipt.clusterSystemIdentifier ||
		!observation.SignalObservedAt.After(notBefore) || !observation.SafeToSignal ||
		observation.Matched < 0 || observation.Matched > 1 ||
		observation.TerminationAttempts != observation.Matched || observation.TerminationFailures != 0 {
		return ErrSchema56PostgresClusterBackendDrainFailStopped
	}
	return nil
}

func schema56PostgresClusterBackendDrainSameCandidate(
	left, right schema56PostgresClusterBackendDrainCandidate,
) bool {
	return left.PID == right.PID &&
		left.BackendStart.Equal(right.BackendStart) &&
		left.ApplicationName == right.ApplicationName &&
		left.RoleOID == right.RoleOID &&
		left.RoleName == right.RoleName &&
		left.DatabaseOID == right.DatabaseOID &&
		left.DatabaseName == right.DatabaseName
}

func schema56PostgresClusterBackendDrainArguments(input schema56PostgresClusterBackendDrainInput) []any {
	r := input.ClusterAdmissionFenceReceipt
	args := []any{r.clusterSystemIdentifier}
	for _, row := range r.finalRoster {
		args = append(args, int64(row.DatabaseOID), row.DatabaseName, row.DatabaseOwner, row.IsTemplate)
	}
	sessions, _ := schema56PostgresClusterBackendDrainExpectedSessions(input)
	for _, identity := range sessions {
		args = append(args, string(identity.Name), identity.PID, identity.BackendStart.UTC(), identity.ApplicationName, identity.SessionUser, int64(identity.DatabaseOID), identity.DatabaseName)
	}
	return args
}

func schema56PostgresClusterBackendDrainSignalArguments(
	base []any,
	candidate schema56PostgresClusterBackendDrainCandidate,
) []any {
	arguments := append([]any(nil), base...)
	return append(arguments, candidate.PID, candidate.BackendStart.UTC(), candidate.ApplicationName,
		int64(candidate.RoleOID), candidate.RoleName, int64(candidate.DatabaseOID), candidate.DatabaseName)
}

func schema56PostgresClusterBackendDrainRoundHash(
	before []schema56PostgresClusterBackendDrainLiveSession,
	observation schema56PostgresClusterBackendDrainObservation,
	signals []schema56PostgresClusterBackendDrainSignalObservation,
	after []schema56PostgresClusterBackendDrainLiveSession,
) [sha256.Size]byte {
	d := sha256.New()
	schema56PostgresClusterAdmissionFenceWriteString(d, "w2cpay/schema56/cluster-backend-drain/round/v2")
	for _, group := range [][]schema56PostgresClusterBackendDrainLiveSession{before, after} {
		for _, live := range group {
			schema56DatabaseConnectionFenceHashIdentity(func(v string) { schema56PostgresClusterAdmissionFenceWriteString(d, v) }, func(v uint64) { schema56PostgresClusterAdmissionFenceWriteUint64(d, v) }, live.Identity)
			schema56PostgresClusterAdmissionFenceWriteReadiness(d, live.Readiness)
			schema56PostgresClusterAdmissionFenceWriteString(d, live.ObservedAt.UTC().Format(time.RFC3339Nano))
			schema56PostgresClusterAdmissionFenceWriteUint64(d, uint64(live.MaxParallelWorkersPerGather))
		}
	}
	schema56PostgresClusterAdmissionFenceWriteRows(d, observation.DatabaseRoster)
	for _, row := range observation.AllowlistedSessions {
		schema56PostgresClusterAdmissionFenceWriteString(d, string(row.Name))
		schema56PostgresClusterAdmissionFenceWriteUint64(d, uint64(row.PID))
		schema56PostgresClusterAdmissionFenceWriteString(d, row.BackendStart.UTC().Format(time.RFC3339Nano))
		schema56PostgresClusterAdmissionFenceWriteString(d, row.ApplicationName)
		schema56PostgresClusterAdmissionFenceWriteString(d, row.RoleName)
		schema56PostgresClusterAdmissionFenceWriteUint64(d, uint64(row.DatabaseOID))
		schema56PostgresClusterAdmissionFenceWriteString(d, row.DatabaseName)
	}
	schema56DatabaseConnectionFenceHashIdentity(func(v string) { schema56PostgresClusterAdmissionFenceWriteString(d, v) }, func(v uint64) { schema56PostgresClusterAdmissionFenceWriteUint64(d, v) }, observation.SignalIdentity)
	schema56PostgresClusterAdmissionFenceWriteReadiness(d, observation.SignalReadiness)
	schema56PostgresClusterAdmissionFenceWriteString(d, observation.SignalObservedAt.UTC().Format(time.RFC3339Nano))
	schema56PostgresClusterAdmissionFenceWriteString(d, observation.ClusterSystemIdentifier)
	profile := observation.Profile
	for _, value := range []int32{profile.MaxPreparedTransactions, profile.MaxWorkerProcesses,
		profile.MaxParallelWorkers, profile.MaxParallelMaintenanceWorkers,
		profile.MaxParallelWorkersPerGather, profile.MaxWALSenders,
		profile.MaxReplicationSlots, profile.AutovacuumMaxWorkers} {
		schema56PostgresClusterAdmissionFenceWriteUint64(d, uint64(value))
	}
	schema56PostgresClusterAdmissionFenceWriteBool(d, profile.Autovacuum)
	for _, value := range []string{profile.SharedPreloadLibraries, profile.SessionPreloadLibraries,
		profile.LocalPreloadLibraries, profile.ArchiveMode} {
		schema56PostgresClusterAdmissionFenceWriteString(d, value)
	}
	schema56PostgresClusterAdmissionFenceWriteBool(d, profile.TrackActivities)
	for _, value := range []int64{observation.MarkerRowCount, observation.MarkerVersion,
		observation.PreparedTransactions, observation.ReplicationSlots, observation.Subscriptions,
		observation.NonClientHazards, observation.ClientBackendCount, observation.CandidateBackends} {
		schema56PostgresClusterAdmissionFenceWriteUint64(d, uint64(value))
	}
	schema56PostgresClusterAdmissionFenceWriteBool(d, observation.MarkerDirty)
	for _, candidate := range observation.Candidates {
		schema56PostgresClusterBackendDrainWriteCandidate(d, candidate)
	}
	schema56PostgresClusterAdmissionFenceWriteBool(d, observation.SafeToSignal)
	schema56PostgresClusterAdmissionFenceWriteBool(d, observation.ActivityExactSix)
	for _, signal := range signals {
		schema56PostgresClusterBackendDrainWriteCandidate(d, signal.Candidate)
		schema56DatabaseConnectionFenceHashIdentity(func(v string) { schema56PostgresClusterAdmissionFenceWriteString(d, v) }, func(v uint64) { schema56PostgresClusterAdmissionFenceWriteUint64(d, v) }, signal.SignalIdentity)
		schema56PostgresClusterAdmissionFenceWriteReadiness(d, signal.SignalReadiness)
		schema56PostgresClusterAdmissionFenceWriteString(d, signal.SignalObservedAt.UTC().Format(time.RFC3339Nano))
		schema56PostgresClusterAdmissionFenceWriteString(d, signal.ClusterSystemIdentifier)
		schema56PostgresClusterAdmissionFenceWriteUint64(d, uint64(signal.Matched))
		schema56PostgresClusterAdmissionFenceWriteUint64(d, uint64(signal.TerminationAttempts))
		schema56PostgresClusterAdmissionFenceWriteUint64(d, uint64(signal.TerminationFailures))
		schema56PostgresClusterAdmissionFenceWriteBool(d, signal.SafeToSignal)
	}
	return schema56PostgresClusterAdmissionFenceDigest(d)
}

func schema56PostgresClusterBackendDrainWriteCandidate(
	d interface{ Write([]byte) (int, error) },
	candidate schema56PostgresClusterBackendDrainCandidate,
) {
	schema56PostgresClusterAdmissionFenceWriteUint64(d, uint64(candidate.PID))
	schema56PostgresClusterAdmissionFenceWriteString(d, candidate.BackendStart.UTC().Format(time.RFC3339Nano))
	schema56PostgresClusterAdmissionFenceWriteString(d, candidate.ApplicationName)
	schema56PostgresClusterAdmissionFenceWriteUint64(d, uint64(candidate.RoleOID))
	schema56PostgresClusterAdmissionFenceWriteString(d, candidate.RoleName)
	schema56PostgresClusterAdmissionFenceWriteUint64(d, uint64(candidate.DatabaseOID))
	schema56PostgresClusterAdmissionFenceWriteString(d, candidate.DatabaseName)
}

func schema56PostgresClusterBackendDrainNewReceipt(input schema56PostgresClusterBackendDrainInput, evidence []schema56PostgresClusterBackendDrainZeroEvidence) schema56PostgresClusterBackendDrainReceipt {
	sessions, _ := schema56PostgresClusterBackendDrainExpectedSessions(input)
	r := schema56PostgresClusterBackendDrainReceipt{
		clusterAdmissionFenceReceipt: input.ClusterAdmissionFenceReceipt, outerOperationLock: input.OuterOperationLock, migrationDriver: input.MigrationDriver,
		hostAdminSession: input.HostAdminSession, hostAdminSessionSHA256: input.HostAdminSessionSHA256,
		databaseRoster: append([]schema56PostgresClusterAdmissionFenceDatabaseRow(nil), input.ClusterAdmissionFenceReceipt.finalRoster...), allowlistedSessions: append([]postgresControlSessionIdentity(nil), sessions...),
		observeQuerySHA256: sha256.Sum256([]byte(schema56PostgresClusterBackendDrainObserveSQL)), signalQuerySHA256: sha256.Sum256([]byte(schema56PostgresClusterBackendDrainSignalSQL)), classifierVersion: schema56PostgresClusterBackendDrainClassifierVersion,
		profileVersion: schema56PostgresClusterBackendDrainProfileVersion, confirmedFreshZeroRounds: schema56PostgresClusterBackendDrainZeroRounds,
	}
	copy(r.zeroEvidence[:], evidence)
	r.factsSHA256 = schema56PostgresClusterBackendDrainReceiptHash(r)
	return r
}

func schema56PostgresClusterBackendDrainValidateReceipt(receipt schema56PostgresClusterBackendDrainReceipt) error {
	input := schema56PostgresClusterBackendDrainInput{
		ClusterAdmissionFenceReceipt: receipt.clusterAdmissionFenceReceipt,
		OuterOperationLock:           receipt.outerOperationLock,
		MigrationDriver:              receipt.migrationDriver,
		HostAdminSession:             receipt.hostAdminSession,
		HostAdminSessionSHA256:       receipt.hostAdminSessionSHA256,
	}
	if schema56PostgresClusterBackendDrainValidateInput(input) != nil ||
		receipt.observeQuerySHA256 != sha256.Sum256([]byte(schema56PostgresClusterBackendDrainObserveSQL)) || receipt.signalQuerySHA256 != sha256.Sum256([]byte(schema56PostgresClusterBackendDrainSignalSQL)) || receipt.classifierVersion != schema56PostgresClusterBackendDrainClassifierVersion || receipt.profileVersion != schema56PostgresClusterBackendDrainProfileVersion || receipt.confirmedFreshZeroRounds != schema56PostgresClusterBackendDrainZeroRounds ||
		!schema56PostgresClusterAdmissionFenceSameRows(receipt.databaseRoster, receipt.clusterAdmissionFenceReceipt.finalRoster) {
		return ErrSchema56PostgresClusterBackendDrainReceipt
	}
	expected, err := schema56PostgresClusterBackendDrainExpectedSessions(input)
	if err != nil || len(receipt.allowlistedSessions) != 6 {
		return ErrSchema56PostgresClusterBackendDrainReceipt
	}
	for i := range expected {
		if !schema56DatabaseConnectionFenceSameIdentity(expected[i], receipt.allowlistedSessions[i]) {
			return ErrSchema56PostgresClusterBackendDrainReceipt
		}
	}
	var zero [sha256.Size]byte
	for i, evidence := range receipt.zeroEvidence {
		if evidence.ObservedAt.IsZero() || evidence.FactsSHA256 == zero ||
			(i > 0 && (!evidence.ObservedAt.After(receipt.zeroEvidence[i-1].ObservedAt) || evidence.FactsSHA256 == receipt.zeroEvidence[i-1].FactsSHA256)) {
			return ErrSchema56PostgresClusterBackendDrainReceipt
		}
	}
	if receipt.factsSHA256 == zero || receipt.factsSHA256 != schema56PostgresClusterBackendDrainReceiptHash(receipt) {
		return ErrSchema56PostgresClusterBackendDrainReceipt
	}
	return nil
}

func schema56PostgresClusterBackendDrainReceiptHash(receipt schema56PostgresClusterBackendDrainReceipt) [sha256.Size]byte {
	d := sha256.New()
	schema56PostgresClusterAdmissionFenceWriteString(d, "w2cpay/schema56/cluster-backend-drain/receipt/v2")
	_, _ = d.Write(receipt.clusterAdmissionFenceReceipt.factsSHA256[:])
	schema56DatabaseConnectionFenceHashIdentity(func(v string) { schema56PostgresClusterAdmissionFenceWriteString(d, v) }, func(v uint64) { schema56PostgresClusterAdmissionFenceWriteUint64(d, v) }, receipt.hostAdminSession)
	_, _ = d.Write(receipt.hostAdminSessionSHA256[:])
	_, _ = d.Write(receipt.observeQuerySHA256[:])
	_, _ = d.Write(receipt.signalQuerySHA256[:])
	schema56PostgresClusterAdmissionFenceWriteString(d, receipt.classifierVersion)
	schema56PostgresClusterAdmissionFenceWriteString(d, receipt.profileVersion)
	schema56PostgresClusterAdmissionFenceWriteRows(d, receipt.databaseRoster)
	for _, identity := range receipt.allowlistedSessions {
		schema56DatabaseConnectionFenceHashIdentity(func(v string) { schema56PostgresClusterAdmissionFenceWriteString(d, v) }, func(v uint64) { schema56PostgresClusterAdmissionFenceWriteUint64(d, v) }, identity)
	}
	for _, evidence := range receipt.zeroEvidence {
		schema56PostgresClusterAdmissionFenceWriteString(d, evidence.ObservedAt.UTC().Format(time.RFC3339Nano))
		_, _ = d.Write(evidence.FactsSHA256[:])
	}
	schema56PostgresClusterAdmissionFenceWriteUint64(d, uint64(receipt.confirmedFreshZeroRounds))
	schema56PostgresClusterAdmissionFenceWriteString(d, "drain-only:not-role-acl:not-stopped:not-forward:not-readmission:not-lease")
	return schema56PostgresClusterAdmissionFenceDigest(d)
}

func schema56PostgresClusterBackendDrainFailure(stage string) error {
	return &schema56PostgresClusterBackendDrainError{stage: stage}
}

func schema56PostgresClusterBackendDrainNil(value any) bool {
	if value == nil {
		return true
	}
	r := reflect.ValueOf(value)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return r.IsNil()
	default:
		return false
	}
}
