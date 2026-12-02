package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSchema56PostgresClusterBackendDrainSignalsThenRequiresTwoFreshZeroRounds(
	t *testing.T,
) {
	t.Parallel()
	input := schema56PostgresClusterBackendDrainValidInput(t)
	candidate := schema56PostgresClusterBackendDrainValidCandidate(input, 901)
	base := schema56PostgresClusterBackendDrainTestTime()
	executor := &schema56PostgresClusterBackendDrainExecutorFake{
		input: input,
		liveSessions: [][]schema56PostgresClusterBackendDrainLiveSession{
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(1*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(3*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(5*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(7*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(8*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(10*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(11*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(13*time.Second)),
		},
		observations: []schema56PostgresClusterBackendDrainObservation{
			schema56PostgresClusterBackendDrainValidObservation(input, base.Add(2*time.Second), candidate),
			schema56PostgresClusterBackendDrainValidObservation(input, base.Add(6*time.Second)),
			schema56PostgresClusterBackendDrainValidObservation(input, base.Add(9*time.Second)),
			schema56PostgresClusterBackendDrainValidObservation(input, base.Add(12*time.Second)),
		},
		signals: []schema56PostgresClusterBackendDrainSignalObservation{
			schema56PostgresClusterBackendDrainValidSignal(input, candidate, base.Add(4*time.Second)),
		},
	}

	receipt, err := schema56PostgresClusterBackendDrainApply(context.Background(), input, executor)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if err := schema56PostgresClusterBackendDrainValidateReceipt(receipt); err != nil {
		t.Fatalf("receipt: %v", err)
	}
	if executor.observeCalls != 4 || executor.signalCalls != 1 ||
		executor.liveCalls != 8 || executor.waitCalls != 2 {
		t.Fatalf("calls observe=%d signal=%d live=%d wait=%d", executor.observeCalls,
			executor.signalCalls, executor.liveCalls, executor.waitCalls)
	}
	if !receipt.zeroEvidence[0].ObservedAt.Equal(base.Add(9*time.Second)) ||
		!receipt.zeroEvidence[1].ObservedAt.Equal(base.Add(12*time.Second)) {
		t.Fatalf("signal/post-observe round counted as zero: %#v", receipt.zeroEvidence)
	}
}

func TestSchema56PostgresClusterBackendDrainUnknownSignalIsRescannedAndDoesNotCountZero(
	t *testing.T,
) {
	t.Parallel()
	input := schema56PostgresClusterBackendDrainValidInput(t)
	candidate := schema56PostgresClusterBackendDrainValidCandidate(input, 902)
	base := schema56PostgresClusterBackendDrainTestTime()
	executor := &schema56PostgresClusterBackendDrainExecutorFake{
		input: input,
		liveSessions: [][]schema56PostgresClusterBackendDrainLiveSession{
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(1*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(3*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(4*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(6*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(7*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(9*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(10*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(12*time.Second)),
		},
		observations: []schema56PostgresClusterBackendDrainObservation{
			schema56PostgresClusterBackendDrainValidObservation(input, base.Add(2*time.Second), candidate),
			schema56PostgresClusterBackendDrainValidObservation(input, base.Add(5*time.Second)),
			schema56PostgresClusterBackendDrainValidObservation(input, base.Add(8*time.Second)),
			schema56PostgresClusterBackendDrainValidObservation(input, base.Add(11*time.Second)),
		},
		signalErrors: []error{errors.New("unknown signal outcome: secret")},
	}
	receipt, err := schema56PostgresClusterBackendDrainApply(context.Background(), input, executor)
	if err != nil {
		t.Fatalf("unknown signal should recover by rescan: %v", err)
	}
	if !receipt.zeroEvidence[0].ObservedAt.Equal(base.Add(8*time.Second)) ||
		!receipt.zeroEvidence[1].ObservedAt.Equal(base.Add(11*time.Second)) {
		t.Fatalf("unknown signal round counted as zero: %#v", receipt.zeroEvidence)
	}
}

func TestSchema56PostgresClusterBackendDrainObserveUnknownResetsZeroStreak(t *testing.T) {
	t.Parallel()
	input := schema56PostgresClusterBackendDrainValidInput(t)
	base := schema56PostgresClusterBackendDrainTestTime()
	executor := &schema56PostgresClusterBackendDrainExecutorFake{
		input: input,
		liveSessions: [][]schema56PostgresClusterBackendDrainLiveSession{
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(1*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(3*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(4*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(5*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(6*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(8*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(9*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(11*time.Second)),
		},
		observations: []schema56PostgresClusterBackendDrainObservation{
			schema56PostgresClusterBackendDrainValidObservation(input, base.Add(2*time.Second)),
			{},
			schema56PostgresClusterBackendDrainValidObservation(input, base.Add(7*time.Second)),
			schema56PostgresClusterBackendDrainValidObservation(input, base.Add(10*time.Second)),
		},
		observeErrors: []error{nil, errors.New("unknown observe outcome")},
	}
	receipt, err := schema56PostgresClusterBackendDrainApply(context.Background(), input, executor)
	if err != nil {
		t.Fatal(err)
	}
	if executor.observeCalls != 4 || executor.waitCalls != 3 ||
		!receipt.zeroEvidence[0].ObservedAt.Equal(base.Add(7*time.Second)) {
		t.Fatalf("unknown observation did not reset zero streak: calls=%d/%d evidence=%#v",
			executor.observeCalls, executor.waitCalls, receipt.zeroEvidence)
	}
}

func TestSchema56PostgresClusterBackendDrainDetachesCallerCancellation(t *testing.T) {
	t.Parallel()
	input := schema56PostgresClusterBackendDrainValidInput(t)
	base := schema56PostgresClusterBackendDrainTestTime()
	type key struct{}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), key{}, "kept"))
	cancel()
	executor := schema56PostgresClusterBackendDrainTwoZeroExecutor(input, base)
	receipt, err := schema56PostgresClusterBackendDrainApply(ctx, input, executor)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema56PostgresClusterBackendDrainValidateReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	for index, observed := range executor.contexts {
		if executor.contextErrorsAtCall[index] != nil || observed.Value(key{}) != "kept" {
			t.Fatalf("detached context at call = err %v value %v", executor.contextErrorsAtCall[index], observed.Value(key{}))
		}
		deadline, ok := observed.Deadline()
		if !ok || time.Until(deadline) <= 0 || time.Until(deadline) > schema56PostgresClusterBackendDrainTotalTimeout {
			t.Fatalf("deadline=%v ok=%v", deadline, ok)
		}
	}
}

func TestSchema56PostgresClusterBackendDrainSQLArgumentsAndProfileAreFrozen(t *testing.T) {
	t.Parallel()
	for _, required := range []string{
		"pg_catalog.pg_stat_clear_snapshot()", "FROM pg_catalog.pg_database", "FROM pg_catalog.pg_stat_activity",
		"FROM pg_catalog.pg_prepared_xacts", "FROM pg_catalog.pg_replication_slots",
		"FROM pg_catalog.pg_subscription", "public.schema_migrations", "marker.version=55",
		"max_parallel_maintenance_workers", "NOT state.autovacuum", "a.usesysid",
		"candidate_fingerprints", "activity_exact_six",
	} {
		if !strings.Contains(schema56PostgresClusterBackendDrainObserveSQL, required) {
			t.Errorf("observe SQL missing %q", required)
		}
	}
	for _, required := range []string{
		"a.pid=$60::integer", "a.backend_start=$61::timestamptz", "a.application_name=$62::text",
		"a.usesysid=$63::oid", "a.usename=$64::name", "a.datid=$65::oid", "a.datname=$66::name",
		"pg_catalog.pg_terminate_backend(c.pid,5000::bigint)", "marker.version=55",
	} {
		if !strings.Contains(schema56PostgresClusterBackendDrainSignalSQL, required) {
			t.Errorf("signal SQL missing %q", required)
		}
	}
	for name, statement := range map[string]string{
		"observe": schema56PostgresClusterBackendDrainObserveSQL,
		"signal":  schema56PostgresClusterBackendDrainSignalSQL,
	} {
		upper := strings.ToUpper(statement)
		if strings.Contains(upper, "ALTER DATABASE") || strings.Contains(upper, "ALLOW_CONNECTIONS TRUE") {
			t.Fatalf("%s SQL contains re-admission", name)
		}
		if strings.Contains(statement, "WHERE a.datid=$1") || strings.Contains(statement, "WHERE a.datid = $1") {
			t.Fatalf("%s SQL has forbidden target-only filter", name)
		}
	}
	input := schema56PostgresClusterBackendDrainValidInput(t)
	baseArgs := schema56PostgresClusterBackendDrainArguments(input)
	if len(baseArgs) != 59 {
		t.Fatalf("base argument count=%d", len(baseArgs))
	}
	candidate := schema56PostgresClusterBackendDrainValidCandidate(input, 903)
	signalArgs := schema56PostgresClusterBackendDrainSignalArguments(baseArgs, candidate)
	if len(signalArgs) != 66 || signalArgs[59] != candidate.PID || signalArgs[62] != int64(candidate.RoleOID) {
		t.Fatalf("signal arguments=%#v", signalArgs)
	}
	baseArgs[0] = "tampered"
	if signalArgs[0] == "tampered" {
		t.Fatal("signal arguments alias caller base slice")
	}
}

func TestSchema56PostgresClusterBackendDrainRejectsInvalidPostAdmissionInput(t *testing.T) {
	t.Parallel()
	valid := schema56PostgresClusterBackendDrainValidInput(t)
	tests := []struct {
		name         string
		mutate       func(*schema56PostgresClusterBackendDrainInput)
		wantPreInput bool
	}{
		{name: "invalid admission", wantPreInput: true, mutate: func(v *schema56PostgresClusterBackendDrainInput) {
			v.ClusterAdmissionFenceReceipt.factsSHA256[0] ^= 0xff
		}},
		{name: "outer pid", mutate: func(v *schema56PostgresClusterBackendDrainInput) { v.OuterOperationLock.PID++ }},
		{name: "outer database", mutate: func(v *schema56PostgresClusterBackendDrainInput) { v.OuterOperationLock.DatabaseOID++ }},
		{name: "outer current user", mutate: func(v *schema56PostgresClusterBackendDrainInput) { v.OuterOperationLock.CurrentUser = "other" }},
		{name: "migration role", mutate: func(v *schema56PostgresClusterBackendDrainInput) { v.MigrationDriver.SessionUser = "other" }},
		{name: "migration cluster", mutate: func(v *schema56PostgresClusterBackendDrainInput) { v.MigrationDriver.ClusterSystemIdentifier = "999" }},
		{name: "session collision", mutate: func(v *schema56PostgresClusterBackendDrainInput) { v.MigrationDriver.PID = v.OuterOperationLock.PID }},
		{name: "host missing", mutate: func(v *schema56PostgresClusterBackendDrainInput) {
			v.HostAdminSession = postgresControlSessionIdentity{}
		}},
		{name: "host digest", mutate: func(v *schema56PostgresClusterBackendDrainInput) { v.HostAdminSessionSHA256[0] ^= 0xff }},
		{name: "host pid collision", mutate: func(v *schema56PostgresClusterBackendDrainInput) {
			v.HostAdminSession.PID = v.MigrationDriver.PID
			v.HostAdminSessionSHA256 = schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(v.HostAdminSession)
		}},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			input := valid
			test.mutate(&input)
			executor := &schema56PostgresClusterBackendDrainExecutorFake{input: input}
			_, err := schema56PostgresClusterBackendDrainApply(context.Background(), input, executor)
			if test.wantPreInput {
				if !errors.Is(err, ErrSchema56PostgresClusterBackendDrainInput) {
					t.Fatalf("error=%v", err)
				}
			} else if !errors.Is(err, ErrSchema56PostgresClusterBackendDrainFailStopped) {
				t.Fatalf("error=%v", err)
			}
			if executor.liveCalls != 0 || executor.observeCalls != 0 || executor.signalCalls != 0 {
				t.Fatalf("invalid input reached executor: %#v", executor)
			}
		})
	}
	var typedNil *schema56PostgresClusterBackendDrainExecutorFake
	if _, err := schema56PostgresClusterBackendDrainApply(context.Background(), valid, typedNil); !errors.Is(err, ErrSchema56PostgresClusterBackendDrainFailStopped) {
		t.Fatalf("typed nil error=%v", err)
	}
	if _, err := schema56PostgresClusterBackendDrainApply(nil, valid, schema56PostgresClusterBackendDrainTwoZeroExecutor(valid, schema56PostgresClusterBackendDrainTestTime())); !errors.Is(err, ErrSchema56PostgresClusterBackendDrainFailStopped) {
		t.Fatalf("nil context error=%v", err)
	}
}

func TestSchema56PostgresClusterBackendDrainRejectsSixSessionDrift(t *testing.T) {
	t.Parallel()
	input := schema56PostgresClusterBackendDrainValidInput(t)
	minimum := schema56PostgresClusterBackendDrainTestTime()
	tests := []struct {
		name   string
		mutate func([]schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession
	}{
		{name: "missing", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			return v[:5]
		}},
		{name: "extra", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			return append(v, v[0])
		}},
		{name: "pid", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			v[0].Identity.PID++
			return v
		}},
		{name: "backend start", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			v[0].Identity.BackendStart = v[0].Identity.BackendStart.Add(time.Second)
			return v
		}},
		{name: "application", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			v[0].Identity.ApplicationName += "x"
			return v
		}},
		{name: "session user", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			v[0].Identity.SessionUser = "other"
			return v
		}},
		{name: "current user", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			v[0].Identity.CurrentUser = "other"
			return v
		}},
		{name: "database", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			v[0].Identity.DatabaseOID++
			return v
		}},
		{name: "cluster", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			v[0].Identity.ClusterSystemIdentifier = "999"
			return v
		}},
		{name: "server", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			v[0].Readiness.ServerVersionNumber = 150000
			return v
		}},
		{name: "recovery", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			v[0].Readiness.InRecovery = true
			return v
		}},
		{name: "isolation", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			v[0].Readiness.TransactionIsolation = "serializable"
			return v
		}},
		{name: "readonly", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			v[0].Readiness.TransactionReadOnly = true
			return v
		}},
		{name: "sync commit", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			v[0].Readiness.SynchronousCommit = "off"
			return v
		}},
		{name: "parallel guc", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			v[0].MaxParallelWorkersPerGather = 1
			return v
		}},
		{name: "stale time", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) []schema56PostgresClusterBackendDrainLiveSession {
			v[0].ObservedAt = time.Unix(1, 0)
			return v
		}},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			live := test.mutate(schema56PostgresClusterBackendDrainValidLive(input, minimum))
			if _, err := schema56PostgresClusterBackendDrainValidateLiveSessions(input, live, time.Time{}); !errors.Is(err, ErrSchema56PostgresClusterBackendDrainFailStopped) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestSchema56PostgresClusterBackendDrainRejectsReboundOrParallelDriftAfterFirstZero(
	t *testing.T,
) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		mutate func([]schema56PostgresClusterBackendDrainLiveSession)
	}{
		{name: "backend rebound", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) {
			v[0].Identity.PID++
		}},
		{name: "parallel reenabled", mutate: func(v []schema56PostgresClusterBackendDrainLiveSession) {
			v[0].MaxParallelWorkersPerGather = 1
		}},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			input := schema56PostgresClusterBackendDrainValidInput(t)
			base := schema56PostgresClusterBackendDrainTestTime()
			drifted := schema56PostgresClusterBackendDrainValidLive(input, base.Add(4*time.Second))
			test.mutate(drifted)
			executor := &schema56PostgresClusterBackendDrainExecutorFake{
				input: input,
				liveSessions: [][]schema56PostgresClusterBackendDrainLiveSession{
					schema56PostgresClusterBackendDrainValidLive(input, base.Add(time.Second)),
					schema56PostgresClusterBackendDrainValidLive(input, base.Add(3*time.Second)),
					drifted,
				},
				observations: []schema56PostgresClusterBackendDrainObservation{
					schema56PostgresClusterBackendDrainValidObservation(input, base.Add(2*time.Second)),
				},
			}
			_, err := schema56PostgresClusterBackendDrainApply(context.Background(), input, executor)
			if !errors.Is(err, ErrSchema56PostgresClusterBackendDrainFailStopped) {
				t.Fatalf("error=%v", err)
			}
			if executor.observeCalls != 1 || executor.waitCalls != 1 {
				t.Fatalf("drift not rejected before second observation: observe=%d wait=%d",
					executor.observeCalls, executor.waitCalls)
			}
		})
	}
}

func TestSchema56PostgresClusterBackendDrainRejectsRosterCandidateHazardAndProfileDrift(t *testing.T) {
	t.Parallel()
	input := schema56PostgresClusterBackendDrainValidInput(t)
	base := schema56PostgresClusterBackendDrainTestTime()
	tests := []struct {
		name   string
		mutate func(*schema56PostgresClusterBackendDrainObservation)
	}{
		{name: "roster missing", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.DatabaseRoster = v.DatabaseRoster[:3] }},
		{name: "roster extra", mutate: func(v *schema56PostgresClusterBackendDrainObservation) {
			v.DatabaseRoster = append(v.DatabaseRoster, v.DatabaseRoster[0])
		}},
		{name: "roster oid aba", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.DatabaseRoster[0].DatabaseOID++ }},
		{name: "roster name aba", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.DatabaseRoster[0].DatabaseName += "x" }},
		{name: "roster owner", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.DatabaseRoster[0].DatabaseOwner = "other" }},
		{name: "roster template", mutate: func(v *schema56PostgresClusterBackendDrainObservation) {
			v.DatabaseRoster[0].IsTemplate = !v.DatabaseRoster[0].IsTemplate
		}},
		{name: "roster reopened", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.DatabaseRoster[0].AllowConnections = true }},
		{name: "marker missing", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.MarkerRowCount = 0 }},
		{name: "marker version", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.MarkerVersion = 54 }},
		{name: "marker dirty", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.MarkerDirty = true }},
		{name: "prepared transactions", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.PreparedTransactions = 1 }},
		{name: "replication slots", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.ReplicationSlots = 1 }},
		{name: "subscriptions", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Subscriptions = 1 }},
		{name: "unknown nonclient backend", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.NonClientHazards = 1 }},
		{name: "max prepared", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Profile.MaxPreparedTransactions = 1 }},
		{name: "worker process", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Profile.MaxWorkerProcesses = 1 }},
		{name: "parallel", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Profile.MaxParallelWorkers = 1 }},
		{name: "parallel maintenance", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Profile.MaxParallelMaintenanceWorkers = 1 }},
		{name: "parallel gather", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Profile.MaxParallelWorkersPerGather = 1 }},
		{name: "wal senders", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Profile.MaxWALSenders = 1 }},
		{name: "replication profile", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Profile.MaxReplicationSlots = 1 }},
		{name: "autovacuum", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Profile.Autovacuum = true }},
		{name: "autovacuum workers invalid", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Profile.AutovacuumMaxWorkers = 0 }},
		{name: "shared preload", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Profile.SharedPreloadLibraries = "x" }},
		{name: "session preload", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Profile.SessionPreloadLibraries = "x" }},
		{name: "local preload", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Profile.LocalPreloadLibraries = "x" }},
		{name: "archive", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Profile.ArchiveMode = "on" }},
		{name: "track activities", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Profile.TrackActivities = false }},
		{name: "safe gate", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.SafeToSignal = false }},
		{name: "client count", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.ClientBackendCount++ }},
		{name: "activity exact", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.ActivityExactSix = false }},
		{name: "allowlist missing", mutate: func(v *schema56PostgresClusterBackendDrainObservation) {
			v.AllowlistedSessions = v.AllowlistedSessions[:4]
		}},
		{name: "allowlist current tuple", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.AllowlistedSessions[0].PID++ }},
		{name: "signal self", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.SignalIdentity.CurrentUser = "other" }},
		{name: "signal readiness", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.SignalReadiness.TransactionReadOnly = true }},
		{name: "signal time", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.SignalObservedAt = time.Time{} }},
		{name: "system", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.ClusterSystemIdentifier = "999" }},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			observation := schema56PostgresClusterBackendDrainValidObservation(input, base)
			test.mutate(&observation)
			if err := schema56PostgresClusterBackendDrainValidateObservationFacts(input, observation); !errors.Is(err, ErrSchema56PostgresClusterBackendDrainFailStopped) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestSchema56PostgresClusterBackendDrainRejectsCandidateFingerprintDrift(t *testing.T) {
	t.Parallel()
	input := schema56PostgresClusterBackendDrainValidInput(t)
	base := schema56PostgresClusterBackendDrainTestTime()
	tests := []struct {
		name   string
		mutate func(*schema56PostgresClusterBackendDrainObservation)
	}{
		{name: "count", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.CandidateBackends++ }},
		{name: "pid", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Candidates[0].PID = 0 }},
		{name: "start", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Candidates[0].BackendStart = time.Time{} }},
		{name: "role oid", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Candidates[0].RoleOID = 0 }},
		{name: "role", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Candidates[0].RoleName = "" }},
		{name: "database oid", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Candidates[0].DatabaseOID = 0 }},
		{name: "database", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Candidates[0].DatabaseName = "" }},
		{name: "duplicate pid", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Candidates[1].PID = v.Candidates[0].PID }},
		{name: "out of order", mutate: func(v *schema56PostgresClusterBackendDrainObservation) { v.Candidates[1].PID = v.Candidates[0].PID - 1 }},
		{name: "allowlisted pid", mutate: func(v *schema56PostgresClusterBackendDrainObservation) {
			v.Candidates[0].PID = input.MigrationDriver.PID
		}},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			first := schema56PostgresClusterBackendDrainValidCandidate(input, 910)
			second := schema56PostgresClusterBackendDrainValidCandidate(input, 911)
			observation := schema56PostgresClusterBackendDrainValidObservation(input, base, first, second)
			test.mutate(&observation)
			if err := schema56PostgresClusterBackendDrainValidateObservationFacts(input, observation); !errors.Is(err, ErrSchema56PostgresClusterBackendDrainFailStopped) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestSchema56PostgresClusterBackendDrainRejectsSignalAccountingAndIdentityDrift(t *testing.T) {
	t.Parallel()
	input := schema56PostgresClusterBackendDrainValidInput(t)
	candidate := schema56PostgresClusterBackendDrainValidCandidate(input, 920)
	base := schema56PostgresClusterBackendDrainTestTime()
	tests := []struct {
		name   string
		mutate func(*schema56PostgresClusterBackendDrainSignalObservation)
	}{
		{name: "candidate pid", mutate: func(v *schema56PostgresClusterBackendDrainSignalObservation) { v.Candidate.PID++ }},
		{name: "candidate start", mutate: func(v *schema56PostgresClusterBackendDrainSignalObservation) {
			v.Candidate.BackendStart = v.Candidate.BackendStart.Add(time.Nanosecond)
		}},
		{name: "candidate role oid", mutate: func(v *schema56PostgresClusterBackendDrainSignalObservation) { v.Candidate.RoleOID++ }},
		{name: "self pid", mutate: func(v *schema56PostgresClusterBackendDrainSignalObservation) { v.SignalIdentity.PID++ }},
		{name: "set role", mutate: func(v *schema56PostgresClusterBackendDrainSignalObservation) { v.SignalIdentity.CurrentUser = "other" }},
		{name: "readiness", mutate: func(v *schema56PostgresClusterBackendDrainSignalObservation) {
			v.SignalReadiness.SynchronousCommit = "off"
		}},
		{name: "cluster", mutate: func(v *schema56PostgresClusterBackendDrainSignalObservation) { v.ClusterSystemIdentifier = "999" }},
		{name: "equal time", mutate: func(v *schema56PostgresClusterBackendDrainSignalObservation) { v.SignalObservedAt = base }},
		{name: "unsafe", mutate: func(v *schema56PostgresClusterBackendDrainSignalObservation) { v.SafeToSignal = false }},
		{name: "negative match", mutate: func(v *schema56PostgresClusterBackendDrainSignalObservation) {
			v.Matched = -1
			v.TerminationAttempts = -1
		}},
		{name: "multiple match", mutate: func(v *schema56PostgresClusterBackendDrainSignalObservation) {
			v.Matched = 2
			v.TerminationAttempts = 2
		}},
		{name: "attempt mismatch", mutate: func(v *schema56PostgresClusterBackendDrainSignalObservation) { v.TerminationAttempts = 0 }},
		{name: "termination failure", mutate: func(v *schema56PostgresClusterBackendDrainSignalObservation) { v.TerminationFailures = 1 }},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			observation := schema56PostgresClusterBackendDrainValidSignal(input, candidate, base.Add(time.Second))
			test.mutate(&observation)
			if err := schema56PostgresClusterBackendDrainValidateSignal(input, candidate, base, observation); !errors.Is(err, ErrSchema56PostgresClusterBackendDrainFailStopped) {
				t.Fatalf("error=%v", err)
			}
		})
	}
	// A disappeared/rebound candidate is a safe matched=0 observation, not an
	// instruction to terminate a new process which merely reused the PID.
	disappeared := schema56PostgresClusterBackendDrainValidSignal(input, candidate, base.Add(time.Second))
	disappeared.Matched = 0
	disappeared.TerminationAttempts = 0
	if err := schema56PostgresClusterBackendDrainValidateSignal(input, candidate, base, disappeared); err != nil {
		t.Fatalf("matched=0 candidate disappearance: %v", err)
	}
}

func TestSchema56PostgresClusterBackendDrainRedactsReadObserveSignalAndWaitErrors(t *testing.T) {
	t.Parallel()
	secret := errors.New("postgres://owner:secret@private/db")
	input := schema56PostgresClusterBackendDrainValidInput(t)
	base := schema56PostgresClusterBackendDrainTestTime()
	candidate := schema56PostgresClusterBackendDrainValidCandidate(input, 930)
	cases := []*schema56PostgresClusterBackendDrainExecutorFake{
		{input: input, liveErrors: []error{secret}},
		{
			input: input,
			liveSessions: [][]schema56PostgresClusterBackendDrainLiveSession{
				schema56PostgresClusterBackendDrainValidLive(input, base.Add(time.Second)),
				schema56PostgresClusterBackendDrainValidLive(input, base.Add(2*time.Second)),
			},
			observeErrors: []error{secret}, waitErrors: []error{secret},
		},
		{
			input: input,
			liveSessions: [][]schema56PostgresClusterBackendDrainLiveSession{
				schema56PostgresClusterBackendDrainValidLive(input, base.Add(time.Second)),
			},
			observations: []schema56PostgresClusterBackendDrainObservation{
				schema56PostgresClusterBackendDrainValidObservation(input, base.Add(2*time.Second)),
			},
			liveErrors: []error{nil, secret},
		},
		{
			input: input,
			liveSessions: [][]schema56PostgresClusterBackendDrainLiveSession{
				schema56PostgresClusterBackendDrainValidLive(input, base.Add(time.Second)),
				schema56PostgresClusterBackendDrainValidLive(input, base.Add(3*time.Second)),
				schema56PostgresClusterBackendDrainValidLive(input, base.Add(5*time.Second)),
			},
			observations: []schema56PostgresClusterBackendDrainObservation{
				schema56PostgresClusterBackendDrainValidObservation(input, base.Add(2*time.Second), candidate),
				schema56PostgresClusterBackendDrainValidObservation(input, base.Add(4*time.Second)),
			},
			signalErrors: []error{secret}, waitErrors: []error{secret},
		},
	}
	for index, executor := range cases {
		_, err := schema56PostgresClusterBackendDrainApply(context.Background(), input, executor)
		if !errors.Is(err, ErrSchema56PostgresClusterBackendDrainFailStopped) ||
			errors.Is(err, secret) || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "private/db") {
			t.Fatalf("case %d leaked error: %v", index, err)
		}
	}
}

func TestSchema56PostgresClusterBackendDrainReceiptRejectsEveryTamperClass(t *testing.T) {
	t.Parallel()
	input := schema56PostgresClusterBackendDrainValidInput(t)
	receipt, err := schema56PostgresClusterBackendDrainApply(context.Background(), input,
		schema56PostgresClusterBackendDrainTwoZeroExecutor(input, schema56PostgresClusterBackendDrainTestTime()))
	if err != nil {
		t.Fatal(err)
	}
	if err := schema56PostgresClusterBackendDrainValidateReceipt(receipt); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		mutate func(*schema56PostgresClusterBackendDrainReceipt)
	}{
		{name: "admission", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) {
			v.clusterAdmissionFenceReceipt.factsSHA256[0] ^= 0xff
		}},
		{name: "outer", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.outerOperationLock.PID++ }},
		{name: "migration", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.migrationDriver.PID++ }},
		{name: "host identity", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.hostAdminSession.PID++ }},
		{name: "host digest", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.hostAdminSessionSHA256[0] ^= 0xff }},
		{name: "roster field", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.databaseRoster[0].DatabaseOID++ }},
		{name: "roster slice", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.databaseRoster = v.databaseRoster[:3] }},
		{name: "allowlist field", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.allowlistedSessions[0].PID++ }},
		{name: "allowlist slice", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.allowlistedSessions = v.allowlistedSessions[:5] }},
		{name: "observe query", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.observeQuerySHA256[0] ^= 0xff }},
		{name: "signal query", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.signalQuerySHA256[0] ^= 0xff }},
		{name: "classifier", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.classifierVersion += "x" }},
		{name: "profile", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.profileVersion += "x" }},
		{name: "evidence zero time", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.zeroEvidence[0].ObservedAt = time.Time{} }},
		{name: "evidence nonmonotonic", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) {
			v.zeroEvidence[1].ObservedAt = v.zeroEvidence[0].ObservedAt
		}},
		{name: "evidence hash", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.zeroEvidence[0].FactsSHA256[0] ^= 0xff }},
		{name: "evidence duplicate hash", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) {
			v.zeroEvidence[1].FactsSHA256 = v.zeroEvidence[0].FactsSHA256
		}},
		{name: "round count", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.confirmedFreshZeroRounds = 1 }},
		{name: "outer hash", mutate: func(v *schema56PostgresClusterBackendDrainReceipt) { v.factsSHA256[0] ^= 0xff }},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			forged := schema56PostgresClusterBackendDrainCloneReceipt(receipt)
			test.mutate(&forged)
			if test.name != "outer hash" && test.name != "evidence hash" {
				forged.factsSHA256 = schema56PostgresClusterBackendDrainReceiptHash(forged)
			}
			if err := schema56PostgresClusterBackendDrainValidateReceipt(forged); !errors.Is(err, ErrSchema56PostgresClusterBackendDrainReceipt) {
				t.Fatalf("tamper accepted: %v", err)
			}
		})
	}
}

func TestSchema56PostgresClusterBackendDrainRemainsPrivateUncalledAndUnregistered(t *testing.T) {
	t.Parallel()
	if ReleaseSchemaMax != 54 || RepairCandidateSchemaVersion != 55 {
		t.Fatalf("release/candidate=%d/%d", ReleaseSchemaMax, RepairCandidateSchemaVersion)
	}
	if _, exists := compiledCandidateTargetDescriptors()[schema56PreflightTarget]; exists {
		t.Fatal("Schema56 registered by drain-only construction")
	}
	receiptType := reflect.TypeOf(schema56PostgresClusterBackendDrainReceipt{})
	for i := 0; i < receiptType.NumField(); i++ {
		if receiptType.Field(i).PkgPath == "" {
			t.Fatalf("exported receipt field %s", receiptType.Field(i).Name)
		}
	}
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot resolve source")
	}
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(currentFile), "..", "..", "..", "migrations", "000056*"))
	if err != nil {
		t.Fatal(err)
	}
	assertApprovedSchema56FoundationMigrations(t, matches)
	entries, err := os.ReadDir(filepath.Dir(currentFile))
	if err != nil {
		t.Fatal(err)
	}
	var callers []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") || entry.Name() == filepath.Base(currentFile) {
			continue
		}
		parsed, parseErr := parser.ParseFile(token.NewFileSet(), filepath.Join(filepath.Dir(currentFile), entry.Name()), nil, 0)
		if parseErr != nil {
			t.Fatal(parseErr)
		}
		for _, declaration := range parsed.Decls {
			fn, ok := declaration.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(node ast.Node) bool {
				call, ok := node.(*ast.CallExpr)
				if !ok {
					return true
				}
				identifier, ok := call.Fun.(*ast.Ident)
				if ok && identifier.Name == "schema56PostgresClusterBackendDrainApply" {
					callers = append(callers, entry.Name()+":"+fn.Name.Name)
				}
				return true
			})
		}
	}
	if len(callers) != 1 || callers[0] != "schema56_postgres_admin_plane_stop_chain.go:run" {
		t.Fatalf("production callers drifted=%#v", callers)
	}
}

func TestSchema56PostgresClusterBackendDrainConcurrentIndependentReceipts(t *testing.T) {
	input := schema56PostgresClusterBackendDrainValidInput(t)
	const workers = 16
	errorsOut := make(chan error, workers)
	var group sync.WaitGroup
	for i := 0; i < workers; i++ {
		group.Add(1)
		go func(index int) {
			defer group.Done()
			base := schema56PostgresClusterBackendDrainTestTime().Add(time.Duration(index) * time.Minute)
			receipt, err := schema56PostgresClusterBackendDrainApply(context.Background(), input,
				schema56PostgresClusterBackendDrainTwoZeroExecutor(input, base))
			if err == nil {
				err = schema56PostgresClusterBackendDrainValidateReceipt(receipt)
			}
			errorsOut <- err
		}(i)
	}
	group.Wait()
	close(errorsOut)
	for err := range errorsOut {
		if err != nil {
			t.Fatal(err)
		}
	}
}

type schema56PostgresClusterBackendDrainExecutorFake struct {
	input               schema56PostgresClusterBackendDrainInput
	liveSessions        [][]schema56PostgresClusterBackendDrainLiveSession
	liveErrors          []error
	observations        []schema56PostgresClusterBackendDrainObservation
	observeErrors       []error
	signals             []schema56PostgresClusterBackendDrainSignalObservation
	signalErrors        []error
	waitErrors          []error
	liveCalls           int
	observeCalls        int
	signalCalls         int
	waitCalls           int
	contexts            []context.Context
	contextErrorsAtCall []error
	waitDurations       []time.Duration
}

var _ schema56PostgresClusterBackendDrainExecutor = (*schema56PostgresClusterBackendDrainExecutorFake)(nil)

func (fake *schema56PostgresClusterBackendDrainExecutorFake) record(ctx context.Context) {
	fake.contexts = append(fake.contexts, ctx)
	fake.contextErrorsAtCall = append(fake.contextErrorsAtCall, ctx.Err())
}

func (fake *schema56PostgresClusterBackendDrainExecutorFake) ReadFreshAllowlistedSessions(
	ctx context.Context,
) ([]schema56PostgresClusterBackendDrainLiveSession, error) {
	fake.record(ctx)
	index := fake.liveCalls
	fake.liveCalls++
	if index < len(fake.liveErrors) && fake.liveErrors[index] != nil {
		return nil, fake.liveErrors[index]
	}
	if index >= len(fake.liveSessions) {
		return nil, errors.New("missing live-session fixture")
	}
	return append([]schema56PostgresClusterBackendDrainLiveSession(nil), fake.liveSessions[index]...), nil
}

func (fake *schema56PostgresClusterBackendDrainExecutorFake) ObserveFreshClusterBackendDrainRound(
	ctx context.Context,
	statement string,
	arguments ...any,
) (schema56PostgresClusterBackendDrainObservation, error) {
	fake.record(ctx)
	index := fake.observeCalls
	fake.observeCalls++
	if statement != schema56PostgresClusterBackendDrainObserveSQL || len(arguments) != 59 {
		return schema56PostgresClusterBackendDrainObservation{}, errors.New("unexpected observe contract")
	}
	var observation schema56PostgresClusterBackendDrainObservation
	if index < len(fake.observations) {
		observation = schema56PostgresClusterBackendDrainCloneObservation(fake.observations[index])
	}
	if index < len(fake.observeErrors) && fake.observeErrors[index] != nil {
		return observation, fake.observeErrors[index]
	}
	if index >= len(fake.observations) {
		return schema56PostgresClusterBackendDrainObservation{}, errors.New("missing observation fixture")
	}
	return observation, nil
}

func (fake *schema56PostgresClusterBackendDrainExecutorFake) SignalExactClusterBackendCandidate(
	ctx context.Context,
	statement string,
	arguments ...any,
) (schema56PostgresClusterBackendDrainSignalObservation, error) {
	fake.record(ctx)
	index := fake.signalCalls
	fake.signalCalls++
	if statement != schema56PostgresClusterBackendDrainSignalSQL || len(arguments) != 66 {
		return schema56PostgresClusterBackendDrainSignalObservation{}, errors.New("unexpected signal contract")
	}
	var observation schema56PostgresClusterBackendDrainSignalObservation
	if index < len(fake.signals) {
		observation = fake.signals[index]
		want := schema56PostgresClusterBackendDrainSignalArguments(
			schema56PostgresClusterBackendDrainArguments(fake.input),
			observation.Candidate,
		)
		if !reflect.DeepEqual(arguments, want) {
			return schema56PostgresClusterBackendDrainSignalObservation{}, errors.New("signal candidate arguments drifted")
		}
	}
	if index < len(fake.signalErrors) && fake.signalErrors[index] != nil {
		return observation, fake.signalErrors[index]
	}
	if index >= len(fake.signals) {
		return schema56PostgresClusterBackendDrainSignalObservation{}, errors.New("missing signal fixture")
	}
	return observation, nil
}

func (fake *schema56PostgresClusterBackendDrainExecutorFake) WaitForNextClusterBackendDrainRound(
	ctx context.Context,
	duration time.Duration,
) error {
	fake.record(ctx)
	index := fake.waitCalls
	fake.waitCalls++
	fake.waitDurations = append(fake.waitDurations, duration)
	if index < len(fake.waitErrors) {
		return fake.waitErrors[index]
	}
	return nil
}

func schema56PostgresClusterBackendDrainValidInput(t *testing.T) schema56PostgresClusterBackendDrainInput {
	t.Helper()
	admission := schema56PostgresClusterAdmissionFenceUnitValidReceipt(t)
	target := admission.targetConnectionFenceReceipt
	started := time.Date(2026, 8, 3, 16, 30, 0, 0, time.UTC)
	identity := func(name postgresControlSessionName, pid int32) postgresControlSessionIdentity {
		application, err := postgresControlSessionApplicationName(name)
		if err != nil {
			t.Fatal(err)
		}
		return postgresControlSessionIdentity{
			Name: name, PID: pid, BackendStart: started.Add(time.Duration(pid) * time.Millisecond),
			ApplicationName: application, SessionUser: target.targetDatabaseOwner,
			CurrentUser: target.targetDatabaseOwner, DatabaseOID: target.targetDatabaseOID,
			DatabaseName: target.targetDatabaseName, ClusterSystemIdentifier: admission.clusterSystemIdentifier,
		}
	}
	hostAdmin, hostAdminSHA256 := schema56PostgresClusterBackendDrainHostAdminForTest(admission, 5006)
	return schema56PostgresClusterBackendDrainInput{
		ClusterAdmissionFenceReceipt: admission,
		OuterOperationLock:           identity(postgresControlSessionOuterOperationLock, 5001),
		MigrationDriver:              identity(postgresControlSessionMigrationDriver, 5002),
		HostAdminSession:             hostAdmin,
		HostAdminSessionSHA256:       hostAdminSHA256,
	}
}

func schema56PostgresClusterBackendDrainHostAdminForTest(
	admission schema56PostgresClusterAdmissionFenceReceipt,
	pid int32,
) (postgresControlSessionIdentity, [sha256.Size]byte) {
	target := admission.targetConnectionFenceReceipt
	identity := postgresControlSessionIdentity{
		Name:                    schema56PostgresExternalAdminPlaneProtocolControllerHostAdminControlSessionNameCandidate,
		PID:                     pid,
		BackendStart:            time.Date(2026, 8, 3, 16, 30, 0, int(pid)*1000, time.UTC),
		ApplicationName:         "w2cpay/schema56-host-agent-credential-candidate",
		SessionUser:             "postgres",
		CurrentUser:             "postgres",
		DatabaseOID:             target.targetDatabaseOID,
		DatabaseName:            target.targetDatabaseName,
		ClusterSystemIdentifier: admission.clusterSystemIdentifier,
	}
	return identity, schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(identity)
}

func schema56PostgresClusterBackendDrainTestTime() time.Time {
	return time.Date(2026, 8, 3, 20, 0, 0, 0, time.UTC)
}

func schema56PostgresClusterBackendDrainValidLive(
	input schema56PostgresClusterBackendDrainInput,
	observedAt time.Time,
) []schema56PostgresClusterBackendDrainLiveSession {
	expected, err := schema56PostgresClusterBackendDrainExpectedSessions(input)
	if err != nil {
		panic(err)
	}
	result := make([]schema56PostgresClusterBackendDrainLiveSession, 0, len(expected))
	for _, identity := range expected {
		result = append(result, schema56PostgresClusterBackendDrainLiveSession{
			Identity: identity, Readiness: schema56DatabaseConnectionFenceValidReadiness(),
			ObservedAt: observedAt, MaxParallelWorkersPerGather: 0,
		})
	}
	return result
}

func schema56PostgresClusterBackendDrainValidCandidate(
	input schema56PostgresClusterBackendDrainInput,
	pid int32,
) schema56PostgresClusterBackendDrainCandidate {
	target := input.ClusterAdmissionFenceReceipt.targetConnectionFenceReceipt
	return schema56PostgresClusterBackendDrainCandidate{
		PID: pid, BackendStart: time.Date(2026, 8, 3, 19, 0, int(pid%60), 0, time.UTC),
		ApplicationName: "w2cpay-test-client", RoleOID: 6001,
		RoleName: target.targetDatabaseOwner, DatabaseOID: target.targetDatabaseOID,
		DatabaseName: target.targetDatabaseName,
	}
}

func schema56PostgresClusterBackendDrainValidObservation(
	input schema56PostgresClusterBackendDrainInput,
	observedAt time.Time,
	candidates ...schema56PostgresClusterBackendDrainCandidate,
) schema56PostgresClusterBackendDrainObservation {
	expected, err := schema56PostgresClusterBackendDrainExpectedSessions(input)
	if err != nil {
		panic(err)
	}
	allowlist := make([]schema56PostgresClusterBackendDrainSessionObservation, 0, len(expected))
	for _, identity := range expected {
		allowlist = append(allowlist, schema56PostgresClusterBackendDrainSessionObservation{
			Name: identity.Name, PID: identity.PID, BackendStart: identity.BackendStart,
			ApplicationName: identity.ApplicationName, RoleName: identity.SessionUser,
			DatabaseOID: identity.DatabaseOID, DatabaseName: identity.DatabaseName,
		})
	}
	copyCandidates := append([]schema56PostgresClusterBackendDrainCandidate(nil), candidates...)
	return schema56PostgresClusterBackendDrainObservation{
		DatabaseRoster:      append([]schema56PostgresClusterAdmissionFenceDatabaseRow(nil), input.ClusterAdmissionFenceReceipt.finalRoster...),
		AllowlistedSessions: allowlist, SignalIdentity: input.MigrationDriver,
		SignalReadiness: schema56DatabaseConnectionFenceValidReadiness(), SignalObservedAt: observedAt,
		ClusterSystemIdentifier: input.ClusterAdmissionFenceReceipt.clusterSystemIdentifier,
		Profile:                 schema56PostgresClusterBackendDrainServerProfile{AutovacuumMaxWorkers: 3, ArchiveMode: "off", TrackActivities: true},
		MarkerRowCount:          1, MarkerVersion: 55, MarkerDirty: false,
		ClientBackendCount: int64(6 + len(copyCandidates)), CandidateBackends: int64(len(copyCandidates)),
		Candidates: copyCandidates, SafeToSignal: true, ActivityExactSix: len(copyCandidates) == 0,
	}
}

func schema56PostgresClusterBackendDrainValidSignal(
	input schema56PostgresClusterBackendDrainInput,
	candidate schema56PostgresClusterBackendDrainCandidate,
	observedAt time.Time,
) schema56PostgresClusterBackendDrainSignalObservation {
	return schema56PostgresClusterBackendDrainSignalObservation{
		Candidate: candidate, SignalIdentity: input.MigrationDriver,
		SignalReadiness: schema56DatabaseConnectionFenceValidReadiness(), SignalObservedAt: observedAt,
		ClusterSystemIdentifier: input.ClusterAdmissionFenceReceipt.clusterSystemIdentifier,
		Matched:                 1, TerminationAttempts: 1, SafeToSignal: true,
	}
}

func schema56PostgresClusterBackendDrainTwoZeroExecutor(
	input schema56PostgresClusterBackendDrainInput,
	base time.Time,
) *schema56PostgresClusterBackendDrainExecutorFake {
	return &schema56PostgresClusterBackendDrainExecutorFake{
		input: input,
		liveSessions: [][]schema56PostgresClusterBackendDrainLiveSession{
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(1*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(3*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(4*time.Second)),
			schema56PostgresClusterBackendDrainValidLive(input, base.Add(6*time.Second)),
		},
		observations: []schema56PostgresClusterBackendDrainObservation{
			schema56PostgresClusterBackendDrainValidObservation(input, base.Add(2*time.Second)),
			schema56PostgresClusterBackendDrainValidObservation(input, base.Add(5*time.Second)),
		},
	}
}

func schema56PostgresClusterBackendDrainCloneObservation(
	value schema56PostgresClusterBackendDrainObservation,
) schema56PostgresClusterBackendDrainObservation {
	value.DatabaseRoster = append([]schema56PostgresClusterAdmissionFenceDatabaseRow(nil), value.DatabaseRoster...)
	value.AllowlistedSessions = append([]schema56PostgresClusterBackendDrainSessionObservation(nil), value.AllowlistedSessions...)
	value.Candidates = append([]schema56PostgresClusterBackendDrainCandidate(nil), value.Candidates...)
	return value
}

func schema56PostgresClusterBackendDrainCloneReceipt(
	value schema56PostgresClusterBackendDrainReceipt,
) schema56PostgresClusterBackendDrainReceipt {
	value.databaseRoster = append([]schema56PostgresClusterAdmissionFenceDatabaseRow(nil), value.databaseRoster...)
	value.allowlistedSessions = append([]postgresControlSessionIdentity(nil), value.allowlistedSessions...)
	value.clusterAdmissionFenceReceipt.preMutationRoster = append([]schema56PostgresClusterAdmissionFenceDatabaseRow(nil), value.clusterAdmissionFenceReceipt.preMutationRoster...)
	value.clusterAdmissionFenceReceipt.finalRoster = append([]schema56PostgresClusterAdmissionFenceDatabaseRow(nil), value.clusterAdmissionFenceReceipt.finalRoster...)
	return value
}
