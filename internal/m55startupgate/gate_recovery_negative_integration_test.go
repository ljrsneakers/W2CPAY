package m55startupgate

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const recoveryNegativeOptIn = "I_UNDERSTAND_THIS_REQUIRES_A_DISPOSABLE_PHYSICAL_STANDBY"

// TestPostgres16PhysicalStandbyStartupGateRejected is deliberately separate
// from the primary allow-path test. Its runner creates a real PG16 physical
// standby with pg_basebackup and proves WAL replay before enabling this test.
// A synthetic read-only server is not an acceptable fixture.
func TestPostgres16PhysicalStandbyStartupGateRejected(t *testing.T) {
	if os.Getenv("W2CPAY_RUN_M55_STARTUP_RECOVERY_NEGATIVE_INTEGRATION") != recoveryNegativeOptIn {
		t.Skip("explicit physical-standby negative-test opt-in required")
	}

	expected := integrationExpected(t)
	parent, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	// Diagnose each exact slot independently before the complete gate attempt.
	// This prevents a bad secret, wrong role, wrong digest, or TLS failure from
	// being mistaken for recovery rejection.
	type diagnosticSlot struct {
		name string
		slot slot
		pick func(Inputs) ConnectionSpec
	}
	diagnostics := []diagnosticSlot{
		{
			name: "dispatcher",
			slot: slot{kind: dispatcherKind, login: "w2cpay_m55_dispatcher_login", capability: "w2cpay_m55_request_dispatcher", app: DispatcherApplicationName},
			pick: func(inputs Inputs) ConnectionSpec { return inputs.Dispatcher },
		},
		{
			name: "reconciler",
			slot: slot{kind: reconcilerKind, login: "w2cpay_m55_reconciler_login", capability: "w2cpay_m55_reconciler", app: ReconcilerApplicationName},
			pick: func(inputs Inputs) ConnectionSpec { return inputs.Reconciler },
		},
		{
			name: "promoter",
			slot: slot{kind: promoterKind, login: "w2cpay_m55_primary_promoter_login", capability: "w2cpay_m55_primary_promoter", app: PromoterApplicationName},
			pick: func(inputs Inputs) ConnectionSpec { return inputs.Promoter },
		},
	}

	var dispatcherFacts facts
	for _, diagnostic := range diagnostics {
		t.Run("standby_facts_"+diagnostic.name, func(t *testing.T) {
			ctx, stop := context.WithTimeout(parent, 12*time.Second)
			defer stop()
			observed := readRecoveryFacts(t, ctx, diagnostic.pick(integrationInputs(t)), diagnostic.slot, expected)
			assertExactRecoveryFacts(t, observed, diagnostic.slot, expected)
			if diagnostic.slot.kind == dispatcherKind {
				dispatcherFacts = observed
			}
		})
	}

	requireRecoveryOpenRejected(t, "exact_standby", integrationInputs(t), expected, 20*time.Second)

	// These cases remain recovery nodes, but each also carries one wrong
	// external expectation. None may become a capability merely because a
	// restore/recovery path supplied stale primary or fixture identity.
	drifts := []struct {
		name   string
		mutate func(*Expected)
	}{
		{"database_oid", func(value *Expected) { value.DatabaseOID++ }},
		{"system_identifier", func(value *Expected) { value.SystemIdentifier++ }},
		{"timeline", func(value *Expected) { value.TimelineID++ }},
		{"cluster_identity", func(value *Expected) { value.ClusterIdentity[0] ^= 1 }},
		{"deployment_epoch", func(value *Expected) { value.DeploymentEpoch++ }},
		{"catalog_version", func(value *Expected) { value.CatalogVersion++ }},
		{"catalog_digest", func(value *Expected) { value.CatalogDigest[0] ^= 1 }},
		{"acl_digest", func(value *Expected) { value.ACLDigest[0] ^= 1 }},
	}
	for _, drift := range drifts {
		t.Run("recovery_drift_"+drift.name, func(t *testing.T) {
			wrong := expected
			drift.mutate(&wrong)
			if recoveryFactsMatchExpected(dispatcherFacts, diagnostics[0].slot, wrong) {
				t.Fatal("drifted expectation unexpectedly matches captured standby facts")
			}
			requireRecoveryOpenRejected(t, drift.name, integrationInputs(t), wrong, 12*time.Second)
		})
	}
}

func readRecoveryFacts(t *testing.T, ctx context.Context, spec ConnectionSpec, identity slot, expected Expected) facts {
	t.Helper()
	secret, err := spec.Secret.take()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(secret)
	state := &gateState{expected: expected, slot: identity}
	config, err := buildConfig(mustConfigTemplate(), spec, secret, identity, state)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.ConnectConfig(ctx, config.ConnConfig)
	if err != nil {
		t.Fatalf("standby diagnostic connection failed: %v", err)
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = conn.Close(closeCtx)
	}()

	observed, err := attest(ctx, conn, identity, expected)
	if !errors.Is(err, ErrCapabilityRejected) {
		t.Fatalf("standby diagnostic did not fail closed: %v", err)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("standby diagnostic timed out instead of rejecting recovery: %v", err)
	}
	return observed
}

func requireRecoveryOpenRejected(t *testing.T, name string, inputs Inputs, expected Expected, limit time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	started := time.Now()
	capabilities, err := Open(ctx, inputs, expected)
	elapsed := time.Since(started)
	if capabilities != nil {
		closeCtx, stop := context.WithTimeout(context.Background(), 2*time.Second)
		_ = capabilities.Close(closeCtx)
		stop()
		t.Fatalf("%s returned capabilities for a recovery node", name)
	}
	if !errors.Is(err, ErrCapabilityRejected) {
		t.Fatalf("%s wrong rejection classification: %v", name, err)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || elapsed >= limit {
		t.Fatalf("%s reached a context limit instead of rejecting: err=%v elapsed=%s", name, err, elapsed)
	}
}

func assertExactRecoveryFacts(t *testing.T, observed facts, identity slot, expected Expected) {
	t.Helper()
	if !observed.recovery {
		t.Fatal("fixture is not a physical recovery node")
	}
	if !recoveryFactsMatchExpected(observed, identity, expected) {
		t.Fatalf("standby has an unrelated fact mismatch: db=%v oid=%v version=%v txro=%v tls=%v role=%v catalog=%v acl=%v system=%v timeline=%v fixture=%v",
			observed.database == expected.Database,
			observed.databaseOID == int64(expected.DatabaseOID),
			observed.serverMajor == 16,
			observed.readOnly && !observed.defaultReadOnly,
			observed.tls,
			observed.session == identity.login && observed.current == identity.login && observed.roleGraphOK,
			observed.functionCatalogOK && observed.catalogDigest == expected.CatalogDigest,
			observed.aclSurfaceOK && observed.aclDigest == expected.ACLDigest,
			observed.systemID == expected.SystemIdentifier,
			observed.timeline == expected.TimelineID,
			observed.clusterID == expected.ClusterIdentity && observed.epoch == expected.DeploymentEpoch && observed.catalogVersion == expected.CatalogVersion,
		)
	}
}

// recoveryFactsMatchExpected is the production 31-column predicate with the
// one intentional inversion: a real standby must report recovery=true. It is
// test-only evidence that every unrelated predicate was able to pass.
func recoveryFactsMatchExpected(observed facts, identity slot, expected Expected) bool {
	return observed.session == identity.login &&
		observed.current == identity.login &&
		observed.database == expected.Database &&
		observed.databaseOID == int64(expected.DatabaseOID) &&
		observed.serverMajor == 16 &&
		observed.recovery &&
		observed.readOnly &&
		!observed.defaultReadOnly &&
		observed.searchPath == "pg_catalog" &&
		observed.application == identity.app &&
		observed.timeZone == "UTC" &&
		observed.dateStyle == "ISO, YMD" &&
		observed.clientEncoding == "UTF8" &&
		observed.rowSecurity == "on" &&
		observed.statementTimeout == "5s" &&
		observed.lockTimeout == "2s" &&
		observed.idleTxTimeout == "5s" &&
		observed.systemID == expected.SystemIdentifier &&
		observed.timeline == expected.TimelineID &&
		observed.previousTimeline >= 0 &&
		observed.tls &&
		observed.clusterID == expected.ClusterIdentity &&
		observed.epoch == expected.DeploymentEpoch &&
		observed.catalogVersion == expected.CatalogVersion &&
		!observed.observedAt.IsZero() &&
		observed.membershipCount == 1 &&
		observed.roleGraphOK &&
		observed.functionCatalogOK &&
		observed.aclSurfaceOK &&
		observed.catalogDigest == expected.CatalogDigest &&
		observed.aclDigest == expected.ACLDigest &&
		observed.backendPID > 0
}
