package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorComposesHTTPTransportAndHostRoot(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("remote-host-coordinator-identity"))
	poster := &schema56PostgresExternalAdminPlaneProtocolHTTPPosterFake{identity: identity}
	transport, err := schema56PostgresExternalAdminPlaneProtocolNewHTTPTransportCandidate(
		poster,
		time.Second,
		2,
	)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := newSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate(
		transport,
		identity,
	)
	if err != nil {
		t.Fatal(err)
	}
	root, err := newSchema56PostgresExternalAdminPlaneHostRootCandidate(coordinator, identity)
	if err != nil {
		t.Fatal(err)
	}

	err = root.withExclusiveChangeLease(
		context.Background(),
		selector,
		func(ctx context.Context, evidence schema56PostgresExternalAdminPlaneLeaseEvidence) error {
			if evidence.lifetime == nil || !evidence.lifetime.isOpen() {
				return errors.New("host-root lifetime was not installed")
			}
			credential, fenceErr := root.fenceExactCredentialSet(ctx, selector, evidence)
			if fenceErr != nil {
				return fenceErr
			}
			_, closeErr := root.closeExactHostAdmission(ctx, selector, evidence, credential)
			if closeErr != nil {
				return closeErr
			}
			roleACL := schema56PostgresAdminPlaneValidStoppedEvidence(t).roleACLFence
			_, passwordErr := root.attestExactRolePasswordsNull(ctx, selector, evidence, roleACL)
			return passwordErr
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	stopped := sha256.Sum256([]byte("remote-host-coordinator-stopped"))
	err = root.withExclusiveCrashRecoveryOwner(
		context.Background(),
		selector,
		stopped,
		func(_ context.Context, evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error {
			return schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(selector, stopped, evidence)
		},
	)
	if err != nil {
		t.Fatal(err)
	}

	poster.mu.Lock()
	calls := append([]schema56PostgresExternalAdminPlaneProtocolWireOperation(nil), poster.calls...)
	poster.mu.Unlock()
	want := []schema56PostgresExternalAdminPlaneProtocolWireOperation{
		schema56PostgresExternalAdminPlaneProtocolWireAcquireChange,
		schema56PostgresExternalAdminPlaneProtocolWireFenceCredentials,
		schema56PostgresExternalAdminPlaneProtocolWireCloseAdmission,
		schema56PostgresExternalAdminPlaneProtocolWireAttestPasswordNull,
		schema56PostgresExternalAdminPlaneProtocolWireReleaseChange,
		schema56PostgresExternalAdminPlaneProtocolWireAcquireCrash,
		schema56PostgresExternalAdminPlaneProtocolWireReleaseCrash,
	}
	if len(calls) != len(want) {
		t.Fatalf("remote operations = %v; want %v", calls, want)
	}
	for index := range want {
		if calls[index] != want[index] {
			t.Fatalf("remote operation[%d] = %q; want %q", index, calls[index], want[index])
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorFailStopIsOneWayIdempotentRelease(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("remote-host-coordinator-fail-stop"))
	poster := &schema56PostgresExternalAdminPlaneProtocolHTTPPosterFake{identity: identity}
	transport, err := schema56PostgresExternalAdminPlaneProtocolNewHTTPTransportCandidate(
		poster,
		time.Second,
		2,
	)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := newSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate(transport, identity)
	if err != nil {
		t.Fatal(err)
	}
	root, err := newSchema56PostgresExternalAdminPlaneHostRootCandidate(coordinator, identity)
	if err != nil {
		t.Fatal(err)
	}

	err = root.withExclusiveChangeLease(
		context.Background(),
		selector,
		func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error {
			return errors.New("force fail-stop")
		},
	)
	if !errors.Is(err, errSchema56PostgresExternalAdminPlaneHostRootCandidate) {
		t.Fatalf("incomplete remote change = %v", err)
	}
	poster.mu.Lock()
	calls := append([]schema56PostgresExternalAdminPlaneProtocolWireOperation(nil), poster.calls...)
	poster.mu.Unlock()
	if len(calls) != 2 ||
		calls[0] != schema56PostgresExternalAdminPlaneProtocolWireAcquireChange ||
		calls[1] != schema56PostgresExternalAdminPlaneProtocolWireFailStopChange {
		t.Fatalf("fail-stop remote operations = %v", calls)
	}
}

func TestSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorPinsIdentityAndOneActiveLease(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("remote-host-coordinator-exclusive"))
	poster := &schema56PostgresExternalAdminPlaneProtocolHTTPPosterFake{identity: identity}
	transport, err := schema56PostgresExternalAdminPlaneProtocolNewHTTPTransportCandidate(
		poster,
		time.Second,
		2,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate(
		transport,
		sha256.Sum256([]byte("wrong-identity")),
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate) {
		t.Fatalf("wrong identity = %v", err)
	}
	coordinator, err := newSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate(transport, identity)
	if err != nil {
		t.Fatal(err)
	}
	lease, err := coordinator.acquireExclusiveChangeLease(context.Background(), selector)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coordinator.acquireExclusiveChangeLease(
		context.Background(),
		selector,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate) {
		t.Fatalf("second local lease = %v", err)
	}
	if err := lease.failStop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := lease.releaseMaintainingClosedAdmission(context.Background()); err != nil {
		t.Fatalf("idempotent release = %v", err)
	}
}

func TestSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorIsUnregisteredAndHasNoLocalAuthority(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile("schema56_postgres_external_admin_plane_remote_host_coordinator_candidate.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"already authenticated, identity-pinned HTTP transport",
		"remote endpoint",
		"subtle.ConstantTimeCompare(",
		"schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate",
		"schema56PostgresExternalAdminPlaneProtocolReleaseTimeout",
		"releaseMaintainingClosedAdmission(ctx)",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("remote coordinator candidate lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"database/sql",
		"go-redis",
		"pg_advisory_lock",
		"syscall.Flock",
		"exec.Command",
		"os.WriteFile",
		"ReleaseSchemaMax = 56",
		"Target: 56",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("remote coordinator candidate contains forbidden authority %q", forbidden)
		}
	}
}
