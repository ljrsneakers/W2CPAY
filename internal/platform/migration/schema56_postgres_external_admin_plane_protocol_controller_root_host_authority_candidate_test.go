package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake struct {
	identity [sha256.Size]byte

	mu             sync.Mutex
	activeChange   bool
	activeCrash    bool
	changeLifetime *schema56PostgresExternalAdminPlaneLeaseLifetime
	trace          []string
	panicFence     bool
	skipCallback   bool
	crashEpoch     uint64
}

func (root *schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake) externalAuthorityIdentitySHA256() [sha256.Size]byte {
	if root == nil {
		return [sha256.Size]byte{}
	}
	return root.identity
}

func (root *schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake) withExclusiveChangeLease(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	callback func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
) error {
	root.mu.Lock()
	if root.activeChange || root.activeCrash || root.skipCallback {
		skip := root.skipCallback
		root.mu.Unlock()
		if skip {
			return nil
		}
		return errors.New("root already active")
	}
	lifetime := schema56PostgresExternalAdminPlaneNewLeaseLifetime()
	root.activeChange = true
	root.changeLifetime = lifetime
	root.trace = append(root.trace, "change-acquired")
	root.mu.Unlock()
	defer func() {
		lifetime.close()
		root.mu.Lock()
		root.activeChange = false
		root.changeLifetime = nil
		root.trace = append(root.trace, "change-released")
		root.mu.Unlock()
	}()
	evidence, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
		selector,
		sha256.Sum256([]byte("controller-root-bridge-change-lease")),
	)
	if err != nil {
		return err
	}
	evidence.lifetime = lifetime
	return callback(ctx, evidence)
}

func (root *schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake) fenceExactCredentialSet(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	root.mu.Lock()
	defer root.mu.Unlock()
	root.trace = append(root.trace, "credential-fenced")
	if root.panicFence {
		panic("credential fence ambiguity")
	}
	if ctx == nil || ctx.Err() != nil || !root.activeChange ||
		root.changeLifetime == nil || evidence.lifetime != root.changeLifetime ||
		!evidence.lifetime.isOpen() {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}, errors.New("credential fence refused")
	}
	return schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence), nil
}

func (root *schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake) closeExactHostAdmission(
	ctx context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	root.mu.Lock()
	defer root.mu.Unlock()
	root.trace = append(root.trace, "admission-closed")
	if ctx == nil || ctx.Err() != nil || !root.activeChange ||
		root.changeLifetime == nil || evidence.lifetime != root.changeLifetime ||
		!evidence.lifetime.isOpen() {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{}, errors.New("admission close refused")
	}
	return schema56PostgresExternalAdminPlaneValidHBAFenceReceipt(evidence, credential), nil
}

func (root *schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake) withExclusiveCrashRecoveryOwner(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	stopped [sha256.Size]byte,
	callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
) error {
	root.mu.Lock()
	if root.activeChange || root.activeCrash {
		root.mu.Unlock()
		return errors.New("root already active")
	}
	root.activeCrash = true
	root.crashEpoch++
	epoch := root.crashEpoch
	root.trace = append(root.trace, "crash-acquired")
	root.mu.Unlock()
	defer func() {
		root.mu.Lock()
		root.activeCrash = false
		root.trace = append(root.trace, "crash-released")
		root.mu.Unlock()
	}()
	evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
		selector,
		stopped,
		sha256.Sum256([]byte("controller-root-bridge-crash-owner")),
		epoch,
		root.identity,
	)
	if err != nil {
		return err
	}
	return callback(ctx, evidence)
}

func (root *schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake) terminateExactCrashControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	root.mu.Lock()
	defer root.mu.Unlock()
	if ctx == nil || ctx.Err() != nil || !root.activeCrash ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			selector, evidence.stoppedReceiptSHA256, evidence,
		) != nil || schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(selector, sessions) != nil {
		return errors.New("crash control-session termination refused")
	}
	root.trace = append(root.trace, "crash-controls-terminated")
	return nil
}

func (root *schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake) snapshot() ([]string, bool, bool) {
	root.mu.Lock()
	defer root.mu.Unlock()
	return append([]string(nil), root.trace...), root.activeChange, root.activeCrash
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityHoldsExactRootCallbacks(t *testing.T) {
	selector, _, _, crashSessions := schema56PostgresExternalAdminPlaneControlSessionTerminationFixtureCandidate(t)
	identity := sha256.Sum256([]byte("controller-root-bridge-authority"))
	root := &schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake{identity: identity}
	authority, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate(
		context.Background(), root, identity,
	)
	if err != nil {
		t.Fatal(err)
	}
	leaseID, err := authority.acquireChangeLease(
		context.Background(),
		sha256.Sum256([]byte("bridge-acquire-request")),
		sha256.Sum256([]byte("bridge-change-session")),
		selector,
	)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(selector, leaseID)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.releaseChangeLease(
		context.Background(), sha256.Sum256([]byte("early-release")), selector, evidence,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) {
		t.Fatalf("early release = %v", err)
	}
	credential, err := authority.fenceCredentials(
		context.Background(), sha256.Sum256([]byte("bridge-credential-request")), selector, evidence,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.fenceCredentials(
		context.Background(), sha256.Sum256([]byte("duplicate-credential-request")), selector, evidence,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) {
		t.Fatalf("duplicate credential = %v", err)
	}
	hba, err := authority.closeAdmission(
		context.Background(), sha256.Sum256([]byte("bridge-hba-request")), selector, evidence, credential,
	)
	if err != nil || schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(evidence, credential, hba) != nil {
		t.Fatalf("HBA receipt/error = %#v/%v", hba, err)
	}
	roleACL := schema56PostgresAdminPlaneValidStoppedEvidence(t).roleACLFence
	passwordRequest, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
		selector, "", roleACL,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.attestRolePasswordsNullCandidate(
		context.Background(), sha256.Sum256([]byte("bridge-password-null-request")),
		selector, evidence, passwordRequest,
	); err != nil {
		t.Fatal(err)
	}
	if err := authority.releaseChangeLease(
		context.Background(), sha256.Sum256([]byte("bridge-release-request")), selector, evidence,
	); err != nil {
		t.Fatal(err)
	}

	stopped := sha256.Sum256([]byte("bridge-stopped-receipt"))
	ownerID, err := authority.acquireCrashOwner(
		context.Background(),
		sha256.Sum256([]byte("bridge-crash-acquire-request")),
		sha256.Sum256([]byte("bridge-crash-session")),
		selector,
		stopped,
	)
	if err != nil {
		t.Fatal(err)
	}
	crashEvidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
		selector, stopped, ownerID, 1, identity,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.terminateExactCrashControlSessionsCandidate(
		context.Background(), sha256.Sum256([]byte("bridge-crash-controls-request")),
		selector, crashEvidence, crashSessions,
	); err != nil {
		t.Fatal(err)
	}
	if err := authority.terminateExactCrashControlSessionsCandidate(
		context.Background(), sha256.Sum256([]byte("bridge-crash-controls-replay")),
		selector, crashEvidence, crashSessions,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) {
		t.Fatalf("crash control-session termination replay=%v", err)
	}
	if err := authority.releaseCrashOwner(
		context.Background(), sha256.Sum256([]byte("bridge-crash-release-request")), selector, crashEvidence,
	); err != nil {
		t.Fatal(err)
	}
	trace, activeChange, activeCrash := root.snapshot()
	want := []string{
		"change-acquired", "credential-fenced", "admission-closed", "password-null-attested", "change-released",
		"crash-acquired", "crash-controls-terminated", "crash-released",
	}
	if strings.Join(trace, "|") != strings.Join(want, "|") || activeChange || activeCrash {
		t.Fatalf("trace/change/crash = %v/%v/%v", trace, activeChange, activeCrash)
	}
	if err := authority.shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := authority.shutdown(context.Background()); err != nil {
		t.Fatalf("idempotent shutdown = %v", err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthoritySerializesRootOwnership(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("controller-root-bridge-serialized"))
	root := &schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake{identity: identity}
	authority, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate(
		context.Background(), root, identity,
	)
	if err != nil {
		t.Fatal(err)
	}
	leaseID, err := authority.acquireChangeLease(
		context.Background(), sha256.Sum256([]byte("serialized-first")),
		sha256.Sum256([]byte("serialized-session-first")), selector,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.acquireChangeLease(
		context.Background(), sha256.Sum256([]byte("serialized-second")),
		sha256.Sum256([]byte("serialized-session-second")), selector,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) {
		t.Fatalf("concurrent change acquire = %v", err)
	}
	if _, err := authority.acquireCrashOwner(
		context.Background(), sha256.Sum256([]byte("serialized-crash")),
		sha256.Sum256([]byte("serialized-crash-session")), selector,
		sha256.Sum256([]byte("serialized-stopped")),
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) {
		t.Fatalf("overlapping crash acquire = %v", err)
	}
	evidence, _ := schema56PostgresExternalAdminPlaneNewLeaseEvidence(selector, leaseID)
	credential, err := authority.fenceCredentials(
		context.Background(), sha256.Sum256([]byte("serialized-credential")), selector, evidence,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.closeAdmission(
		context.Background(), sha256.Sum256([]byte("serialized-hba")), selector, evidence, credential,
	); err != nil {
		t.Fatal(err)
	}
	roleACL := schema56PostgresAdminPlaneValidStoppedEvidence(t).roleACLFence
	passwordRequest, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
		selector, "", roleACL,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.attestRolePasswordsNullCandidate(
		context.Background(), sha256.Sum256([]byte("serialized-password-null")),
		selector, evidence, passwordRequest,
	); err != nil {
		t.Fatal(err)
	}
	if err := authority.releaseChangeLease(
		context.Background(), sha256.Sum256([]byte("serialized-release")), selector, evidence,
	); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityPoisonsAmbiguity(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("controller-root-bridge-poison"))
	root := &schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake{
		identity: identity, panicFence: true,
	}
	authority, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate(
		context.Background(), root, identity,
	)
	if err != nil {
		t.Fatal(err)
	}
	leaseID, err := authority.acquireChangeLease(
		context.Background(), sha256.Sum256([]byte("poison-acquire")),
		sha256.Sum256([]byte("poison-session")), selector,
	)
	if err != nil {
		t.Fatal(err)
	}
	evidence, _ := schema56PostgresExternalAdminPlaneNewLeaseEvidence(selector, leaseID)
	if _, err := authority.fenceCredentials(
		context.Background(), sha256.Sum256([]byte("poison-fence")), selector, evidence,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) ||
		!authority.poison.Load() {
		t.Fatalf("panic fence/poison = %v/%v", err, authority.poison.Load())
	}
	if _, err := authority.acquireChangeLease(
		context.Background(), sha256.Sum256([]byte("poison-retry")),
		sha256.Sum256([]byte("poison-retry-session")), selector,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) {
		t.Fatalf("poisoned retry = %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		_, active, _ := root.snapshot()
		if !active {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("poisoned callback did not observe cancellation")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityRejectsConstructionAndMissingCallback(t *testing.T) {
	identity := sha256.Sum256([]byte("controller-root-bridge-construction"))
	var typedNil *schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake
	for _, test := range []struct {
		name     string
		lifetime context.Context
		root     schema56PostgresExternalAdminPlaneRuntimeAuthorityRootCandidate
		expected [sha256.Size]byte
	}{
		{name: "nil context", root: &schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake{identity: identity}, expected: identity},
		{name: "typed nil root", lifetime: context.Background(), root: typedNil, expected: identity},
		{name: "zero expected", lifetime: context.Background(), root: &schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake{identity: identity}},
		{name: "wrong identity", lifetime: context.Background(), root: &schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake{identity: identity}, expected: sha256.Sum256([]byte("wrong"))},
	} {
		t.Run(test.name, func(t *testing.T) {
			authority, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate(
				test.lifetime, test.root, test.expected,
			)
			if authority != nil || !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) {
				t.Fatalf("construction = %v/%v", authority, err)
			}
		})
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	root := &schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake{
		identity: identity, skipCallback: true,
	}
	authority, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate(
		context.Background(), root, identity,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.acquireChangeLease(
		context.Background(), sha256.Sum256([]byte("missing-callback")),
		sha256.Sum256([]byte("missing-callback-session")), selector,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate) ||
		!authority.poison.Load() {
		t.Fatalf("missing callback/poison = %v/%v", err, authority.poison.Load())
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityFailStopsIncompleteChange(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("controller-root-authority-fail-stop"))
	coordinator := &schema56PostgresExternalAdminPlaneHostCoordinatorFake{identity: identity}
	root, err := newSchema56PostgresExternalAdminPlaneHostRootCandidate(coordinator, identity)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate(
		context.Background(), root, identity,
	)
	if err != nil {
		t.Fatal(err)
	}
	requestID := sha256.Sum256([]byte("controller-root-authority-fail-stop-request"))
	sessionID := sha256.Sum256([]byte("controller-root-authority-fail-stop-session"))
	leaseID, err := authority.acquireChangeLease(context.Background(), requestID, sessionID, selector)
	if err != nil {
		t.Fatal(err)
	}
	evidence, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(selector, leaseID)
	if err != nil {
		t.Fatal(err)
	}
	if err := authority.failStopChangeLease(
		context.Background(), requestID, selector, evidence,
	); err != nil {
		t.Fatal(err)
	}
	if trace := strings.Join(coordinator.snapshot(), "|"); trace != "change-acquire|change-fail-stop|change-release-closed" {
		t.Fatalf("fail-stop trace = %s", trace)
	}
	if err := authority.shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityStaticBoundary(t *testing.T) {
	source, err := os.ReadFile("schema56_postgres_external_admin_plane_protocol_controller_root_host_authority_candidate.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, forbidden := range []string{
		"database/sql", "pgx", "os.Getenv", "os.LookupEnv", "os/exec", "net.Listen(",
		"ALTER ROLE", "pg_hba.conf", "pg_reload_conf", "ReleaseSchemaMax", "RegisterMigration",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("root bridge source contains forbidden boundary %q", forbidden)
		}
	}
	if !strings.Contains(text, "withExclusiveChangeLease") ||
		!strings.Contains(text, "withExclusiveCrashRecoveryOwner") ||
		!strings.Contains(text, "!hold.credentialDone || !hold.hbaDone") {
		t.Fatal("root bridge lost callback or release-order invariant")
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled 56 = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
