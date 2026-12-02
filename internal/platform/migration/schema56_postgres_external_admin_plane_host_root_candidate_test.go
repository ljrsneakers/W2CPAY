package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
)

type schema56PostgresExternalAdminPlaneHostCoordinatorFake struct {
	identity [sha256.Size]byte

	mu            sync.Mutex
	trace         []string
	change        *schema56PostgresExternalAdminPlaneHostChangeLeaseFake
	badCredential bool
	badCrashRoot  bool
	releaseError  bool
	acquireError  bool
	crashEpoch    uint64
}

func (fake *schema56PostgresExternalAdminPlaneHostCoordinatorFake) externalAuthorityIdentitySHA256() [sha256.Size]byte {
	return fake.identity
}

func (fake *schema56PostgresExternalAdminPlaneHostCoordinatorFake) acquireExclusiveChangeLease(
	_ context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
) (schema56PostgresExternalAdminPlaneHostChangeLeaseCandidate, error) {
	evidence, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
		selector, sha256.Sum256([]byte("host-root-change-lease")),
	)
	if err != nil {
		return nil, err
	}
	lease := &schema56PostgresExternalAdminPlaneHostChangeLeaseFake{
		coordinator: fake, evidence: evidence,
	}
	fake.mu.Lock()
	fake.trace = append(fake.trace, "change-acquire")
	fake.change = lease
	fake.mu.Unlock()
	if fake.acquireError {
		return lease, errors.New("change acquisition outcome unknown")
	}
	return lease, nil
}

func (fake *schema56PostgresExternalAdminPlaneHostCoordinatorFake) acquireExclusiveCrashRecoveryOwner(
	_ context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	stopped [sha256.Size]byte,
) (schema56PostgresExternalAdminPlaneHostCrashLeaseCandidate, error) {
	fake.mu.Lock()
	fake.crashEpoch++
	epoch := fake.crashEpoch
	fake.trace = append(fake.trace, "crash-acquire")
	fake.mu.Unlock()
	identity := fake.identity
	if fake.badCrashRoot {
		identity = sha256.Sum256([]byte("spliced-host-root"))
	}
	evidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
		selector, stopped, sha256.Sum256([]byte("host-root-crash-owner")), epoch, identity,
	)
	if err != nil {
		return nil, err
	}
	return &schema56PostgresExternalAdminPlaneHostCrashLeaseFake{
		coordinator: fake, evidence: evidence,
	}, nil
}

func (fake *schema56PostgresExternalAdminPlaneHostCoordinatorFake) appendTrace(value string) {
	fake.mu.Lock()
	fake.trace = append(fake.trace, value)
	fake.mu.Unlock()
}

func (fake *schema56PostgresExternalAdminPlaneHostCoordinatorFake) snapshot() []string {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	return append([]string(nil), fake.trace...)
}

type schema56PostgresExternalAdminPlaneHostChangeLeaseFake struct {
	coordinator *schema56PostgresExternalAdminPlaneHostCoordinatorFake
	evidence    schema56PostgresExternalAdminPlaneLeaseEvidence
}

func (lease *schema56PostgresExternalAdminPlaneHostChangeLeaseFake) leaseEvidence() schema56PostgresExternalAdminPlaneLeaseEvidence {
	return lease.evidence
}

func (lease *schema56PostgresExternalAdminPlaneHostChangeLeaseFake) fenceExactCredentialSet(
	_ context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	lease.coordinator.appendTrace("credential-fence")
	receipt := schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence)
	receipt.adminControlSession = schema56PostgresExternalAdminPlaneValidPinnedAdminSessionForTest(selector)
	receipt.adminSessionSHA256 = schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(
		receipt.adminControlSession,
	)
	receipt.factsSHA256 = schema56PostgresExternalAdminPlaneCredentialFenceReceiptSHA256(receipt)
	if lease.coordinator.badCredential {
		receipt.factsSHA256[0] ^= 0xff
	}
	return receipt, nil
}

func (lease *schema56PostgresExternalAdminPlaneHostChangeLeaseFake) closeExactHostAdmission(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	lease.coordinator.appendTrace("hba-close-reload-observe")
	return schema56PostgresExternalAdminPlaneValidHBAFenceReceipt(evidence, credential), nil
}

func (lease *schema56PostgresExternalAdminPlaneHostChangeLeaseFake) releaseMaintainingClosedAdmission(context.Context) error {
	lease.coordinator.appendTrace("change-release-closed")
	if lease.coordinator.releaseError {
		return errors.New("ambiguous release")
	}
	return nil
}

func (lease *schema56PostgresExternalAdminPlaneHostChangeLeaseFake) failStop(context.Context) error {
	lease.coordinator.appendTrace("change-fail-stop")
	return nil
}

type schema56PostgresExternalAdminPlaneHostCrashLeaseFake struct {
	coordinator *schema56PostgresExternalAdminPlaneHostCoordinatorFake
	evidence    schema56PostgresExternalAdminPlaneCrashOwnerEvidence
}

func (lease *schema56PostgresExternalAdminPlaneHostCrashLeaseFake) crashOwnerEvidence() schema56PostgresExternalAdminPlaneCrashOwnerEvidence {
	return lease.evidence
}

func (lease *schema56PostgresExternalAdminPlaneHostCrashLeaseFake) releaseMaintainingClosedAdmission(context.Context) error {
	lease.coordinator.appendTrace("crash-release-closed")
	if lease.coordinator.releaseError {
		return errors.New("ambiguous release")
	}
	return nil
}

func (lease *schema56PostgresExternalAdminPlaneHostCrashLeaseFake) failStop(context.Context) error {
	lease.coordinator.appendTrace("crash-fail-stop")
	return nil
}

func TestSchema56PostgresExternalAdminPlaneHostRootSequencesOneExternalCoordinator(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("host-root-identity"))
	coordinator := &schema56PostgresExternalAdminPlaneHostCoordinatorFake{identity: identity}
	root, err := newSchema56PostgresExternalAdminPlaneHostRootCandidate(coordinator, identity)
	if err != nil {
		t.Fatal(err)
	}
	var callbackLifetime *schema56PostgresExternalAdminPlaneLeaseLifetime
	err = root.withExclusiveChangeLease(
		context.Background(), selector,
		func(ctx context.Context, evidence schema56PostgresExternalAdminPlaneLeaseEvidence) error {
			callbackLifetime = evidence.lifetime
			if callbackLifetime == nil || !callbackLifetime.isOpen() {
				return errors.New("host-root callback lifetime is not open")
			}
			if _, pinnedErr := root.pinnedAdminSessionIdentityCandidate(ctx, selector, evidence); pinnedErr == nil {
				return errors.New("pinned administrator was attested before credential and HBA fences")
			}
			credential, fenceErr := root.fenceExactCredentialSet(ctx, selector, evidence)
			if fenceErr != nil {
				return fenceErr
			}
			_, hbaErr := root.closeExactHostAdmission(ctx, selector, evidence, credential)
			if hbaErr != nil {
				return hbaErr
			}
			for range 2 {
				identity, pinnedErr := root.pinnedAdminSessionIdentityCandidate(ctx, selector, evidence)
				if pinnedErr != nil || identity != credential.adminControlSession {
					return errors.New("pinned administrator identity was not preserved")
				}
			}
			roleACL := schema56PostgresAdminPlaneValidStoppedEvidence(t).roleACLFence
			_, passwordErr := root.attestExactRolePasswordsNull(ctx, selector, evidence, roleACL)
			if passwordErr != nil {
				return passwordErr
			}
			if _, pinnedErr := root.pinnedAdminSessionIdentityCandidate(ctx, selector, evidence); pinnedErr == nil {
				return errors.New("pinned administrator remained attestable after password-null consumption")
			}
			return nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if callbackLifetime == nil || callbackLifetime.isOpen() {
		t.Fatal("host-root callback lifetime remained open after release")
	}
	stopped := sha256.Sum256([]byte("host-root-stopped"))
	if err := root.withExclusiveCrashRecoveryOwner(
		context.Background(), selector, stopped,
		func(_ context.Context, evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error {
			return schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(selector, stopped, evidence)
		},
	); err != nil {
		t.Fatal(err)
	}
	want := "change-acquire|credential-fence|hba-close-reload-observe|pinned-admin-attested|pinned-admin-attested|password-null-attested|change-release-closed|crash-acquire|crash-release-closed"
	if got := strings.Join(coordinator.snapshot(), "|"); got != want {
		t.Fatalf("host-root trace = %s; want %s", got, want)
	}
}

func TestSchema56PostgresExternalAdminPlaneHostRootFailsClosedAndPoisonsAmbiguity(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("host-root-fail-stop"))
	coordinator := &schema56PostgresExternalAdminPlaneHostCoordinatorFake{
		identity: identity, badCredential: true,
	}
	root, err := newSchema56PostgresExternalAdminPlaneHostRootCandidate(coordinator, identity)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.withExclusiveChangeLease(
		context.Background(), selector,
		func(ctx context.Context, evidence schema56PostgresExternalAdminPlaneLeaseEvidence) error {
			_, fenceErr := root.fenceExactCredentialSet(ctx, selector, evidence)
			return fenceErr
		},
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneHostRootCandidate) {
		t.Fatalf("invalid credential receipt = %v", err)
	}
	trace := strings.Join(coordinator.snapshot(), "|")
	if !strings.Contains(trace, "change-fail-stop") || !strings.Contains(trace, "change-release-closed") {
		t.Fatalf("fail-stop trace = %s", trace)
	}
	if err := root.withExclusiveCrashRecoveryOwner(
		context.Background(), selector, sha256.Sum256([]byte("post-poison")),
		func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error { return nil },
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneHostRootCandidate) {
		t.Fatalf("post-poison operation = %v", err)
	}
}

func TestSchema56PostgresExternalAdminPlaneHostRootRejectsIdentityAndIncompleteCallback(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("host-root-construction"))
	coordinator := &schema56PostgresExternalAdminPlaneHostCoordinatorFake{identity: identity}
	if _, err := newSchema56PostgresExternalAdminPlaneHostRootCandidate(
		coordinator, sha256.Sum256([]byte("wrong-host-root")),
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneHostRootCandidate) {
		t.Fatalf("wrong identity = %v", err)
	}
	root, err := newSchema56PostgresExternalAdminPlaneHostRootCandidate(coordinator, identity)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.withExclusiveChangeLease(
		context.Background(), selector,
		func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error { return nil },
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneHostRootCandidate) {
		t.Fatalf("incomplete successful callback = %v", err)
	}
	if trace := strings.Join(coordinator.snapshot(), "|"); trace != "change-acquire|change-fail-stop|change-release-closed" {
		t.Fatalf("incomplete callback trace = %s", trace)
	}
}

func TestSchema56PostgresExternalAdminPlaneHostRootFailStopsNonNilAmbiguousAcquisition(t *testing.T) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	identity := sha256.Sum256([]byte("host-root-ambiguous-acquire"))
	coordinator := &schema56PostgresExternalAdminPlaneHostCoordinatorFake{
		identity: identity, acquireError: true,
	}
	root, err := newSchema56PostgresExternalAdminPlaneHostRootCandidate(coordinator, identity)
	if err != nil {
		t.Fatal(err)
	}
	if err := root.withExclusiveChangeLease(
		context.Background(), selector,
		func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error {
			t.Fatal("ambiguous acquisition invoked callback")
			return nil
		},
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneHostRootCandidate) {
		t.Fatalf("ambiguous acquisition = %v", err)
	}
	if trace := strings.Join(coordinator.snapshot(), "|"); trace != "change-acquire|change-fail-stop" {
		t.Fatalf("ambiguous acquisition trace = %s", trace)
	}
}

func TestSchema56PostgresExternalAdminPlaneHostRootCandidateIsUnregisteredAndHasNoLocalAuthority(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile("schema56_postgres_external_admin_plane_host_root_candidate.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"cross-process",
		"cross-node exclusion",
		"acquireExclusiveChangeLease(",
		"acquireExclusiveCrashRecoveryOwner(",
		"releaseMaintainingClosedAdmission(context.Context) error",
		"failStop(context.Context) error",
		"subtle.ConstantTimeCompare(",
		"schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(",
		"schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(",
		"schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(",
		"context.WithTimeout(context.Background(), schema56PostgresExternalAdminPlaneProtocolReleaseTimeout)",
		"root.poison.Store(true)",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("host root candidate lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"database/sql",
		"net/http",
		"os.Getenv(",
		"os.LookupEnv(",
		"exec.Command",
		"syscall.Flock",
		"pg_advisory_lock",
		"ReleaseSchemaMax = 56",
		"Target: 56",
		"compiledCandidateTargetDescriptors",
		"ALLOW_CONNECTIONS true",
		"CREATE ROLE",
		"GRANT ",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("host root candidate contains forbidden local/activation authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
