package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"
)

func TestSchema56PostgresProcessDeathOperatorAuthorizationIsOneShot(t *testing.T) {
	selector, stopped, manifest, owner, records := schema56PostgresAdminPlaneProcessDeathFixture(t)
	source := &schema56PostgresAdminPlaneProcessDeathSourceFake{
		records: records[:1], markerVersion: 55,
	}
	root := schema56PostgresAdminPlaneProcessDeathRoot(
		t, selector, stopped.factsSHA256, manifest, owner.externalAuthoritySHA, owner.epoch+1,
	)
	candidate, err := newSchema56PostgresAdminPlaneProcessDeathRecoveryCandidate(
		selector, root, manifest, source,
	)
	if err != nil {
		t.Fatal(err)
	}
	request := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "one-shot",
	)
	if _, err := candidate.observeStoppedGeneration(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	if _, err := candidate.observeStoppedGeneration(
		context.Background(), request,
	); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathRecovery) {
		t.Fatalf("replay error = %v", err)
	}
	if source.calls != 1 {
		t.Fatalf("source calls after replay = %d", source.calls)
	}
}

func TestSchema56PostgresProcessDeathOperatorAuthorizationRejectsExpiredRequest(t *testing.T) {
	selector, stopped, manifest, owner, records := schema56PostgresAdminPlaneProcessDeathFixture(t)
	source := &schema56PostgresAdminPlaneProcessDeathSourceFake{
		records: records[:1], markerVersion: 55,
	}
	root := schema56PostgresAdminPlaneProcessDeathRoot(
		t, selector, stopped.factsSHA256, manifest, owner.externalAuthoritySHA, owner.epoch+1,
	)
	candidate, err := newSchema56PostgresAdminPlaneProcessDeathRecoveryCandidate(
		selector, root, manifest, source,
	)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	request, err := newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest(
		selector, stopped.factsSHA256, manifest,
		sha256.Sum256([]byte("expired-request")),
		sha256.Sum256([]byte("expired-nonce")),
		sha256.Sum256([]byte("expired-requester")),
		now.Add(-3*time.Minute), now.Add(-time.Minute),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := candidate.observeStoppedGeneration(
		context.Background(), request,
	); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathRecovery) {
		t.Fatalf("expired error = %v", err)
	}
	if source.calls != 0 {
		t.Fatalf("expired request reached source %d times", source.calls)
	}
}

func TestSchema56PostgresProcessDeathOperatorAuthorizationRejectsSplicedRootEvidence(t *testing.T) {
	selector, stopped, manifest, owner, records := schema56PostgresAdminPlaneProcessDeathFixture(t)
	source := &schema56PostgresAdminPlaneProcessDeathSourceFake{
		records: records[:1], markerVersion: 55,
	}
	root := schema56PostgresAdminPlaneProcessDeathRoot(
		t, selector, stopped.factsSHA256, manifest,
		sha256.Sum256([]byte("spliced-authorization-root")), owner.epoch+1,
	)
	// Crash-owner evidence remains bound to the durable chain root.
	originalCrashOwner := root.crashOwner
	root.crashOwner = func(
		ctx context.Context,
		actualSelector schema56PostgresExternalAdminPlaneSelector,
		digest [sha256.Size]byte,
		callback func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
	) error {
		rootEvidence, err := schema56PostgresExternalAdminPlaneNewCrashOwnerEvidence(
			actualSelector, digest, sha256.Sum256([]byte("current-owner")),
			owner.epoch+1, owner.externalAuthoritySHA,
		)
		if err != nil {
			return err
		}
		_ = originalCrashOwner
		return callback(ctx, rootEvidence)
	}
	candidate, err := newSchema56PostgresAdminPlaneProcessDeathRecoveryCandidate(
		selector, root, manifest, source,
	)
	if err != nil {
		t.Fatal(err)
	}
	request := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "spliced-root",
	)
	if _, err := candidate.observeStoppedGeneration(
		context.Background(), request,
	); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathRecovery) {
		t.Fatalf("spliced root error = %v", err)
	}
}

func TestSchema56PostgresProcessDeathOperatorAuthorizationRejectsAmbiguousCallbacks(t *testing.T) {
	selector, stopped, manifest, owner, records := schema56PostgresAdminPlaneProcessDeathFixture(t)
	source := &schema56PostgresAdminPlaneProcessDeathSourceFake{
		records: records[:1], markerVersion: 55,
	}
	root := schema56PostgresAdminPlaneProcessDeathRoot(
		t, selector, stopped.factsSHA256, manifest, owner.externalAuthoritySHA, owner.epoch+1,
	)
	root.processDeathAuthorization = func(
		ctx context.Context,
		request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
		callback func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error,
	) error {
		evidence := schema56PostgresAdminPlaneProcessDeathAuthorizationEvidenceFixture(
			t, request, owner.externalAuthoritySHA, "ambiguous",
		)
		if err := callback(ctx, evidence); err != nil {
			return err
		}
		return callback(ctx, evidence)
	}
	candidate, err := newSchema56PostgresAdminPlaneProcessDeathRecoveryCandidate(
		selector, root, manifest, source,
	)
	if err != nil {
		t.Fatal(err)
	}
	request := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "ambiguous-authorization",
	)
	if _, err := candidate.observeStoppedGeneration(
		context.Background(), request,
	); !errors.Is(err, errSchema56PostgresAdminPlaneProcessDeathRecovery) {
		t.Fatalf("ambiguous callback error = %v", err)
	}
	if source.calls != 1 {
		t.Fatalf("ambiguous callbacks reached source %d times", source.calls)
	}
}

func TestSchema56PostgresProcessDeathOperatorRequestRejectsTamperAndLongTTL(t *testing.T) {
	selector, stopped, manifest, _, _ := schema56PostgresAdminPlaneProcessDeathFixture(t)
	now := time.Now()
	if _, err := newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest(
		selector, stopped.factsSHA256, manifest,
		sha256.Sum256([]byte("long-request")), sha256.Sum256([]byte("long-nonce")),
		sha256.Sum256([]byte("long-requester")),
		now, now.Add(schema56PostgresExternalAdminPlaneProcessDeathAuthorizationMaxTTL+time.Second),
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization) {
		t.Fatalf("long TTL error = %v", err)
	}
	request := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "tamper",
	)
	request.nonce[0] ^= 1
	if err := schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationRequest(
		request, selector, manifest, time.Now(),
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization) {
		t.Fatalf("tamper error = %v", err)
	}
}

func TestSchema56PostgresProcessDeathOperatorRequestBindsExactTerminationRoster(t *testing.T) {
	_, stopped, manifest, _, _ := schema56PostgresAdminPlaneProcessDeathFixture(t)
	selector, _, _, sessions := schema56PostgresExternalAdminPlaneControlSessionTerminationFixtureCandidate(t)
	now := time.Now()
	request, err := newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest(
		selector, stopped.factsSHA256, manifest,
		sha256.Sum256([]byte("termination-request")),
		sha256.Sum256([]byte("termination-nonce")),
		sha256.Sum256([]byte("termination-requester")),
		now, now.Add(time.Minute), sessions...,
	)
	if err != nil {
		t.Fatal(err)
	}
	roster, err := schema56PostgresExternalAdminPlaneProcessDeathTerminationRoster(request, selector)
	if err != nil || len(roster) != 5 {
		t.Fatalf("termination roster: count=%d error=%v", len(roster), err)
	}
	roster[0].PID++
	if request.controlSessions[0].PID == roster[0].PID {
		t.Fatal("termination roster accessor leaked mutable request storage")
	}

	observationOnly, err := newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest(
		selector, stopped.factsSHA256, manifest,
		sha256.Sum256([]byte("observation-request")),
		sha256.Sum256([]byte("observation-nonce")),
		sha256.Sum256([]byte("observation-requester")),
		now, now.Add(time.Minute),
	)
	if err != nil || observationOnly.factsSHA256 == request.factsSHA256 {
		t.Fatalf("observation request separation error=%v", err)
	}
	if _, err := schema56PostgresExternalAdminPlaneProcessDeathTerminationRoster(
		observationOnly, selector,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization) {
		t.Fatalf("observation request termination error = %v", err)
	}

	tampered := request
	tampered.controlSessions[0].PID++
	if err := schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationRequest(
		tampered, selector, manifest, now,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization) {
		t.Fatalf("tampered roster error = %v", err)
	}
	swapped := append([]postgresControlSessionIdentity(nil), sessions...)
	swapped[0], swapped[1] = swapped[1], swapped[0]
	if _, err := newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest(
		selector, stopped.factsSHA256, manifest,
		sha256.Sum256([]byte("swapped-request")),
		sha256.Sum256([]byte("swapped-nonce")),
		sha256.Sum256([]byte("swapped-requester")),
		now, now.Add(time.Minute), swapped...,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization) {
		t.Fatalf("swapped roster error = %v", err)
	}
}

func TestSchema56PostgresProcessDeathOperatorAuthorizationRejectsDutySeparationFailures(t *testing.T) {
	selector, stopped, manifest, owner, _ := schema56PostgresAdminPlaneProcessDeathFixture(t)
	request := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "duty-separation",
	)
	valid := schema56PostgresAdminPlaneProcessDeathAuthorizationEvidenceFixture(
		t, request, owner.externalAuthoritySHA, "duty-separation",
	)
	otherRequest := schema56PostgresAdminPlaneProcessDeathAuthorizationRequestFixture(
		t, selector, stopped.factsSHA256, manifest, "other-request",
	)
	tests := []struct {
		name   string
		mutate func(*schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence)
	}{
		{
			name: "requester reused as consumer",
			mutate: func(evidence *schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) {
				evidence.consumerPrincipalSHA256 = evidence.requesterPrincipalSHA256
			},
		},
		{
			name: "security and operations approvals swapped",
			mutate: func(evidence *schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) {
				evidence.securityApproval, evidence.operationsApproval =
					evidence.operationsApproval, evidence.securityApproval
			},
		},
		{
			name: "security approval spliced from another request",
			mutate: func(evidence *schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) {
				evidence.securityApproval.requestFactsSHA256 = otherRequest.factsSHA256
				evidence.securityApproval.factsSHA256 =
					schema56PostgresExternalAdminPlaneProcessDeathApprovalSHA256(evidence.securityApproval)
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			evidence := valid
			test.mutate(&evidence)
			evidence.operatorSetSHA256 =
				schema56PostgresExternalAdminPlaneProcessDeathOperatorSetSHA256(evidence)
			evidence.factsSHA256 =
				schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidenceSHA256(evidence)
			if err := schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationEvidence(
				request, evidence, time.Now(),
			); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}
