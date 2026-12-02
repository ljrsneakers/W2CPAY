package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"testing"
)

func TestSchema56PostgresAdminPlaneTargetBusinessMatchesStopped55Fingerprint(t *testing.T) {
	capability := schema56PostgresAdminPlaneV3AuthorityCapability()
	stopped, err := schema56PostgresAdminPlaneAuditSchema55BusinessFingerprint(
		context.Background(), capability,
		&schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture{},
	)
	if err != nil {
		t.Fatal(err)
	}
	targetFixture := &schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture{}
	target, err := schema56PostgresAdminPlaneAuditTargetBusiness(
		context.Background(), capability, targetFixture, stopped,
	)
	if err != nil || target != stopped {
		t.Fatalf("target = %x/%v, stopped %x", target, err, stopped)
	}
	wantCalls := schema56PostgresAdminPlaneSchema55BusinessDomainOrder()[1:]
	if !reflect.DeepEqual(targetFixture.calls, wantCalls) {
		t.Fatalf("target calls = %v, want %v", targetFixture.calls, wantCalls)
	}
}

func TestSchema56PostgresAdminPlaneTargetBusinessRefusesDriftAndDomainFailure(t *testing.T) {
	capability := schema56PostgresAdminPlaneV3AuthorityCapability()
	stopped, err := schema56PostgresAdminPlaneAuditSchema55BusinessFingerprint(
		context.Background(), capability,
		&schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture{},
	)
	if err != nil {
		t.Fatal(err)
	}
	drifted := stopped
	drifted[0] ^= 0xff
	for name, test := range map[string]struct {
		fixture  *schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture
		expected [sha256.Size]byte
	}{
		"fingerprint drift": {
			fixture:  &schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture{},
			expected: drifted,
		},
		"domain failure": {
			fixture: &schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture{
				failAt: "paid-outbox-and-effect",
			},
			expected: stopped,
		},
	} {
		t.Run(name, func(t *testing.T) {
			digest, err := schema56PostgresAdminPlaneAuditTargetBusiness(
				context.Background(), capability, test.fixture, test.expected,
			)
			if !errors.Is(err, errSchema56PostgresAdminPlaneTargetBusinessAudit) ||
				digest != ([sha256.Size]byte{}) {
				t.Fatalf("target = %x/%v", digest, err)
			}
		})
	}
}

func TestSchema56PostgresAdminPlaneTargetBusinessApprovedCleanSourceIsExact(t *testing.T) {
	row := schema56PostgresAdminPlaneTargetBusinessApprovedCleanSourceRow()
	if !reflect.DeepEqual(row, schema56PostgresAdminPlaneCleanSourceCatalogValidRow()) {
		t.Fatalf("approved clean source row = %v", row)
	}
}
