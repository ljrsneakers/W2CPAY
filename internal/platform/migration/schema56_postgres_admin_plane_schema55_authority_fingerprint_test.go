package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
)

type schema56PostgresAdminPlaneSchema55AuthorityFingerprintFixture struct {
	v3Rows         [][]string
	activationRows [][]string
	recoveryRows   [][]string
	v3Err          error
	activationErr  error
	recoveryErr    error
	queries        []string
	capabilities   []schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability
}

func (fixture *schema56PostgresAdminPlaneSchema55AuthorityFingerprintFixture) record(
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) {
	fixture.capabilities = append(fixture.capabilities, capability)
	fixture.queries = append(fixture.queries, query)
}

func (fixture *schema56PostgresAdminPlaneSchema55AuthorityFingerprintFixture) loadV3AuthorityRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.record(capability, query)
	return fixture.v3Rows, fixture.v3Err
}

func (fixture *schema56PostgresAdminPlaneSchema55AuthorityFingerprintFixture) loadActivationRevocationImpactRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.record(capability, query)
	return fixture.activationRows, fixture.activationErr
}

func (fixture *schema56PostgresAdminPlaneSchema55AuthorityFingerprintFixture) loadRecoveryV2AuthorityRows(
	_ context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	query string,
) ([][]string, error) {
	fixture.record(capability, query)
	return fixture.recoveryRows, fixture.recoveryErr
}

func TestSchema56PostgresAdminPlaneSchema55AuthorityFingerprintBindsThreeDomains(t *testing.T) {
	t.Parallel()
	transition := sha256.Sum256([]byte("schema55-authority-fingerprint"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	fixture := &schema56PostgresAdminPlaneSchema55AuthorityFingerprintFixture{
		activationRows: [][]string{schema56PostgresAdminPlaneValidActivationRevocationImpactRow("TERMINAL_ACTIVE")},
		recoveryRows:   [][]string{schema56PostgresAdminPlaneValidRecoveryV2AuthorityRow("TERMINAL_EXECUTED_V2")},
	}
	digest, err := schema56PostgresAdminPlaneAuditSchema55AuthorityFingerprint(context.Background(), capability, fixture)
	if err != nil || digest == ([sha256.Size]byte{}) || len(fixture.queries) != 3 || len(fixture.capabilities) != 3 {
		t.Fatalf("authority fingerprint = %x/%v queries=%d capabilities=%d", digest, err, len(fixture.queries), len(fixture.capabilities))
	}
	if fixture.queries[0] != schema56PostgresAdminPlaneV3AuthorityAuditSQL() ||
		fixture.queries[1] != schema56PostgresAdminPlaneActivationRevocationImpactAuditSQL() ||
		fixture.queries[2] != schema56PostgresAdminPlaneRecoveryV2AuthorityAuditSQL() {
		t.Fatal("authority fingerprint query order drifted")
	}
	for _, observed := range fixture.capabilities {
		if observed.state != capability.state {
			t.Fatal("authority fingerprint capability escaped its transaction")
		}
	}
	repeatedFixture := &schema56PostgresAdminPlaneSchema55AuthorityFingerprintFixture{
		activationRows: fixture.activationRows,
		recoveryRows:   fixture.recoveryRows,
	}
	repeated, repeatErr := schema56PostgresAdminPlaneAuditSchema55AuthorityFingerprint(context.Background(), capability, repeatedFixture)
	if repeatErr != nil || repeated != digest {
		t.Fatalf("repeated authority fingerprint = %x/%v want %x", repeated, repeatErr, digest)
	}
	changed := schema56PostgresAdminPlaneValidActivationRevocationImpactRow("TERMINAL_REJECTED")
	changedFixture := &schema56PostgresAdminPlaneSchema55AuthorityFingerprintFixture{
		activationRows: [][]string{changed},
		recoveryRows:   fixture.recoveryRows,
	}
	changedDigest, changedErr := schema56PostgresAdminPlaneAuditSchema55AuthorityFingerprint(context.Background(), capability, changedFixture)
	if changedErr != nil || changedDigest == digest {
		t.Fatalf("changed authority fingerprint = %x/%v unchanged=%t", changedDigest, changedErr, changedDigest == digest)
	}
}

func TestSchema56PostgresAdminPlaneSchema55AuthorityFingerprintRefusesPartialDomains(t *testing.T) {
	t.Parallel()
	transition := sha256.Sum256([]byte("schema55-authority-fingerprint-errors"))
	capability := schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{
		state: &schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapabilityState{transitionSHA256: transition},
	}
	for name, fixture := range map[string]*schema56PostgresAdminPlaneSchema55AuthorityFingerprintFixture{
		"provenance": {v3Err: errors.New("v3 failed")},
		"activation": {activationErr: errors.New("activation failed")},
		"recovery":   {recoveryErr: errors.New("recovery failed")},
	} {
		if digest, err := schema56PostgresAdminPlaneAuditSchema55AuthorityFingerprint(context.Background(), capability, fixture); !errors.Is(err, errSchema56PostgresAdminPlaneSchema55AuthorityFingerprint) || digest != ([sha256.Size]byte{}) {
			t.Fatalf("%s = %x/%v", name, digest, err)
		}
	}
	if _, err := schema56PostgresAdminPlaneAuditSchema55AuthorityFingerprint(nil, capability, &schema56PostgresAdminPlaneSchema55AuthorityFingerprintFixture{}); !errors.Is(err, errSchema56PostgresAdminPlaneSchema55AuthorityFingerprint) {
		t.Fatalf("nil context error = %v", err)
	}
	if _, err := schema56PostgresAdminPlaneAuditSchema55AuthorityFingerprint(context.Background(), schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability{}, &schema56PostgresAdminPlaneSchema55AuthorityFingerprintFixture{}); !errors.Is(err, errSchema56PostgresAdminPlaneSchema55AuthorityFingerprint) {
		t.Fatalf("missing capability error = %v", err)
	}
	if _, err := schema56PostgresAdminPlaneAuditSchema55AuthorityFingerprint(context.Background(), capability, nil); !errors.Is(err, errSchema56PostgresAdminPlaneSchema55AuthorityFingerprint) {
		t.Fatalf("nil transaction error = %v", err)
	}
}
