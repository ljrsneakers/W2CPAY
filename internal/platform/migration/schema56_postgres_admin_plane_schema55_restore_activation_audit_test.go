package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"strconv"
	"testing"
)

type schema56PostgresAdminPlaneSchema55RestoreActivationAuditFixture struct {
	*schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture
	selector       schema56PostgresExternalAdminPlaneSelector
	lease          schema56PostgresExternalAdminPlaneLeaseEvidence
	restoreRows    [][]string
	activationRows [][]string
	recoveryRows   [][]string
	failAt         string
}

func (fixture *schema56PostgresAdminPlaneSchema55RestoreActivationAuditFixture) loadExternalCurrentPrimaryIdentityRows(
	context.Context,
	schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	string,
) ([][]string, error) {
	if fixture.failAt == "cluster" {
		return nil, errors.New("cluster query failed")
	}
	return [][]string{{
		fixture.selector.clusterSystemID,
		strconv.FormatUint(uint64(fixture.selector.targetDatabaseOID), 10),
		fixture.selector.targetDatabaseName,
	}}, nil
}

func (fixture *schema56PostgresAdminPlaneSchema55RestoreActivationAuditFixture) loadRestoreManifestGenerationRows(
	context.Context,
	schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	string,
) ([][]string, error) {
	if fixture.failAt == "restore" {
		return nil, errors.New("restore query failed")
	}
	if fixture.failAt == "close-lifetime" {
		fixture.lease.lifetime.close()
	}
	return fixture.restoreRows, nil
}

func (fixture *schema56PostgresAdminPlaneSchema55RestoreActivationAuditFixture) loadActivationRevocationImpactRows(
	context.Context,
	schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	string,
) ([][]string, error) {
	if fixture.failAt == "revocation" {
		return nil, errors.New("revocation query failed")
	}
	return fixture.activationRows, nil
}

func (fixture *schema56PostgresAdminPlaneSchema55RestoreActivationAuditFixture) loadRecoveryV2AuthorityRows(
	context.Context,
	schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	string,
) ([][]string, error) {
	if fixture.failAt == "recovery" {
		return nil, errors.New("recovery query failed")
	}
	return fixture.recoveryRows, nil
}

func schema56PostgresAdminPlaneValidSchema55RestoreActivationAuditFixture(
	t *testing.T,
) (*schema56PostgresAdminPlaneSchema55RestoreActivationAuditFixture, schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability) {
	t.Helper()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	restoreRow := schema56PostgresAdminPlaneValidRestoreManifestGenerationRow()
	restoreRow[3] = strconv.FormatUint(selector.generation, 10)
	restoreRow[12] = restoreRow[3]
	fixture := &schema56PostgresAdminPlaneSchema55RestoreActivationAuditFixture{
		schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture: &schema56PostgresAdminPlaneSchema55BusinessFingerprintFixture{},
		selector:       selector,
		restoreRows:    [][]string{restoreRow},
		activationRows: [][]string{schema56PostgresAdminPlaneValidActivationRevocationImpactRow("TERMINAL_ACTIVE")},
		recoveryRows:   [][]string{schema56PostgresAdminPlaneValidRecoveryV2AuthorityRow("TERMINAL_EXECUTED_V2")},
	}
	fixture.lease = schema56PostgresAdminPlaneOpenLeaseEvidence(t, selector)
	return fixture, schema56PostgresAdminPlaneV3AuthorityCapability()
}

func TestSchema56PostgresAdminPlaneSchema55RestoreActivationAuditBindsEightFieldsOnce(t *testing.T) {
	t.Parallel()
	fixture, capability := schema56PostgresAdminPlaneValidSchema55RestoreActivationAuditFixture(t)
	evidence, err := schema56PostgresAdminPlaneAuditSchema55RestoreActivation(
		context.Background(), capability, fixture.selector, fixture.lease, fixture,
	)
	if err != nil || schema56PostgresAdminPlaneValidateSchema55RestoreActivationAuditEvidence(evidence) != nil ||
		evidence.activationGeneration != fixture.selector.generation ||
		evidence.deploymentIdentitySHA256 != fixture.selector.deploymentRootSHA256 {
		t.Fatalf("restore/activation evidence = %#v/%v", evidence, err)
	}
	if !reflect.DeepEqual(fixture.calls, schema56PostgresAdminPlaneSchema55BusinessDomainOrder()) {
		t.Fatalf("business domains were not evaluated exactly once: %v", fixture.calls)
	}
	repeatedFixture, repeatedCapability := schema56PostgresAdminPlaneValidSchema55RestoreActivationAuditFixture(t)
	repeated, repeatedErr := schema56PostgresAdminPlaneAuditSchema55RestoreActivation(
		context.Background(), repeatedCapability, repeatedFixture.selector, repeatedFixture.lease, repeatedFixture,
	)
	if repeatedErr != nil || repeated != evidence {
		t.Fatalf("repeated restore/activation evidence = %#v/%v", repeated, repeatedErr)
	}
}

func TestSchema56PostgresAdminPlaneSchema55RestoreActivationAuditFailsClosed(t *testing.T) {
	t.Parallel()
	for _, failAt := range []string{"cluster", "restore", "close-lifetime", "revocation", "recovery"} {
		fixture, capability := schema56PostgresAdminPlaneValidSchema55RestoreActivationAuditFixture(t)
		fixture.failAt = failAt
		result, err := schema56PostgresAdminPlaneAuditSchema55RestoreActivation(
			context.Background(), capability, fixture.selector, fixture.lease, fixture,
		)
		if !errors.Is(err, errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit) ||
			result != (schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence{}) {
			t.Fatalf("%s = %#v/%v", failAt, result, err)
		}
	}
	fixture, capability := schema56PostgresAdminPlaneValidSchema55RestoreActivationAuditFixture(t)
	fixture.restoreRows[0][3], fixture.restoreRows[0][12] = "42", "42"
	if result, err := schema56PostgresAdminPlaneAuditSchema55RestoreActivation(
		context.Background(), capability, fixture.selector, fixture.lease, fixture,
	); !errors.Is(err, errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit) ||
		result != (schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence{}) {
		t.Fatalf("generation drift = %#v/%v", result, err)
	}
}

func TestSchema56PostgresAdminPlaneSchema55RestoreActivationAuditRejectsTamper(t *testing.T) {
	t.Parallel()
	fixture, capability := schema56PostgresAdminPlaneValidSchema55RestoreActivationAuditFixture(t)
	evidence, err := schema56PostgresAdminPlaneAuditSchema55RestoreActivation(
		context.Background(), capability, fixture.selector, fixture.lease, fixture,
	)
	if err != nil {
		t.Fatal(err)
	}
	mutations := []func(*schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence){
		func(value *schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence) {
			value.deploymentIdentitySHA256[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence) {
			value.clusterIdentitySHA256[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence) {
			value.restoreManifestSHA256[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence) {
			value.activationGeneration++
		},
		func(value *schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence) {
			value.revocationSHA256[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence) {
			value.recoverySHA256[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence) {
			value.businessFingerprint[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence) {
			value.authorityFingerprint[0] ^= 0xff
		},
		func(value *schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidence) {
			value.factsSHA256[0] ^= 0xff
		},
	}
	for index, mutate := range mutations {
		tampered := evidence
		mutate(&tampered)
		if err := schema56PostgresAdminPlaneValidateSchema55RestoreActivationAuditEvidence(tampered); !errors.Is(
			err, errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit,
		) {
			t.Fatalf("tamper %d error = %v", index, err)
		}
	}
	zeroGeneration := evidence
	zeroGeneration.activationGeneration = 0
	zeroGeneration.factsSHA256 = schema56PostgresAdminPlaneSchema55RestoreActivationAuditEvidenceSHA256(zeroGeneration)
	if err := schema56PostgresAdminPlaneValidateSchema55RestoreActivationAuditEvidence(zeroGeneration); !errors.Is(
		err, errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit,
	) {
		t.Fatalf("zero generation error = %v", err)
	}
	if _, err := schema56PostgresAdminPlaneAuditSchema55RestoreActivation(
		nil, capability, fixture.selector, fixture.lease, fixture,
	); !errors.Is(err, errSchema56PostgresAdminPlaneSchema55RestoreActivationAudit) {
		t.Fatalf("nil context error = %v", err)
	}
	if evidence.factsSHA256 == ([sha256.Size]byte{}) {
		t.Fatal("valid restore/activation evidence has zero digest")
	}
}
