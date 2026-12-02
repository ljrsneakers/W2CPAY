package migration

import (
	"context"
	"crypto/sha256"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorTestCandidate struct {
	mu              sync.Mutex
	digest          [sha256.Size]byte
	calls           int
	driftAfterFirst bool
}

func (attestor *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorTestCandidate) attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
	context.Context,
	schema56PostgresExternalAdminPlaneSelector,
) ([sha256.Size]byte, error) {
	attestor.mu.Lock()
	defer attestor.mu.Unlock()
	attestor.calls++
	result := attestor.digest
	if attestor.driftAfterFirst && attestor.calls > 1 {
		result[0] ^= 0xff
	}
	return result, nil
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAFencerPG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_JOURNAL_ADMIN_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("Schema56 controller journal PG16 admin URL is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	databaseConfig, err := pgx.ParseConfig(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := pgx.ConnectConfig(ctx, databaseConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	observation, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentObserveHBAPostgresCandidate(ctx, connection)
	_ = connection.Close(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.clusterSystemID = observation.clusterSystemID
	selector.targetDatabaseOID = observation.targetDatabaseOID
	selector.targetDatabaseName = observation.targetDatabaseName
	policy := []byte("fixture logical closed HBA policy\n")
	selector.hbaPolicySHA256 = sha256.Sum256(policy)
	selector.hbaPolicyVersion = 1
	selector.hbaReloadSHA256 = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAReloadSHA256Candidate(
		observation, selector.hbaPolicySHA256, selector.hbaPolicyVersion,
	)
	selector.controlSessionsSHA256 = sha256.Sum256([]byte("cooperatively-reattested-five-control-sessions"))
	evidence, err := schema56PostgresExternalAdminPlaneNewLeaseEvidence(
		selector, sha256.Sum256([]byte("pg16-host-agent-hba-fencer-lease")),
	)
	if err != nil {
		t.Fatal(err)
	}
	credential := schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence)
	config := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate{
		manifest: schema56PostgresExternalAdminPlaneProtocolControllerHostAgentManifestCandidate{
			PostgresUID: 999, HBAFile: observation.hbaFile,
		},
		selector: selector, databaseConfig: databaseConfig, hbaPolicy: policy,
	}
	attestor := &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorTestCandidate{
		digest: selector.controlSessionsSHA256,
	}
	replaceCalls := 0
	replace := func(path string, raw []byte, uid uint32) ([sha256.Size]byte, error) {
		replaceCalls++
		if path != observation.hbaFile || uid != 999 || sha256.Sum256(raw) != selector.hbaPolicySHA256 {
			return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		return sha256.Sum256(raw), nil
	}
	fencer, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAFencerPostgresCandidate(
		config, replace, attestor,
	)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := fencer.closeExactHostAdmission(ctx, selector, evidence, credential)
	if err != nil || schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(evidence, credential, receipt) != nil {
		t.Fatalf("HBA fencer failed: %v", err)
	}
	if replaceCalls != 1 || attestor.calls != 2 {
		t.Fatalf("calls = replace %d, attestor %d", replaceCalls, attestor.calls)
	}
	drifting := &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorTestCandidate{
		digest: selector.controlSessionsSHA256, driftAfterFirst: true,
	}
	fencer, err = newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAFencerPostgresCandidate(
		config, replace, drifting,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fencer.closeExactHostAdmission(ctx, selector, evidence, credential); err == nil {
		t.Fatal("accepted control-session drift after HBA reload")
	}
	if _, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAFencerPostgresCandidate(
		config, replace, nil,
	); err == nil {
		t.Fatal("constructed HBA fencer without cooperative control-session attestor")
	}
}
