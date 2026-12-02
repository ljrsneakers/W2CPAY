package finalityanchorwitnessrestorecontrollerpgv2

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessrestorev2"
)

func TestRealPGVerifyAndRecordControllerAttestationV2(t *testing.T) {
	adminDSN := os.Getenv("W2CPAY_WITNESS_RESTORE_CONTROLLER_PG_V2_ADMIN_DSN")
	verifierDSN := os.Getenv("W2CPAY_WITNESS_RESTORE_CONTROLLER_PG_V2_VERIFIER_DSN")
	keyRotatorDSN := os.Getenv("W2CPAY_WITNESS_RESTORE_CONTROLLER_PG_V2_KEY_ROTATOR_DSN")
	if adminDSN == "" || verifierDSN == "" || keyRotatorDSN == "" {
		t.Skip("real restore controller PG fixture is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	verifierPool, err := pgxpool.New(ctx, verifierDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer verifierPool.Close()
	keyRotatorPool, err := pgxpool.New(ctx, keyRotatorDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer keyRotatorPool.Close()

	oldPublicKey, oldPrivateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, err = admin.Exec(ctx, `update w2cpay_finality_anchor_witness_restore_v2.controller_key_generations
set ed25519_public_key=$1 where deployment_root_id='deployment.candidate' and key_generation=1`, oldPublicKey)
	if err != nil {
		t.Fatal(err)
	}
	_, err = admin.Exec(ctx, `update w2cpay_finality_anchor_witness_restore_v2.restore_roots
set external_incarnation=3,phase='DISABLED',backup_identity_sha256=repeat('b',64),
    database_cluster_identity_sha256=repeat('c',64),reconciliation_manifest_sha256=null,
    reconciliation_manifest_raw=null,evidence_valid_through_unix_micros=null,
    reconciled_at=null,enabled_at=null
where deployment_root_id='deployment.candidate' and principal_id='principal.candidate'`)
	if err != nil {
		t.Fatal(err)
	}
	rotator, err := NewKeyRotatorV2(keyRotatorPool, ConfigV2{DeploymentRootID: "deployment.candidate", PrincipalID: "principal.candidate"})
	if err != nil {
		t.Fatal(err)
	}
	rotationOutcome, err := rotator.RotateV2(ctx, ControllerKeyRotationV2{
		ExpectedGeneration: 1, ExpectedKeyID: "controller.candidate", ExpectedPublicKey: oldPublicKey,
		NewGeneration: 2, NewKeyID: "controller.rotated", NewPublicKey: publicKey,
	})
	if err != nil || rotationOutcome.KeyGeneration != 2 || rotationOutcome.ControllerKeyID != "controller.rotated" {
		t.Fatal(err)
	}
	_, err = admin.Exec(ctx, `update w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings set active=false where principal_id='principal.candidate'`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = admin.Exec(ctx, `update w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings set active=false where principal_id='principal.candidate'`)
	if err != nil {
		t.Fatal(err)
	}
	var authorizationGeneration, policyRevision uint64
	var policySHA, endpointSHA string
	err = admin.QueryRow(ctx, `select principal_authorization_generation,current_policy_revision,current_witness_policy_sha256,endpoint_manifest_sha256
from w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots where principal_id='principal.candidate'`).Scan(
		&authorizationGeneration, &policyRevision, &policySHA, &endpointSHA,
	)
	if err != nil {
		t.Fatal(err)
	}
	now := uint64(time.Now().UnixMicro())
	manifest, err := finalityanchorwitnessrestorev2.NewReconciliationManifestV2(finalityanchorwitnessrestorev2.ReconciliationManifestFieldsV2{
		DeploymentRootID: "deployment.candidate", ExternalIncarnation: 3,
		BackupIdentitySHA256: repeatDigestV2('b'), DatabaseClusterIdentitySHA256: repeatDigestV2('c'),
		PrincipalID: "principal.candidate", WitnessAuthorizationGeneration: authorizationGeneration,
		WitnessPolicyRevision: policyRevision, WitnessPolicySHA256: policySHA, EndpointManifestSHA256: endpointSHA,
		ServerCAGeneration: 7, ServerCABundleSHA256: repeatDigestV2('f'),
		ClientMappingGeneration: 8, ClientCertificateSPKISHA256: repeatDigestV2('1'),
		UnresolvedIntentsSHA256: repeatDigestV2('2'), DispatchFencesSHA256: repeatDigestV2('3'),
		AdmissionHighWaterSHA256: repeatDigestV2('4'), WitnessResultsHighWaterSHA256: repeatDigestV2('5'),
		EvidenceIssuedAtUnixMicros: now - 1_000_000, EvidenceValidThroughUnixMicros: now + 300_000_000,
	})
	if err != nil {
		t.Fatal(err)
	}
	attestation, err := finalityanchorwitnessrestorev2.NewControllerAttestationV2("controller.rotated", manifest, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	store, err := New(verifierPool, ConfigV2{DeploymentRootID: "deployment.candidate", PrincipalID: "principal.candidate"})
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := finalityanchorwitnessrestorev2.NewControllerVerifierV2(store)
	if err != nil {
		t.Fatal(err)
	}
	oldAttestation, err := finalityanchorwitnessrestorev2.NewControllerAttestationV2("controller.candidate", manifest, oldPrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = verifier.VerifyAndRecordV2(ctx, oldAttestation); !errors.Is(err, finalityanchorwitnessrestorev2.ErrControllerCommitUnknownV2) {
		t.Fatalf("old controller key was not rejected: %v", err)
	}
	var count int
	err = admin.QueryRow(ctx, `select count(*) from w2cpay_finality_anchor_witness_restore_v2.verified_reconciliations
where deployment_root_id='deployment.candidate' and principal_id='principal.candidate' and external_incarnation=3`).Scan(&count)
	if err != nil || count != 0 {
		t.Fatalf("old key produced reconciliation count=%d err=%v", count, err)
	}
	verified, err := verifier.VerifyAndRecordV2(ctx, attestation)
	if err != nil {
		t.Fatal(err)
	}
	_, keyID, _, _, err := verified.SnapshotV2()
	if err != nil || keyID != "controller.rotated" {
		t.Fatalf("verified result key=%s err=%v", keyID, err)
	}
	err = admin.QueryRow(ctx, `select count(*) from w2cpay_finality_anchor_witness_restore_v2.verified_reconciliations
where deployment_root_id='deployment.candidate' and principal_id='principal.candidate' and external_incarnation=3`).Scan(&count)
	if err != nil || count != 1 {
		t.Fatalf("verified reconciliation count=%d err=%v", count, err)
	}
	resolver, err := finalityanchorwitnessrestorev2.NewControllerResolverV2(store)
	if err != nil {
		t.Fatal(err)
	}
	status, resolved, err := resolver.ResolveV2(ctx, attestation)
	if err != nil || status != finalityanchorwitnessrestorev2.ControllerResolutionExactV2 {
		t.Fatalf("exact resolution status=%s err=%v", status, err)
	}
	_, resolvedKeyID, _, _, err := resolved.SnapshotV2()
	if err != nil || resolvedKeyID != "controller.rotated" {
		t.Fatalf("resolved result key=%s err=%v", resolvedKeyID, err)
	}
	status, _, err = resolver.ResolveV2(ctx, oldAttestation)
	if status != finalityanchorwitnessrestorev2.ControllerResolutionConflictV2 || !errors.Is(err, finalityanchorwitnessrestorev2.ErrControllerConflictV2) {
		t.Fatalf("conflicting resolution status=%s err=%v", status, err)
	}
	missingFields, err := manifest.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	missingFields.ExternalIncarnation = 4
	missingManifest, err := finalityanchorwitnessrestorev2.NewReconciliationManifestV2(missingFields)
	if err != nil {
		t.Fatal(err)
	}
	missingAttestation, err := finalityanchorwitnessrestorev2.NewControllerAttestationV2("controller.rotated", missingManifest, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	status, _, err = resolver.ResolveV2(ctx, missingAttestation)
	if err != nil || status != finalityanchorwitnessrestorev2.ControllerResolutionMissingV2 {
		t.Fatalf("missing resolution status=%s err=%v", status, err)
	}
	_, err = rotator.RotateV2(ctx, ControllerKeyRotationV2{
		ExpectedGeneration: 2, ExpectedKeyID: "controller.rotated", ExpectedPublicKey: publicKey,
		NewGeneration: 3, NewKeyID: "controller.forbidden", NewPublicKey: bytes.Repeat([]byte{0x33}, ed25519.PublicKeySize),
	})
	if !errors.Is(err, finalityanchorwitnessrestorev2.ErrControllerConflictV2) {
		t.Fatalf("post-reconciliation key rotation err=%v", err)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_REAL_VERIFIED_OK|1")
	t.Log("FINALITY_ANCHOR_WITNESS_RESTORE_CONTROLLER_PG_V2_REAL_RESOLVER_OK|1")
}

func TestRealPGDisableCommitAcknowledgementLossResolvesExactV2(t *testing.T) {
	directDSN := os.Getenv("W2CPAY_WITNESS_RESTORE_CONTROLLER_PG_V2_CONTROLLER_DSN")
	proxyDSN := os.Getenv("W2CPAY_WITNESS_RESTORE_CONTROLLER_PG_V2_UNKNOWN_PROXY_CONTROLLER_DSN")
	if directDSN == "" || proxyDSN == "" {
		t.Skip("real restore disable COMMIT acknowledgement fixture is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	proxyPool, err := pgxpool.New(ctx, proxyDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer proxyPool.Close()
	tx, err := proxyPool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadWrite})
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `select w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2(
        'deployment.candidate','principal.candidate',4,repeat('d',64),repeat('e',64))`)
	if err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		t.Fatalf("disable before COMMIT failed: %v", err)
	}
	if err = tx.Commit(ctx); err == nil {
		t.Fatal("suppressed COMMIT acknowledgement was reported as successful")
	}

	directPool, err := pgxpool.New(ctx, directDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer directPool.Close()
	resolveTx, err := directPool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resolveTx.Rollback(context.WithoutCancel(ctx)) }()
	var status string
	err = resolveTx.QueryRow(ctx, `select w2cpay_finality_anchor_witness_restore_v2.resolve_disabled_runtime_v2(
        'deployment.candidate','principal.candidate',4,repeat('d',64),repeat('e',64))`).Scan(&status)
	if err != nil || status != "EXACT_DISABLED" {
		t.Fatalf("fresh read-only disable resolution status=%q err=%v", status, err)
	}
	if err = resolveTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_DISABLE_COMMIT_ACK_SUPPRESSION_OK|1")
}

func TestRealPGDisableCommitRollbackAcknowledgementLossDoesNotResolveExactV2(t *testing.T) {
	directDSN := os.Getenv("W2CPAY_WITNESS_RESTORE_CONTROLLER_PG_V2_CONTROLLER_DSN")
	proxyDSN := os.Getenv("W2CPAY_WITNESS_RESTORE_CONTROLLER_PG_V2_ROLLBACK_PROXY_CONTROLLER_DSN")
	if directDSN == "" || proxyDSN == "" {
		t.Skip("real restore disable COMMIT rollback acknowledgement fixture is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	proxyPool, err := pgxpool.New(ctx, proxyDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer proxyPool.Close()
	tx, err := proxyPool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadWrite})
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `select w2cpay_finality_anchor_witness_restore_v2.disable_restored_runtime_v2(
        'deployment.candidate','principal.candidate',5,repeat('6',64),repeat('7',64))`)
	if err != nil {
		_ = tx.Rollback(context.WithoutCancel(ctx))
		t.Fatalf("disable before deferred COMMIT fault failed: %v", err)
	}
	if err = tx.Commit(ctx); err == nil {
		t.Fatal("suppressed rollback acknowledgement was reported as successful")
	}

	directPool, err := pgxpool.New(ctx, directDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer directPool.Close()
	resolveTx, err := directPool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resolveTx.Rollback(context.WithoutCancel(ctx)) }()
	var status string
	err = resolveTx.QueryRow(ctx, `select w2cpay_finality_anchor_witness_restore_v2.resolve_disabled_runtime_v2(
        'deployment.candidate','principal.candidate',5,repeat('6',64),repeat('7',64))`).Scan(&status)
	if err != nil || status != "CONFLICT" {
		t.Fatalf("rolled-back disable resolution status=%q err=%v", status, err)
	}
	if err = resolveTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_RESTORE_REENABLE_V2_DISABLE_COMMIT_ROLLBACK_ACK_SUPPRESSION_OK|1")
}

func repeatDigestV2(value byte) string {
	result := make([]byte, 64)
	for index := range result {
		result[index] = value
	}
	return string(result)
}
