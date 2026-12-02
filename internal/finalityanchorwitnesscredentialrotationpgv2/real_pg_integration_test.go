package finalityanchorwitnesscredentialrotationpgv2

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactresultv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationapprovalv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

type rotationArmStoreV2 struct{ policySHA string }
type rotationArmTxV2 struct{ policySHA string }

func (s rotationArmStoreV2) WithLinearizableFenceArm(ctx context.Context, spec finalityanchorwitnessdispatchfencev2.FenceSpecV2, fn func(finalityanchorwitnessdispatchfencev2.ArmTransactionV2) error) error {
	return fn(rotationArmTxV2{policySHA: s.policySHA})
}
func (tx rotationArmTxV2) LoadCurrentArmAuthorityForUpdate(_ context.Context, spec finalityanchorwitnessdispatchfencev2.FenceSpecV2) (finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityV2, error) {
	f, err := spec.FieldsV2()
	if err != nil {
		return finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityV2{}, err
	}
	return finalityanchorwitnessdispatchfencev2.NewProtectedArmAuthorityV2(finalityanchorwitnessdispatchfencev2.ProtectedArmAuthorityFieldsV2{
		DurableIntentSHA256: f.DurableIntentSHA256, IntentID: f.IntentID, EffectID: f.EffectID,
		PrincipalID: f.PrincipalID, WitnessNamespace: f.WitnessNamespace, Operation: f.Operation,
		IdempotencyKey: f.IdempotencyKey, MutationRequestSHA256: f.MutationRequestSHA256,
		WitnessEndpointManifestSHA256: f.WitnessEndpointManifestSHA256,
		WitnessPolicyRevision:         f.WitnessPolicyRevision, CurrentWitnessPolicySHA256: tx.policySHA,
	})
}
func (rotationArmTxV2) InsertOrLoadArmedFence(_ context.Context, fence finalityanchorwitnessdispatchfencev2.ArmedFenceV2) (finalityanchorwitnessdispatchfencev2.ArmSlotV2, error) {
	return finalityanchorwitnessdispatchfencev2.NewKnownNewArmedSlotV2(fence)
}

type rotationDurableDocumentV2 struct {
	Schema                        string `json:"schema"`
	Phase                         string `json:"phase"`
	IntentID                      string `json:"intent_id"`
	EffectID                      string `json:"effect_id"`
	PrincipalID                   string `json:"principal_id"`
	StateNamespace                string `json:"state_namespace"`
	Operation                     string `json:"operation"`
	IdempotencyKey                string `json:"idempotency_key"`
	MutationRequestSHA256         string `json:"mutation_request_sha256"`
	MutationRequestBase64         string `json:"mutation_request_base64"`
	WitnessEndpointManifestSHA256 string `json:"witness_endpoint_manifest_sha256"`
	WitnessPolicyRevision         uint64 `json:"witness_policy_revision"`
}

type rotationArmedBlockerV2 struct {
	selector  finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2
	armedRaw  []byte
	armedSHA  string
	policySHA string
}

func TestRealPGRotateCredentialKnownCommitV2(t *testing.T) {
	adminDSN := os.Getenv("W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_ADMIN_DSN")
	rotatorDSN := os.Getenv("W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_ROTATOR_DSN")
	dispatcherDSN := os.Getenv("W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_DISPATCHER_DSN")
	securityDSN := os.Getenv("W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_SECURITY_APPROVER_DSN")
	securityUnknownDSN := os.Getenv("W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_SECURITY_APPROVER_UNKNOWN_PROXY_DSN")
	securityRollbackUnknownDSN := os.Getenv("W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_SECURITY_APPROVER_ROLLBACK_PROXY_DSN")
	operationsDSN := os.Getenv("W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_OPERATIONS_APPROVER_DSN")
	operationsUnknownDSN := os.Getenv("W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_OPERATIONS_APPROVER_UNKNOWN_PROXY_DSN")
	operationsRollbackUnknownDSN := os.Getenv("W2CPAY_WITNESS_CREDENTIAL_ROTATION_PG_V2_OPERATIONS_APPROVER_ROLLBACK_PROXY_DSN")
	if adminDSN == "" || rotatorDSN == "" || dispatcherDSN == "" || securityDSN == "" || securityUnknownDSN == "" || securityRollbackUnknownDSN == "" || operationsDSN == "" || operationsUnknownDSN == "" || operationsRollbackUnknownDSN == "" {
		t.Skip("real credential rotation PG fixture is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	rotatorConfig, err := pgxpool.ParseConfig(rotatorDSN)
	if err != nil {
		t.Fatal(err)
	}
	rotatorConfig.MaxConns = 1
	rotatorConfig.ConnConfig.RuntimeParams["application_name"] = "w2cpay-rotation-blocked-writer-v2"
	rotatorPool, err := pgxpool.NewWithConfig(ctx, rotatorConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer rotatorPool.Close()
	securityPool, err := pgxpool.New(ctx, securityDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer securityPool.Close()
	securityUnknownPool, err := pgxpool.New(ctx, securityUnknownDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer securityUnknownPool.Close()
	securityRollbackUnknownPool, err := pgxpool.New(ctx, securityRollbackUnknownDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer securityRollbackUnknownPool.Close()
	operationsPool, err := pgxpool.New(ctx, operationsDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer operationsPool.Close()
	operationsUnknownPool, err := pgxpool.New(ctx, operationsUnknownDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer operationsUnknownPool.Close()
	operationsRollbackUnknownPool, err := pgxpool.New(ctx, operationsRollbackUnknownDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer operationsRollbackUnknownPool.Close()
	oldDER, oldSPKI := certificateFixtureV2(t)
	newDER, newSPKI, newKey := certificateAndKeyFixtureV2(t)
	securityPublic, securityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	operationsPublic, operationsPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := finalityanchorwitnesscredentialrotationapprovalv2.NewVerifierV2(
		finalityanchorwitnesscredentialrotationapprovalv2.VerifierConfigV2{
			SecurityKeyID: "security.rotation.key.1", SecurityPublicKey: securityPublic,
			OperationsKeyID: "operations.rotation.key.1", OperationsPublicKey: operationsPublic,
		})
	if err != nil {
		t.Fatal(err)
	}
	approvedStore, err := NewApproved(rotatorPool, ConfigV2{
		PrincipalID: "principal.candidate", Provisioner: &proofProviderFixtureV2{signer: newKey},
	}, verifier)
	if err != nil {
		t.Fatal(err)
	}
	caDER := caCertificateFixtureV2(t)
	oldFields := endpointFieldsRealPGV2(oldSPKI, 8)
	oldCARaw, err := finalityanchorwitnessdispatchv2.CanonicalServerCABundleV2([][]byte{caDER})
	if err != nil {
		t.Fatal(err)
	}
	oldFields.ServerCABundleSHA256 = digestRotationBytesV2(oldCARaw)
	oldManifest, err := finalityanchorwitnessintentv2.NewEndpointManifestV2(oldFields)
	if err != nil {
		t.Fatal(err)
	}
	oldRaw, err := oldManifest.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	oldSHA, err := oldManifest.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	provisionRotationRealPGV2(t, ctx, admin, oldFields, oldRaw, oldSHA, oldDER, oldCARaw)
	blocker := provisionArmedRotationBlockerV2(t, ctx, admin, oldFields, oldSHA)
	blockedFields := endpointFieldsRealPGV2(newSPKI, 9)
	blockedFields.ServerCABundleSHA256 = oldFields.ServerCABundleSHA256
	blockedRotation := RotationFieldsV2{
		ExpectedPolicyRevision: 19, ExpectedOldManifestSHA256: oldSHA,
		ExpectedOldMappingGeneration: 8, ExpectedOldClientSPKISHA256: oldSPKI,
		NewManifestFields: blockedFields, ClientCertificateChainDER: [][]byte{newDER},
		CredentialLocator: "hsm.client-candidate-generation-9",
	}
	blockedApproved := approveRotationRealPGV2(t, verifier, securityPrivate, operationsPrivate,
		"rotation.command.pg.blocked.1", blockedRotation)
	registerApprovedRotationRealPGV2(t, ctx, verifier, securityPool, operationsPool, blockedApproved)
	if _, err = approvedStore.RotateApproved(ctx, blockedApproved); !errors.Is(err, ErrConflictV2) {
		t.Fatalf("ARMED fence did not block rotation: %v", err)
	}
	assertRotationWaitsBehindArmedEndpointV2(t, ctx, admin, dispatcherDSN, approvedStore, blockedApproved, blocker)
	if _, err = admin.Exec(ctx, `truncate w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences cascade`); err != nil {
		t.Fatal(err)
	}

	newFields := endpointFieldsRealPGV2(newSPKI, 9)
	newFields.ServerCABundleSHA256 = oldFields.ServerCABundleSHA256
	rotation := RotationFieldsV2{
		ExpectedPolicyRevision: 19, ExpectedOldManifestSHA256: oldSHA,
		ExpectedOldMappingGeneration: 8, ExpectedOldClientSPKISHA256: oldSPKI,
		NewManifestFields: newFields, ClientCertificateChainDER: [][]byte{newDER},
		CredentialLocator: "hsm.client-candidate-generation-9",
	}
	command := finalityanchorwitnesscredentialrotationapprovalv2.CommandFieldsV2{
		CommandID: "rotation.command.pg.real.1", ActorID: "admin.rotation.pg.real", Rotation: rotation,
	}
	signingMessage, err := finalityanchorwitnesscredentialrotationapprovalv2.SigningMessageV2(command)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := verifier.VerifyV2(command,
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{
			KeyID: "security.rotation.key.1", Signature: ed25519.Sign(securityPrivate, signingMessage),
		},
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{
			KeyID: "operations.rotation.key.1", Signature: ed25519.Sign(operationsPrivate, signingMessage),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	approvalView, err := verifier.ViewV2(approved)
	if err != nil {
		t.Fatal(err)
	}
	ackLossCommand := command
	ackLossCommand.CommandID = "rotation.command.pg.approval-ack-loss.1"
	ackLossMessage, err := finalityanchorwitnesscredentialrotationapprovalv2.SigningMessageV2(ackLossCommand)
	if err != nil {
		t.Fatal(err)
	}
	ackLossAttestation, err := verifier.VerifyAttestationV2(ackLossCommand,
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalRoleSecurityV2,
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{
			KeyID: "security.rotation.key.1", Signature: ed25519.Sign(securityPrivate, ackLossMessage),
		})
	if err != nil {
		t.Fatal(err)
	}
	unknownRegistrar, err := NewApprovalRegistrarV2(securityUnknownPool, verifier, ApprovalRoleSecurityV2)
	if err != nil {
		t.Fatal(err)
	}
	if err = unknownRegistrar.RegisterV2(ctx, ackLossAttestation); !errors.Is(err, ErrCommitUnknownV2) {
		t.Fatalf("suppressed approval COMMIT acknowledgement was not unknown: %v", err)
	}
	directRegistrar, err := NewApprovalRegistrarV2(securityPool, verifier, ApprovalRoleSecurityV2)
	if err != nil {
		t.Fatal(err)
	}
	if status, resolveErr := directRegistrar.ResolveV2(ctx, ackLossAttestation); resolveErr != nil || status != ApprovalResolutionExactV2 {
		t.Fatalf("committed approval did not resolve exact: status=%s err=%v", status, resolveErr)
	}
	if err = directRegistrar.RegisterV2(ctx, ackLossAttestation); err != nil {
		t.Fatalf("exact approval retry after suppressed COMMIT acknowledgement failed: %v", err)
	}
	ackLossView, err := verifier.ViewAttestationV2(ackLossAttestation)
	if err != nil {
		t.Fatal(err)
	}
	var ackLossRows, ackLossOperationsRows int
	if err = admin.QueryRow(ctx, `select count(*) from w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2 where command_sha256=$1`, ackLossView.CommandSHA256).Scan(&ackLossRows); err != nil || ackLossRows != 1 {
		t.Fatalf("approval COMMIT acknowledgement recovery cardinality mismatch: rows=%d err=%v", ackLossRows, err)
	}
	if err = admin.QueryRow(ctx, `select count(*) from w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2 where command_sha256=$1 and approval_role='OPERATIONS'`, ackLossView.CommandSHA256).Scan(&ackLossOperationsRows); err != nil || ackLossOperationsRows != 0 {
		t.Fatalf("approval COMMIT acknowledgement recovery crossed roles: rows=%d err=%v", ackLossOperationsRows, err)
	}
	fmt.Println("FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_APPROVAL_COMMIT_ACK_SUPPRESSION_OK|1")
	operationsAckCommand := command
	operationsAckCommand.CommandID = "rotation.command.pg.operations-approval-ack-loss.1"
	operationsAckMessage, err := finalityanchorwitnesscredentialrotationapprovalv2.SigningMessageV2(operationsAckCommand)
	if err != nil {
		t.Fatal(err)
	}
	operationsAckAttestation, err := verifier.VerifyAttestationV2(operationsAckCommand,
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalRoleOperationsV2,
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{
			KeyID: "operations.rotation.key.1", Signature: ed25519.Sign(operationsPrivate, operationsAckMessage),
		})
	if err != nil {
		t.Fatal(err)
	}
	operationsUnknownRegistrar, err := NewApprovalRegistrarV2(operationsUnknownPool, verifier, ApprovalRoleOperationsV2)
	if err != nil {
		t.Fatal(err)
	}
	if err = operationsUnknownRegistrar.RegisterV2(ctx, operationsAckAttestation); !errors.Is(err, ErrCommitUnknownV2) {
		t.Fatalf("suppressed operations approval COMMIT acknowledgement was not unknown: %v", err)
	}
	operationsDirectRegistrar, err := NewApprovalRegistrarV2(operationsPool, verifier, ApprovalRoleOperationsV2)
	if err != nil {
		t.Fatal(err)
	}
	if status, resolveErr := operationsDirectRegistrar.ResolveV2(ctx, operationsAckAttestation); resolveErr != nil || status != ApprovalResolutionExactV2 {
		t.Fatalf("committed operations approval did not resolve exact: status=%s err=%v", status, resolveErr)
	}
	if err = operationsDirectRegistrar.RegisterV2(ctx, operationsAckAttestation); err != nil {
		t.Fatalf("exact operations approval retry after suppressed COMMIT acknowledgement failed: %v", err)
	}
	operationsAckView, err := verifier.ViewAttestationV2(operationsAckAttestation)
	if err != nil {
		t.Fatal(err)
	}
	var operationsAckRows, operationsAckSecurityRows int
	if err = admin.QueryRow(ctx, `select count(*) from w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2 where command_sha256=$1`, operationsAckView.CommandSHA256).Scan(&operationsAckRows); err != nil || operationsAckRows != 1 {
		t.Fatalf("operations approval COMMIT acknowledgement recovery cardinality mismatch: rows=%d err=%v", operationsAckRows, err)
	}
	if err = admin.QueryRow(ctx, `select count(*) from w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2 where command_sha256=$1 and approval_role='SECURITY'`, operationsAckView.CommandSHA256).Scan(&operationsAckSecurityRows); err != nil || operationsAckSecurityRows != 0 {
		t.Fatalf("operations approval COMMIT acknowledgement recovery crossed roles: rows=%d err=%v", operationsAckSecurityRows, err)
	}
	fmt.Println("FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_OPERATIONS_APPROVAL_COMMIT_ACK_SUPPRESSION_OK|1")
	rollbackCommand := command
	rollbackCommand.CommandID = "rotation.command.pg.approval-rollback-ack-loss.1"
	rollbackMessage, err := finalityanchorwitnesscredentialrotationapprovalv2.SigningMessageV2(rollbackCommand)
	if err != nil {
		t.Fatal(err)
	}
	rollbackAttestation, err := verifier.VerifyAttestationV2(rollbackCommand,
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalRoleSecurityV2,
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{
			KeyID: "security.rotation.key.1", Signature: ed25519.Sign(securityPrivate, rollbackMessage),
		})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(ctx, `create function w2cpay_finality_anchor_witness_credential_rotation_pg_v2._test_force_approval_commit_rollback_v2()
returns trigger language plpgsql as $fn$ begin
  if new.command_id='rotation.command.pg.approval-rollback-ack-loss.1' then
    raise exception using errcode='P2399',message='test deferred approval rollback';
  end if;
  return new;
end $fn$;
revoke all on function w2cpay_finality_anchor_witness_credential_rotation_pg_v2._test_force_approval_commit_rollback_v2() from public;
create constraint trigger test_force_approval_commit_rollback_v2
after insert on w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2
deferrable initially deferred for each row execute function
w2cpay_finality_anchor_witness_credential_rotation_pg_v2._test_force_approval_commit_rollback_v2()`); err != nil {
		t.Fatal(err)
	}
	rollbackUnknownRegistrar, err := NewApprovalRegistrarV2(securityRollbackUnknownPool, verifier, ApprovalRoleSecurityV2)
	if err != nil {
		t.Fatal(err)
	}
	if err = rollbackUnknownRegistrar.RegisterV2(ctx, rollbackAttestation); !errors.Is(err, ErrCommitUnknownV2) {
		t.Fatalf("suppressed approval rollback acknowledgement was not unknown: %v", err)
	}
	if status, resolveErr := directRegistrar.ResolveV2(ctx, rollbackAttestation); resolveErr != nil || status != ApprovalResolutionMissingV2 {
		t.Fatalf("rolled-back approval did not resolve missing: status=%s err=%v", status, resolveErr)
	}
	rollbackView, err := verifier.ViewAttestationV2(rollbackAttestation)
	if err != nil {
		t.Fatal(err)
	}
	var rollbackRows int
	if err = admin.QueryRow(ctx, `select count(*) from w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2 where command_sha256=$1`, rollbackView.CommandSHA256).Scan(&rollbackRows); err != nil || rollbackRows != 0 {
		t.Fatalf("rolled-back approval unexpectedly persisted: rows=%d err=%v", rollbackRows, err)
	}
	if _, err = admin.Exec(ctx, `drop trigger test_force_approval_commit_rollback_v2 on w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2;
drop function w2cpay_finality_anchor_witness_credential_rotation_pg_v2._test_force_approval_commit_rollback_v2()`); err != nil {
		t.Fatal(err)
	}
	if err = directRegistrar.RegisterV2(ctx, rollbackAttestation); err != nil {
		t.Fatalf("exact approval retry after suppressed rollback acknowledgement failed: %v", err)
	}
	if err = admin.QueryRow(ctx, `select count(*) from w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2 where command_sha256=$1`, rollbackView.CommandSHA256).Scan(&rollbackRows); err != nil || rollbackRows != 1 {
		t.Fatalf("approval rollback acknowledgement recovery cardinality mismatch: rows=%d err=%v", rollbackRows, err)
	}
	fmt.Println("FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_APPROVAL_COMMIT_ROLLBACK_ACK_SUPPRESSION_OK|1")
	operationsRollbackCommand := command
	operationsRollbackCommand.CommandID = "rotation.command.pg.operations-approval-rollback-ack-loss.1"
	operationsRollbackMessage, err := finalityanchorwitnesscredentialrotationapprovalv2.SigningMessageV2(operationsRollbackCommand)
	if err != nil {
		t.Fatal(err)
	}
	operationsRollbackAttestation, err := verifier.VerifyAttestationV2(operationsRollbackCommand,
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalRoleOperationsV2,
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{
			KeyID: "operations.rotation.key.1", Signature: ed25519.Sign(operationsPrivate, operationsRollbackMessage),
		})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(ctx, `create function w2cpay_finality_anchor_witness_credential_rotation_pg_v2._test_force_operations_approval_commit_rollback_v2()
returns trigger language plpgsql as $fn$ begin
  if new.command_id='rotation.command.pg.operations-approval-rollback-ack-loss.1' then
    raise exception using errcode='P2399',message='test deferred operations approval rollback';
  end if;
  return new;
end $fn$;
revoke all on function w2cpay_finality_anchor_witness_credential_rotation_pg_v2._test_force_operations_approval_commit_rollback_v2() from public;
create constraint trigger test_force_operations_approval_commit_rollback_v2
after insert on w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2
deferrable initially deferred for each row execute function
w2cpay_finality_anchor_witness_credential_rotation_pg_v2._test_force_operations_approval_commit_rollback_v2()`); err != nil {
		t.Fatal(err)
	}
	operationsRollbackRegistrar, err := NewApprovalRegistrarV2(operationsRollbackUnknownPool, verifier, ApprovalRoleOperationsV2)
	if err != nil {
		t.Fatal(err)
	}
	if err = operationsRollbackRegistrar.RegisterV2(ctx, operationsRollbackAttestation); !errors.Is(err, ErrCommitUnknownV2) {
		t.Fatalf("suppressed operations approval rollback acknowledgement was not unknown: %v", err)
	}
	if status, resolveErr := operationsDirectRegistrar.ResolveV2(ctx, operationsRollbackAttestation); resolveErr != nil || status != ApprovalResolutionMissingV2 {
		t.Fatalf("rolled-back operations approval did not resolve missing: status=%s err=%v", status, resolveErr)
	}
	operationsRollbackView, err := verifier.ViewAttestationV2(operationsRollbackAttestation)
	if err != nil {
		t.Fatal(err)
	}
	var operationsRollbackRows int
	if err = admin.QueryRow(ctx, `select count(*) from w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2 where command_sha256=$1`, operationsRollbackView.CommandSHA256).Scan(&operationsRollbackRows); err != nil || operationsRollbackRows != 0 {
		t.Fatalf("rolled-back operations approval unexpectedly persisted: rows=%d err=%v", operationsRollbackRows, err)
	}
	if _, err = admin.Exec(ctx, `drop trigger test_force_operations_approval_commit_rollback_v2 on w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2;
drop function w2cpay_finality_anchor_witness_credential_rotation_pg_v2._test_force_operations_approval_commit_rollback_v2()`); err != nil {
		t.Fatal(err)
	}
	if err = operationsDirectRegistrar.RegisterV2(ctx, operationsRollbackAttestation); err != nil {
		t.Fatalf("exact operations approval retry after suppressed rollback acknowledgement failed: %v", err)
	}
	var operationsRollbackSecurityRows int
	if err = admin.QueryRow(ctx, `select count(*) from w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2 where command_sha256=$1`, operationsRollbackView.CommandSHA256).Scan(&operationsRollbackRows); err != nil || operationsRollbackRows != 1 {
		t.Fatalf("operations approval rollback recovery cardinality mismatch: rows=%d err=%v", operationsRollbackRows, err)
	}
	if err = admin.QueryRow(ctx, `select count(*) from w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2 where command_sha256=$1 and approval_role='SECURITY'`, operationsRollbackView.CommandSHA256).Scan(&operationsRollbackSecurityRows); err != nil || operationsRollbackSecurityRows != 0 {
		t.Fatalf("operations approval rollback recovery crossed roles: rows=%d err=%v", operationsRollbackSecurityRows, err)
	}
	fmt.Println("FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_OPERATIONS_APPROVAL_COMMIT_ROLLBACK_ACK_SUPPRESSION_OK|1")
	fmt.Println("FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_APPROVAL_EXACT_RESOLVER_OK|1")
	assertApprovalResolverWaitsForTerminalV2(t, ctx, admin, securityDSN, verifier, securityPrivate, command, true)
	assertApprovalResolverWaitsForTerminalV2(t, ctx, admin, securityDSN, verifier, securityPrivate, command, false)
	fmt.Println("FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_APPROVAL_RESOLVER_BARRIER_OK|1")
	if _, err = admin.Exec(ctx, `alter role w2cpay_fa_witness_credential_rotation_pg_v2_security_approver createrole`); err != nil {
		t.Fatal(err)
	}
	if _, err = securityPool.Exec(ctx, `select w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_security_approval_v2($1,$2,$3,$4,$5,$6)`,
		approvalView.CommandSHA256, approvalView.CommandID, approvalView.ActorID, approvalView.CommandRaw,
		approvalView.SecurityKeyID, approvalView.SecuritySignature); err == nil {
		t.Fatal("high-privilege security approver was accepted")
	}
	if _, err = admin.Exec(ctx, `alter role w2cpay_fa_witness_credential_rotation_pg_v2_security_approver nocreaterole`); err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(ctx, `grant execute on function w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_security_approval_v2(text,text,text,bytea,text,bytea) to w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver`); err != nil {
		t.Fatal(err)
	}
	if _, err = operationsPool.Exec(ctx, `select w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_operations_approval_v2($1,$2,$3,$4,$5,$6)`,
		approvalView.CommandSHA256, approvalView.CommandID, approvalView.ActorID, approvalView.CommandRaw,
		approvalView.OperationsKeyID, approvalView.OperationsSignature); err == nil {
		t.Fatal("operations approver extra function authority was accepted")
	}
	if _, err = admin.Exec(ctx, `revoke execute on function w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_security_approval_v2(text,text,text,bytea,text,bytea) from w2cpay_fa_witness_credential_rotation_pg_v2_operations_approver`); err != nil {
		t.Fatal(err)
	}
	var preApprovalRows int
	if err = admin.QueryRow(ctx, `select count(*) from w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2 where command_sha256=$1`, approvalView.CommandSHA256).Scan(&preApprovalRows); err != nil || preApprovalRows != 0 {
		t.Fatalf("approval ACL drift persisted attestation: rows=%d err=%v", preApprovalRows, err)
	}
	fmt.Println("FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_APPROVER_DYNAMIC_ACL_OK|1")
	registerApprovedRotationRealPGV2(t, ctx, verifier, securityPool, operationsPool, approved)
	var registeredApprovalRows int
	if err = admin.QueryRow(ctx, `select count(*) from w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2 where command_sha256=$1`, approvalView.CommandSHA256).Scan(&registeredApprovalRows); err != nil || registeredApprovalRows != 2 {
		t.Fatalf("exact approval replay changed durable cardinality: rows=%d err=%v", registeredApprovalRows, err)
	}
	fmt.Println("FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_APPROVAL_EXACT_REPLAY_OK|1")
	if _, err = admin.Exec(ctx, `alter role w2cpay_fa_witness_credential_rotation_pg_v2_rotator createrole`); err != nil {
		t.Fatal(err)
	}
	if _, err = approvedStore.RotateApproved(ctx, approved); err == nil {
		t.Fatal("rotator high-privilege role drift was accepted")
	}
	if _, err = admin.Exec(ctx, `alter role w2cpay_fa_witness_credential_rotation_pg_v2_rotator nocreaterole`); err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(ctx, `grant usage on schema w2cpay_finality_anchor_witness_admission_pg_v2 to w2cpay_fa_witness_credential_rotation_pg_v2_rotator`); err != nil {
		t.Fatal(err)
	}
	if _, err = approvedStore.RotateApproved(ctx, approved); err == nil {
		t.Fatal("rotator cross-schema privilege drift was accepted")
	}
	if _, err = admin.Exec(ctx, `revoke usage on schema w2cpay_finality_anchor_witness_admission_pg_v2 from w2cpay_fa_witness_credential_rotation_pg_v2_rotator`); err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(ctx, `grant execute on function w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_client_credential_v2(text,bigint,text,bigint,text,text,bytea,text,text,text,text,bigint,bigint,text,bytea[],text) to w2cpay_fa_witness_credential_rotation_pg_v2_rotator`); err != nil {
		t.Fatal(err)
	}
	if _, err = approvedStore.RotateApproved(ctx, approved); err == nil {
		t.Fatal("rotator extra function privilege drift was accepted")
	}
	if _, err = admin.Exec(ctx, `revoke execute on function w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_client_credential_v2(text,bigint,text,bigint,text,text,bytea,text,text,text,text,bigint,bigint,text,bytea[],text) from w2cpay_fa_witness_credential_rotation_pg_v2_rotator`); err != nil {
		t.Fatal(err)
	}
	var driftRevision, driftMappingGeneration int64
	if err = admin.QueryRow(ctx, `select root.current_policy_revision,mapping.mapping_generation
from w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots root
join w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings mapping using(principal_id)
where root.principal_id='principal.candidate'`).Scan(&driftRevision, &driftMappingGeneration); err != nil {
		t.Fatal(err)
	}
	if driftRevision != 19 || driftMappingGeneration != 8 {
		t.Fatalf("ACL drift reached credential authority: revision=%d generation=%d", driftRevision, driftMappingGeneration)
	}
	fmt.Println("FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_DYNAMIC_ACL_OK|1")
	outcome, err := approvedStore.RotateApproved(ctx, approved)
	if err != nil {
		t.Fatal(err)
	}
	if outcome.PolicyRevision != 20 || outcome.ClientMappingGeneration != 9 ||
		outcome.ClientCertificateSPKISHA256 != newSPKI {
		t.Fatalf("unexpected rotation outcome: %+v", outcome)
	}

	var revision int64
	var rootManifest, mappingSPKI string
	var mappingGeneration int64
	if err = admin.QueryRow(ctx, `select root.current_policy_revision,root.endpoint_manifest_sha256,
mapping.mapping_generation,mapping.client_certificate_spki_sha256
from w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots root
join w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings mapping
  on mapping.principal_id=root.principal_id
where root.principal_id='principal.candidate'`).Scan(
		&revision, &rootManifest, &mappingGeneration, &mappingSPKI,
	); err != nil {
		t.Fatal(err)
	}
	if revision != 20 || rootManifest != outcome.EndpointManifestSHA256 ||
		mappingGeneration != 9 || mappingSPKI != newSPKI {
		t.Fatalf("rotation facts mismatch: revision=%d manifest=%s generation=%d spki=%s",
			revision, rootManifest, mappingGeneration, mappingSPKI)
	}
	var manifestCount, generationCount, auditCount int
	if err = admin.QueryRow(ctx, `select
(select count(*) from w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests
 where client_principal_id='principal.candidate'),
(select count(*) from w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations
 where principal_id='principal.candidate'),
(select count(*) from w2cpay_finality_anchor_witness_credential_rotation_pg_v2.approved_rotation_audit_v2
 where principal_id='principal.candidate')`).Scan(&manifestCount, &generationCount, &auditCount); err != nil {
		t.Fatal(err)
	}
	if manifestCount != 2 || generationCount != 2 || auditCount != 1 {
		t.Fatalf("history/audit mismatch: manifests=%d generations=%d audits=%d", manifestCount, generationCount, auditCount)
	}

	replayed, err := approvedStore.RotateApproved(ctx, approved)
	if err != nil || replayed != outcome {
		t.Fatalf("exact approved replay mismatch: %+v %v", replayed, err)
	}

	_, err = rotatorPool.Exec(ctx, `select
w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_client_credential_v2(
null::text,null::bigint,null::text,null::bigint,null::text,null::text,null::bytea,
null::text,null::text,null::text,null::text,null::bigint,null::bigint,null::text,
null::bytea[],null::text)`)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("legacy unapproved rotation entry was not denied with 42501: %v", err)
	}

	_, err = rotatorPool.Exec(ctx, `update
w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings
set mapping_generation=10 where principal_id='principal.candidate'`)
	pgErr = nil
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("direct mapping DML was not denied with 42501: %v", err)
	}
	_, err = securityPool.Exec(ctx, `select w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_operations_approval_v2(null,null,null,null,null,null)`)
	pgErr = nil
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("security approver crossed into operations capability: %v", err)
	}
	_, err = securityPool.Exec(ctx, `select w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_operations_approval_v2(null,null,null,null,null,null)`)
	pgErr = nil
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("security approver crossed into operations resolver capability: %v", err)
	}
	_, err = operationsPool.Exec(ctx, `select w2cpay_finality_anchor_witness_credential_rotation_pg_v2.resolve_security_approval_v2(null,null,null,null,null,null)`)
	pgErr = nil
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("operations approver crossed into security resolver capability: %v", err)
	}
	conflictTx, err := securityPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = conflictTx.Exec(ctx, configureApprovalTransactionSQLV2); err != nil {
		t.Fatal(err)
	}
	_, err = conflictTx.Exec(ctx, resolveSecurityApprovalSQLV2,
		approvalView.CommandSHA256, approvalView.CommandID, "different.actor", approvalView.CommandRaw,
		approvalView.SecurityKeyID, approvalView.SecuritySignature)
	_ = conflictTx.Rollback(context.Background())
	pgErr = nil
	if !errors.As(err, &pgErr) || pgErr.Code != "P2301" {
		t.Fatalf("conflicting exact approval resolution was not rejected with P2301: %v", err)
	}
	_, err = rotatorPool.Exec(ctx, `select w2cpay_finality_anchor_witness_credential_rotation_pg_v2.register_security_approval_v2(null,null,null,null,null,null)`)
	pgErr = nil
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("rotator obtained approval registration capability: %v", err)
	}
	fmt.Println("FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_DURABLE_DUAL_APPROVAL_OK|1")
	fmt.Println("FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_REAL_ROTATION_OK|1")
}

func registerApprovedRotationRealPGV2(
	t *testing.T,
	ctx context.Context,
	verifier *finalityanchorwitnesscredentialrotationapprovalv2.VerifierV2,
	securityPool, operationsPool *pgxpool.Pool,
	approved finalityanchorwitnesscredentialrotationapprovalv2.ApprovedRotationV2,
) {
	t.Helper()
	security, err := NewApprovalRegistrarV2(securityPool, verifier, ApprovalRoleSecurityV2)
	if err != nil {
		t.Fatal(err)
	}
	operations, err := NewApprovalRegistrarV2(operationsPool, verifier, ApprovalRoleOperationsV2)
	if err != nil {
		t.Fatal(err)
	}
	view, err := verifier.ViewV2(approved)
	if err != nil {
		t.Fatal(err)
	}
	fields := finalityanchorwitnesscredentialrotationapprovalv2.CommandFieldsV2{CommandID: view.CommandID, ActorID: view.ActorID, Rotation: view.Rotation}
	securityAttestation, err := verifier.VerifyAttestationV2(fields, finalityanchorwitnesscredentialrotationapprovalv2.ApprovalRoleSecurityV2,
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{KeyID: view.SecurityKeyID, Signature: view.SecuritySignature})
	if err != nil {
		t.Fatal(err)
	}
	operationsAttestation, err := verifier.VerifyAttestationV2(fields, finalityanchorwitnesscredentialrotationapprovalv2.ApprovalRoleOperationsV2,
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{KeyID: view.OperationsKeyID, Signature: view.OperationsSignature})
	if err != nil {
		t.Fatal(err)
	}
	if err = security.RegisterV2(ctx, securityAttestation); err != nil {
		t.Fatal(err)
	}
	if err = operations.RegisterV2(ctx, operationsAttestation); err != nil {
		t.Fatal(err)
	}
	if err = security.RegisterV2(ctx, securityAttestation); err != nil {
		t.Fatalf("security attestation exact replay failed: %v", err)
	}
	if err = operations.RegisterV2(ctx, operationsAttestation); err != nil {
		t.Fatalf("operations attestation exact replay failed: %v", err)
	}
}

func digestRotationBytesV2(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func assertApprovalResolverWaitsForTerminalV2(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
	securityDSN string,
	verifier *finalityanchorwitnesscredentialrotationapprovalv2.VerifierV2,
	securityPrivate ed25519.PrivateKey,
	base finalityanchorwitnesscredentialrotationapprovalv2.CommandFieldsV2,
	commit bool,
) {
	t.Helper()
	suffix := "rollback"
	want := ApprovalResolutionMissingV2
	if commit {
		suffix = "commit"
		want = ApprovalResolutionExactV2
	}
	command := base
	command.CommandID = "rotation.command.pg.resolver-barrier." + suffix
	message, err := finalityanchorwitnesscredentialrotationapprovalv2.SigningMessageV2(command)
	if err != nil {
		t.Fatal(err)
	}
	attestation, err := verifier.VerifyAttestationV2(command,
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalRoleSecurityV2,
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{
			KeyID: "security.rotation.key.1", Signature: ed25519.Sign(securityPrivate, message),
		})
	if err != nil {
		t.Fatal(err)
	}
	view, err := verifier.ViewAttestationV2(attestation)
	if err != nil {
		t.Fatal(err)
	}
	holderConfig, err := pgxpool.ParseConfig(securityDSN)
	if err != nil {
		t.Fatal(err)
	}
	holderConfig.MaxConns = 1
	holderConfig.ConnConfig.RuntimeParams["application_name"] = "w2cpay-approval-holder-" + suffix
	holder, err := pgxpool.NewWithConfig(ctx, holderConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	tx, err := holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = tx.Rollback(context.Background())
		}
	}()
	if _, err = tx.Exec(ctx, registerSecurityApprovalSQLV2,
		view.CommandSHA256, view.CommandID, view.ActorID, view.CommandRaw, view.KeyID, view.Signature); err == nil {
		t.Fatal("approval registration accepted transaction without protected settings")
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	tx, err = holder.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	closed = false
	if _, err = tx.Exec(ctx, configureApprovalTransactionSQLV2); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, registerSecurityApprovalSQLV2,
		view.CommandSHA256, view.CommandID, view.ActorID, view.CommandRaw, view.KeyID, view.Signature); err != nil {
		t.Fatal(err)
	}
	var holderPID int32
	if err = tx.QueryRow(ctx, `select pg_backend_pid()`).Scan(&holderPID); err != nil {
		t.Fatal(err)
	}
	resolverConfig, err := pgxpool.ParseConfig(securityDSN)
	if err != nil {
		t.Fatal(err)
	}
	resolverConfig.MaxConns = 1
	resolverConfig.ConnConfig.RuntimeParams["application_name"] = "w2cpay-approval-resolver-" + suffix
	resolverPool, err := pgxpool.NewWithConfig(ctx, resolverConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer resolverPool.Close()
	resolver, err := NewApprovalRegistrarV2(resolverPool, verifier, ApprovalRoleSecurityV2)
	if err != nil {
		t.Fatal(err)
	}
	type resolutionResultV2 struct {
		status ApprovalResolutionStatusV2
		err    error
	}
	result := make(chan resolutionResultV2, 1)
	go func() {
		status, resolveErr := resolver.ResolveV2(ctx, attestation)
		result <- resolutionResultV2{status: status, err: resolveErr}
	}()
	deadline := time.Now().Add(5 * time.Second)
	blocked := false
	for time.Now().Before(deadline) {
		var blockers []int32
		scanErr := admin.QueryRow(ctx, `select pg_blocking_pids(pid) from pg_stat_activity
where application_name=$1 and wait_event_type='Lock'`, "w2cpay-approval-resolver-"+suffix).Scan(&blockers)
		if scanErr == nil {
			for _, blockerPID := range blockers {
				if blockerPID == holderPID {
					blocked = true
					break
				}
			}
		}
		if blocked {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !blocked {
		t.Fatal("approval resolver was not blocked by exact registration barrier")
	}
	if commit {
		err = tx.Commit(ctx)
	} else {
		err = tx.Rollback(ctx)
	}
	if err != nil {
		t.Fatal(err)
	}
	closed = true
	select {
	case resolved := <-result:
		if resolved.err != nil || resolved.status != want {
			t.Fatalf("approval resolver terminal outcome mismatch: status=%s want=%s err=%v", resolved.status, want, resolved.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("approval resolver remained blocked after registration terminal outcome")
	}
}

func approveRotationRealPGV2(
	t *testing.T,
	verifier *finalityanchorwitnesscredentialrotationapprovalv2.VerifierV2,
	securityPrivate ed25519.PrivateKey,
	operationsPrivate ed25519.PrivateKey,
	commandID string,
	rotation RotationFieldsV2,
) finalityanchorwitnesscredentialrotationapprovalv2.ApprovedRotationV2 {
	t.Helper()
	command := finalityanchorwitnesscredentialrotationapprovalv2.CommandFieldsV2{
		CommandID: commandID, ActorID: "admin.rotation.pg.real", Rotation: rotation,
	}
	message, err := finalityanchorwitnesscredentialrotationapprovalv2.SigningMessageV2(command)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := verifier.VerifyV2(command,
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{
			KeyID: "security.rotation.key.1", Signature: ed25519.Sign(securityPrivate, message),
		},
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{
			KeyID: "operations.rotation.key.1", Signature: ed25519.Sign(operationsPrivate, message),
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	return approved
}

func provisionArmedRotationBlockerV2(t *testing.T, ctx context.Context, admin *pgxpool.Pool, manifestFields finalityanchorwitnessintentv2.EndpointManifestFieldsV2, manifestSHA string) rotationArmedBlockerV2 {
	t.Helper()
	evidenceRaw, err := finalityanchorexactresultv2.CanonicalPrepareEvidenceV2(finalityanchorexactresultv2.PrepareEvidenceV2{
		Schema:       finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		CurrentEpoch: 1, CurrentFloorSHA256: digestTextFixtureV2("rotation-current-floor"),
		NextEpoch: 2, NextFloorSHA256: digestTextFixtureV2("rotation-next-floor"),
		HandoffReceiptSHA256: digestTextFixtureV2("rotation-handoff"),
		PendingStateSHA256:   digestTextFixtureV2("rotation-pending"), TransitionOperation: "commit-bundle",
	})
	if err != nil {
		t.Fatal(err)
	}
	requestRaw, err := finalityanchorexactresultv2.CanonicalRequestV2(finalityanchorexactresultv2.RequestV2{
		Schema: finalityanchorexactresultv2.RequestSchemaV2, RequestID: "request.rotation.armed",
		IdempotencyKey: "idem.rotation.armed", Operation: finalityanchorexactresultv2.OperationPrepare,
		StateNamespace: manifestFields.WitnessNamespace, PrincipalBindingSHA256: digestTextFixtureV2("binding"),
		ExpectedStateSequence: 1, ExpectedCheckpointSHA256: digestTextFixtureV2("rotation-checkpoint"),
		ExpectedPendingPrepareSHA256: string(bytes.Repeat([]byte{'0'}, 64)),
		EvidenceSchema:               finalityanchorexactresultv2.PrepareEvidenceSchemaV2,
		EvidenceSHA256:               digestRotationBytesV2(evidenceRaw), Evidence: evidenceRaw,
	})
	if err != nil {
		t.Fatal(err)
	}
	requestSHA, err := finalityanchorexactresultv2.MutationRequestSHA256(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	selector := finalityanchorwitnessdispatchv2.CurrentEndpointSelectorV2{
		IntentID: "intent.rotation.armed", EffectID: digestTextFixtureV2("effect.rotation.armed"),
		PrincipalID: "principal.candidate", WitnessNamespace: manifestFields.WitnessNamespace,
		Operation: finalityanchorexactresultv2.OperationPrepare, IdempotencyKey: "idem.rotation.armed",
		MutationRequestSHA256: requestSHA, WitnessEndpointManifestSHA256: manifestSHA, WitnessPolicyRevision: 19,
	}
	durableRaw, err := json.Marshal(rotationDurableDocumentV2{
		Schema: finalityanchorwitnessintentv2.IntentSchemaV2, Phase: finalityanchorwitnessintentv2.IntentPhaseResolveOnlyV2,
		IntentID: selector.IntentID, EffectID: selector.EffectID, PrincipalID: selector.PrincipalID,
		StateNamespace: selector.WitnessNamespace, Operation: selector.Operation, IdempotencyKey: selector.IdempotencyKey,
		MutationRequestSHA256: selector.MutationRequestSHA256, MutationRequestBase64: base64.RawURLEncoding.EncodeToString(requestRaw),
		WitnessEndpointManifestSHA256: manifestSHA, WitnessPolicyRevision: 19,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = finalityanchorwitnessintentv2.ParseCanonicalDurableIntentV2(durableRaw); err != nil {
		t.Fatal(err)
	}
	selector.DurableIntentSHA256 = digestRotationBytesV2(durableRaw)
	spec, err := finalityanchorwitnessdispatchfencev2.NewFenceSpecV2(selector)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := finalityanchorwitnessdispatchfencev2.NewArmEngineV2(rotationArmStoreV2{policySHA: manifestFields.WitnessPolicySHA256})
	if err != nil {
		t.Fatal(err)
	}
	armed, err := engine.Arm(ctx, spec).ArmedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	specRaw, _ := spec.CanonicalCopyV2()
	specSHA, _ := spec.SHA256V2()
	armedRaw, _ := armed.CanonicalCopyV2()
	armedSHA, _ := armed.SHA256V2()
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	statements := []struct {
		sql  string
		args []any
	}{
		{`insert into w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations(effect_id,intent_id,principal_id,idempotency_key,state_namespace,operation,mutation_request_sha256,canonical_request_raw,policy_revision,endpoint_manifest_sha256,effect_payload_operation_id,effect_payload_target_aggregate_id,effect_payload_expected_aggregate_version,effect_payload_expected_aggregate_state_sha256,effect_payload_next_aggregate_version,effect_payload_next_aggregate_state_sha256,active) values($1,$2,$3,$4,$5,$6,$7,$8,19,$9,'operation.fixture.effect-authority','journal.fixture.effect-authority',7,repeat('1',64),8,repeat('2',64),true)`, []any{selector.EffectID, selector.IntentID, selector.PrincipalID, selector.IdempotencyKey, selector.WitnessNamespace, selector.Operation, selector.MutationRequestSHA256, requestRaw, manifestSHA}},
		{`insert into w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(intent_id,effect_id,principal_id,state_namespace,operation,idempotency_key,mutation_request_sha256,canonical_request_raw,endpoint_manifest_sha256,policy_revision,phase,canonical_intent_sha256,canonical_intent_raw) values($1,$2,$3,$4,$5,$6,$7,$8,$9,19,'RESOLVE_ONLY',$10,$11)`, []any{selector.IntentID, selector.EffectID, selector.PrincipalID, selector.WitnessNamespace, selector.Operation, selector.IdempotencyKey, selector.MutationRequestSHA256, requestRaw, manifestSHA, selector.DurableIntentSHA256, durableRaw}},
		{`insert into w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences(armed_fence_sha256,armed_fence_raw,fence_spec_sha256,fence_spec_raw,phase,durable_intent_sha256,intent_id,effect_id,principal_id,witness_namespace,operation,idempotency_key,mutation_request_sha256,endpoint_manifest_sha256,policy_revision,current_witness_policy_sha256,principal_binding_sha256,server_ca_generation,server_ca_bundle_sha256,mapping_generation,client_certificate_spki_sha256) values($1,$2,$3,$4,'ARMED',$5,$6,$7,$8,$9,$10,$11,$12,$13,19,$14,$15,7,$16,8,$17)`, []any{armedSHA, armedRaw, specSHA, specRaw, selector.DurableIntentSHA256, selector.IntentID, selector.EffectID, selector.PrincipalID, selector.WitnessNamespace, selector.Operation, selector.IdempotencyKey, selector.MutationRequestSHA256, manifestSHA, manifestFields.WitnessPolicySHA256, digestTextFixtureV2("binding"), manifestFields.ServerCABundleSHA256, manifestFields.ClientCertificateSPKISHA256}},
	}
	for _, statement := range statements {
		if _, err = tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("provision ARMED rotation blocker: %v", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return rotationArmedBlockerV2{selector: selector, armedRaw: armedRaw, armedSHA: armedSHA, policySHA: manifestFields.WitnessPolicySHA256}
}

func assertRotationWaitsBehindArmedEndpointV2(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
	dispatcherDSN string,
	store *ApprovedStoreV2,
	approved finalityanchorwitnesscredentialrotationapprovalv2.ApprovedRotationV2,
	blocker rotationArmedBlockerV2,
) {
	t.Helper()
	dispatcher, err := pgxpool.New(ctx, dispatcherDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer dispatcher.Close()
	tx, err := dispatcher.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = tx.Rollback(context.Background())
		}
	}()
	if _, err = tx.Exec(ctx, `select
set_config('lock_timeout','3s',true),
set_config('statement_timeout','4s',true),
set_config('idle_in_transaction_session_timeout','70s',true),
set_config('synchronous_commit','on',true)`); err != nil {
		t.Fatal(err)
	}
	selector := blocker.selector
	var dispatchPID, rows int
	if err = tx.QueryRow(ctx, `select pg_backend_pid(),(select count(*) from
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.begin_armed_current_endpoint_dispatch_v2(
$1,'FENCED_DISPATCHER',$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14))`,
		selector.PrincipalID, selector.DurableIntentSHA256, selector.IntentID, selector.EffectID,
		selector.PrincipalID, selector.WitnessNamespace, selector.Operation, selector.IdempotencyKey,
		selector.MutationRequestSHA256, selector.WitnessEndpointManifestSHA256,
		int64(selector.WitnessPolicyRevision), blocker.policySHA, blocker.armedRaw, blocker.armedSHA,
	).Scan(&dispatchPID, &rows); err != nil {
		t.Fatalf("open exact ARMED endpoint lock: %v", err)
	}
	if rows != 1 {
		t.Fatalf("armed endpoint rows=%d", rows)
	}

	rotationDone := make(chan error, 1)
	go func() {
		_, rotateErr := store.RotateApproved(ctx, approved)
		rotationDone <- rotateErr
	}()

	blocked := false
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	for !blocked {
		select {
		case rotateErr := <-rotationDone:
			t.Fatalf("rotation returned before armed endpoint released: %v", rotateErr)
		case <-deadline.C:
			t.Fatal("rotation did not enter PostgreSQL lock wait")
		case <-time.After(25 * time.Millisecond):
			var blockingPIDs []int32
			scanErr := admin.QueryRow(ctx, `select pg_blocking_pids(pid) from pg_stat_activity
where application_name='w2cpay-rotation-blocked-writer-v2' and wait_event_type='Lock'`).Scan(&blockingPIDs)
			if scanErr == nil {
				for _, pid := range blockingPIDs {
					if int(pid) == dispatchPID {
						blocked = true
					}
				}
			}
		}
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	select {
	case rotateErr := <-rotationDone:
		if !errors.Is(rotateErr, ErrConflictV2) {
			t.Fatalf("rotation after armed release did not reject P2103: %v", rotateErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("rotation remained blocked after armed endpoint release")
	}
	t.Log("FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_PG_V2_ARMED_BARRIER_OK|1")
}

func endpointFieldsRealPGV2(spki string, generation uint64) finalityanchorwitnessintentv2.EndpointManifestFieldsV2 {
	return finalityanchorwitnessintentv2.EndpointManifestFieldsV2{
		HTTPSAuthority: "witness.example:443", ServerName: "witness.example", ALPN: "http/1.1",
		ServerSPKISHA256: digestTextFixtureV2("server"), ServerCABundleSHA256: digestTextFixtureV2("ca"),
		ServerCAGeneration: 7, ClientPrincipalID: "principal.candidate",
		ClientCertificateSPKISHA256: spki, ClientSPKIMappingGeneration: generation,
		WitnessNamespace: "namespace.candidate", WitnessPolicySHA256: digestTextFixtureV2("policy"),
		PreparePath: "/v2/prepare", FinalizePath: "/v2/finalize",
		ResolvePath: "/v2/idempotency-results/resolve",
	}
}

func provisionRotationRealPGV2(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
	fields finalityanchorwitnessintentv2.EndpointManifestFieldsV2,
	manifestRaw []byte,
	manifestSHA string,
	certificateDER []byte,
	canonicalCARaw []byte,
) {
	t.Helper()
	tx, err := admin.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	statements := []struct {
		sql  string
		args []any
	}{
		{`truncate table
w2cpay_finality_anchor_witness_credential_rotation_pg_v2.approved_rotation_audit_v2,
w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2,
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.consumer_outbox_acks,
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.workflow_effect_receipts,
w2cpay_finality_anchor_witness_workflow_authority_pg_v2.finality_journal_projections,
w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox,
w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations,
w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones,
w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals,
w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities,
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences,
w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings,
w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations,
w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials,
w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents,
w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations,
w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots,
w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests,
w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations`, nil},
		{`insert into w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations
(server_ca_generation,server_ca_bundle_sha256) values($1,$2)`, []any{7, fields.ServerCABundleSHA256}},
		{`insert into w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials
(server_ca_generation,server_ca_bundle_sha256,canonical_server_ca_bundle_raw) values($1,$2,$3)`, []any{7, fields.ServerCABundleSHA256, canonicalCARaw}},
		{`insert into w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests(
manifest_sha256,manifest_raw,https_authority,server_name,alpn,server_spki_sha256,
server_ca_bundle_sha256,server_ca_generation,client_principal_id,
client_certificate_spki_sha256,client_spki_mapping_generation,witness_namespace,
witness_policy_sha256,prepare_path,finalize_path,resolve_path)
values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`, []any{
			manifestSHA, manifestRaw, fields.HTTPSAuthority, fields.ServerName, fields.ALPN,
			fields.ServerSPKISHA256, fields.ServerCABundleSHA256, int64(fields.ServerCAGeneration),
			fields.ClientPrincipalID, fields.ClientCertificateSPKISHA256,
			int64(fields.ClientSPKIMappingGeneration), fields.WitnessNamespace,
			fields.WitnessPolicySHA256, fields.PreparePath, fields.FinalizePath, fields.ResolvePath,
		}},
		{`insert into w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots(
principal_id,state_namespace,principal_binding_sha256,principal_authorization_generation,
allowed_operation,current_policy_revision,current_witness_policy_sha256,endpoint_manifest_sha256,active)
values('principal.candidate','namespace.candidate',$1,5,'prepare',19,$2,$3,true)`, []any{
			digestTextFixtureV2("binding"), fields.WitnessPolicySHA256, manifestSHA,
		}},
		{`insert into w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations(
principal_id,mapping_generation,client_certificate_spki_sha256,client_certificate_chain_der,credential_locator)
values('principal.candidate',8,$1,$2,'hsm.client-candidate-generation-8')`, []any{
			fields.ClientCertificateSPKISHA256, [][]byte{certificateDER},
		}},
		{`insert into w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings(
principal_id,mapping_generation,client_certificate_spki_sha256,active)
values('principal.candidate',8,$1,true)`, []any{fields.ClientCertificateSPKISHA256}},
	}
	for _, statement := range statements {
		if _, err = tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("provision rotation fixture: %v", err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
