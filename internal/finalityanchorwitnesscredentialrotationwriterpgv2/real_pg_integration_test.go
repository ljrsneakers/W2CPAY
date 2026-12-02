package finalityanchorwitnesscredentialrotationwriterpgv2

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationapprovalv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationwriterv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

func TestRealPGAuthenticatedWriterSuccessIsAtomicV2(t *testing.T) {
	adminDSN := os.Getenv("W2CPAY_WITNESS_CREDENTIAL_ROTATION_WRITER_PG_V2_ADMIN_DSN")
	writerDSN := os.Getenv("W2CPAY_WITNESS_CREDENTIAL_ROTATION_WRITER_PG_V2_WRITER_DSN")
	if adminDSN == "" || writerDSN == "" {
		t.Skip("real authenticated credential writer PostgreSQL fixture is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	admin, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	writerPool, err := pgxpool.New(ctx, writerDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer writerPool.Close()

	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldDER, oldSPKI := certificateForSignerV2(t, oldKey)
	newKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newDER, newSPKI := certificateForSignerV2(t, newKey)
	caRaw, caSHA := writerCABundleFixtureV2(t)
	oldFields := writerEndpointFieldsV2(oldSPKI, caSHA, 8)
	oldManifest, err := finalityanchorwitnessintentv2.NewEndpointManifestV2(oldFields)
	if err != nil {
		t.Fatal(err)
	}
	oldManifestRaw, err := oldManifest.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	oldManifestSHA, err := oldManifest.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}

	newFields := writerEndpointFieldsV2(newSPKI, caSHA, 9)
	rotation := finalityanchorwitnesscredentialrotationv2.RotationFieldsV2{
		ExpectedPolicyRevision:       19,
		ExpectedOldManifestSHA256:    oldManifestSHA,
		ExpectedOldMappingGeneration: 8,
		ExpectedOldClientSPKISHA256:  oldSPKI,
		NewManifestFields:            newFields,
		ClientCertificateChainDER:    [][]byte{newDER},
		CredentialLocator:            "hsm.client-generation-9",
	}
	commandFields := finalityanchorwitnesscredentialrotationapprovalv2.CommandFieldsV2{
		CommandID: "rotation.command.writer.pg.001",
		ActorID:   "019fa811-1234-7123-8123-1234567890ab",
		Rotation:  rotation,
	}
	commandRaw, commandSHA, err := finalityanchorwitnesscredentialrotationapprovalv2.CanonicalCommandV2(commandFields)
	if err != nil {
		t.Fatal(err)
	}
	signingMessage, err := finalityanchorwitnesscredentialrotationapprovalv2.SigningMessageV2(commandFields)
	if err != nil {
		t.Fatal(err)
	}
	securityPublic, securityPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	operationsPublic, operationsPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	security := finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{
		KeyID: "security.key.1", Signature: ed25519.Sign(securityPrivate, signingMessage),
	}
	operations := finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{
		KeyID: "operations.key.1", Signature: ed25519.Sign(operationsPrivate, signingMessage),
	}
	verifier, err := finalityanchorwitnesscredentialrotationapprovalv2.NewVerifierV2(
		finalityanchorwitnesscredentialrotationapprovalv2.VerifierConfigV2{
			SecurityKeyID: security.KeyID, SecurityPublicKey: securityPublic,
			OperationsKeyID: operations.KeyID, OperationsPublicKey: operationsPublic,
		})
	if err != nil {
		t.Fatal(err)
	}
	command := commandFixtureV2(commandSHA)
	command.CommandID = commandFields.CommandID
	if err = provisionAuthenticatedWriterRealPGV2(t, ctx, admin, oldFields, oldManifestRaw,
		oldManifestSHA, oldDER, caRaw, commandRaw, commandSHA, security, operations, command); err != nil {
		t.Fatal(err)
	}

	provider := &providerFixtureV2{lease: &leaseFixtureV2{signer: newKey}}
	factory, err := NewFactory(writerPool, ConfigV2{
		PrincipalID: "principal.candidate", Verifier: verifier,
		Provisioner: provider,
	})
	if err != nil {
		t.Fatal(err)
	}
	writer, err := finalityanchorwitnesscredentialrotationwriterv2.New(factory)
	if err != nil {
		t.Fatal(err)
	}
	outcome, err := writer.AuthorizeAndExecuteV2(ctx, principalFixtureV2(t), command)
	if err != nil {
		t.Fatalf("authenticated writer failed: %v provider_calls=%d releases=%d", err, provider.calls, provider.lease.releases)
	}
	if outcome.CommandSHA256 != commandSHA || outcome.PolicyRevision != 20 ||
		outcome.ClientMappingGeneration != 9 || outcome.ClientCertificateSPKISHA256 != newSPKI {
		t.Fatalf("unexpected authenticated writer outcome: %+v", outcome)
	}

	var grantStatus string
	var grantConsumed bool
	var revision, mappingGeneration int64
	var manifestSHA, mappingSPKI string
	var businessAudit, adminAudit int
	if err = admin.QueryRow(ctx, `select status,consumed_at is not null from auth.admin_step_up_grants
where grant_token_hash=$1`, command.StepUpProofSHA256[:]).Scan(&grantStatus, &grantConsumed); err != nil {
		t.Fatal(err)
	}
	if err = admin.QueryRow(ctx, `select root.current_policy_revision,root.endpoint_manifest_sha256,
mapping.mapping_generation,mapping.client_certificate_spki_sha256
from w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots root
join w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings mapping using(principal_id)
where root.principal_id='principal.candidate'`).Scan(&revision, &manifestSHA, &mappingGeneration, &mappingSPKI); err != nil {
		t.Fatal(err)
	}
	if err = admin.QueryRow(ctx, `select
(select count(*) from w2cpay_finality_anchor_witness_credential_rotation_pg_v2.approved_rotation_audit_v2 where command_sha256=$1),
(select count(*) from audit.audit_logs where action='witness.credential.rotate' and request_id=$2)`,
		commandSHA, command.RequestID).Scan(&businessAudit, &adminAudit); err != nil {
		t.Fatal(err)
	}
	if grantStatus != "CONSUMED" || !grantConsumed || revision != 20 || manifestSHA != outcome.EndpointManifestSHA256 ||
		mappingGeneration != 9 || mappingSPKI != newSPKI || businessAudit != 1 || adminAudit != 1 {
		t.Fatalf("atomic writer facts mismatch: grant=%s/%t revision=%d manifest=%s mapping=%d/%s audits=%d/%d",
			grantStatus, grantConsumed, revision, manifestSHA, mappingGeneration, mappingSPKI, businessAudit, adminAudit)
	}
	fmt.Println("FINALITY_ANCHOR_WITNESS_CREDENTIAL_ROTATION_WRITER_PG_V2_REAL_AUTHORIZED_ATOMIC_OK|1")
}

func provisionAuthenticatedWriterRealPGV2(
	t *testing.T,
	ctx context.Context,
	admin *pgxpool.Pool,
	oldFields finalityanchorwitnessintentv2.EndpointManifestFieldsV2,
	oldManifestRaw []byte,
	oldManifestSHA string,
	oldCertificateDER []byte,
	caRaw []byte,
	commandRaw []byte,
	commandSHA string,
	security, operations finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2,
	command finalityanchorwitnesscredentialrotationwriterv2.CommandFieldsV2,
) error {
	t.Helper()
	tx, err := admin.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	var requestHash []byte
	if err = tx.QueryRow(ctx, `select auth.build_admin_step_up_request_hash(
'witness.credential.rotate','WITNESS_CREDENTIAL',$1,$2)`,
		finalityanchorwitnesscredentialrotationwriterv2.ResourceIDV2, command.RawBodySHA256[:]).Scan(&requestHash); err != nil {
		return err
	}
	statements := []struct {
		sql  string
		args []any
	}{
		{`truncate table
w2cpay_finality_anchor_witness_credential_rotation_pg_v2.approved_rotation_audit_v2,
w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2,
w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences,
w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings,
w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations,
w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials,
w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents,
w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations,
w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots,
w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests,
w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations cascade`, nil},
		{`insert into w2cpay_finality_anchor_witness_intent_pg_v2.server_ca_generations
(server_ca_generation,server_ca_bundle_sha256) values(7,$1)`, []any{oldFields.ServerCABundleSHA256}},
		{`insert into w2cpay_finality_anchor_witness_dispatch_pg_v2.server_ca_materials
(server_ca_generation,server_ca_bundle_sha256,canonical_server_ca_bundle_raw) values(7,$1,$2)`, []any{oldFields.ServerCABundleSHA256, caRaw}},
		{`insert into w2cpay_finality_anchor_witness_intent_pg_v2.endpoint_manifests(
manifest_sha256,manifest_raw,https_authority,server_name,alpn,server_spki_sha256,
server_ca_bundle_sha256,server_ca_generation,client_principal_id,client_certificate_spki_sha256,
client_spki_mapping_generation,witness_namespace,witness_policy_sha256,prepare_path,finalize_path,resolve_path)
values($1,$2,$3,$4,$5,$6,$7,7,'principal.candidate',$8,8,'namespace.candidate',$9,$10,$11,$12)`, []any{
			oldManifestSHA, oldManifestRaw, oldFields.HTTPSAuthority, oldFields.ServerName, oldFields.ALPN,
			oldFields.ServerSPKISHA256, oldFields.ServerCABundleSHA256, oldFields.ClientCertificateSPKISHA256,
			oldFields.WitnessPolicySHA256, oldFields.PreparePath, oldFields.FinalizePath, oldFields.ResolvePath,
		}},
		{`insert into w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots(
principal_id,state_namespace,principal_binding_sha256,principal_authorization_generation,
allowed_operation,current_policy_revision,current_witness_policy_sha256,endpoint_manifest_sha256,active)
values('principal.candidate','namespace.candidate',$1,5,'prepare',19,$2,$3,true)`, []any{
			digestTextV2("binding"), oldFields.WitnessPolicySHA256, oldManifestSHA,
		}},
		{`insert into w2cpay_finality_anchor_witness_dispatch_pg_v2.client_credential_generations(
principal_id,mapping_generation,client_certificate_spki_sha256,client_certificate_chain_der,credential_locator)
values('principal.candidate',8,$1,$2,'hsm.client-generation-8')`, []any{oldFields.ClientCertificateSPKISHA256, [][]byte{oldCertificateDER}}},
		{`insert into w2cpay_finality_anchor_witness_dispatch_pg_v2.current_client_spki_mappings(
principal_id,mapping_generation,client_certificate_spki_sha256,active)
values('principal.candidate',8,$1,true)`, []any{oldFields.ClientCertificateSPKISHA256}},
		{`insert into w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotation_approval_attestations_v2
(command_sha256,approval_role,command_id,actor_id,command_raw,key_id,signature) values
($1,'SECURITY',$2,$3,$4,$5,$6),($1,'OPERATIONS',$2,$3,$4,$7,$8)`, []any{
			commandSHA, command.CommandID, "019fa811-1234-7123-8123-1234567890ab", commandRaw,
			security.KeyID, security.Signature, operations.KeyID, operations.Signature,
		}},
		{`insert into auth.users(id,username,email,password_hash,role,status,two_factor_enabled,credential_version)
values('019fa811-1234-7123-8123-1234567890ab','writer-admin','writer-admin@example.test',
'$2a$12$01234567890123456789012345678901234567890123456789012','SUPER_ADMIN','ACTIVE',true,1)`, nil},
		{`insert into auth.user_role_bindings(user_id,role_id,merchant_id,scope)
select '019fa811-1234-7123-8123-1234567890ab',id,null,'{}'::jsonb from auth.roles where code='SUPER_ADMIN'`, nil},
		{`insert into auth.auth_sessions(id,user_id,family_id,status,created_ip,last_seen_ip,mfa_satisfied_at,
expires_at,credential_version) values('019fa812-1234-7123-8123-1234567890ab',
'019fa811-1234-7123-8123-1234567890ab','019fa813-1234-7123-8123-1234567890ab','ACTIVE',
'203.0.113.10','203.0.113.10',statement_timestamp(),statement_timestamp()+interval '1 hour',1)`, nil},
		{`insert into auth.user_mfa_methods(id,user_id,method_type,secret_ciphertext,secret_nonce,
secret_key_version,status,verified_at) values('019fa814-1234-7123-8123-1234567890ab',
'019fa811-1234-7123-8123-1234567890ab','TOTP',decode(repeat('01',36),'hex'),decode(repeat('02',12),'hex'),1,'ACTIVE',statement_timestamp())`, nil},
		{`insert into auth.mfa_challenges(id,user_id,session_id,purpose,action_code,resource_type,
resource_id,request_hash,status,attempt_count,max_attempts,expires_at,consumed_at,mfa_method_id,
credential_version,created_ip,preauth_token_hash,client_binding_hash) values('019fa815-1234-7123-8123-1234567890ab',
'019fa811-1234-7123-8123-1234567890ab','019fa812-1234-7123-8123-1234567890ab','STEP_UP',
'witness.credential.rotate','WITNESS_CREDENTIAL',$1,$2,'CONSUMED',0,5,
transaction_timestamp()+interval '2 minutes',transaction_timestamp(),'019fa814-1234-7123-8123-1234567890ab',
1,'203.0.113.10',decode(repeat('05',32),'hex'),$3)`, []any{finalityanchorwitnesscredentialrotationwriterv2.ResourceIDV2, requestHash, command.StepUpBindingSHA256[:]}},
		{`insert into auth.admin_step_up_grants(id,challenge_id,user_id,session_id,mfa_method_id,
credential_version,action_code,resource_type,resource_id,request_hash,grant_token_hash,
client_binding_hash,created_ip,status,issued_at,expires_at) values(
'019fa816-1234-7123-8123-1234567890ab','019fa815-1234-7123-8123-1234567890ab',
'019fa811-1234-7123-8123-1234567890ab','019fa812-1234-7123-8123-1234567890ab',
'019fa814-1234-7123-8123-1234567890ab',1,'witness.credential.rotate','WITNESS_CREDENTIAL',
$1,$2,$3,$4,'203.0.113.10','ACTIVE',transaction_timestamp(),transaction_timestamp()+interval '2 minutes')`, []any{
			finalityanchorwitnesscredentialrotationwriterv2.ResourceIDV2, requestHash,
			command.StepUpProofSHA256[:], command.StepUpBindingSHA256[:],
		}},
	}
	for _, statement := range statements {
		if _, err = tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			return fmt.Errorf("provision authenticated writer fixture: %w", err)
		}
	}
	return tx.Commit(ctx)
}

func writerEndpointFieldsV2(spki, caSHA string, generation uint64) finalityanchorwitnessintentv2.EndpointManifestFieldsV2 {
	return finalityanchorwitnessintentv2.EndpointManifestFieldsV2{
		HTTPSAuthority: "witness.example:443", ServerName: "witness.example", ALPN: "http/1.1",
		ServerSPKISHA256: digestTextV2("server"), ServerCABundleSHA256: caSHA, ServerCAGeneration: 7,
		ClientPrincipalID: "principal.candidate", ClientCertificateSPKISHA256: spki,
		ClientSPKIMappingGeneration: generation, WitnessNamespace: "namespace.candidate",
		WitnessPolicySHA256: digestTextV2("policy"), PreparePath: "/v2/prepare",
		FinalizePath: "/v2/finalize", ResolvePath: "/v2/idempotency-results/resolve",
	}
}

func writerCABundleFixtureV2(t *testing.T) ([]byte, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(99), Subject: pkix.Name{CommonName: "writer-test-ca"},
		NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(2000000000, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := finalityanchorwitnessdispatchv2.CanonicalServerCABundleV2([][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	return raw, hex.EncodeToString(digest[:])
}
