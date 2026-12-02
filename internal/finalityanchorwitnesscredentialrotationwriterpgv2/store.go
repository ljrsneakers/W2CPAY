package finalityanchorwitnesscredentialrotationwriterpgv2

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"reflect"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationapprovalv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationpgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationwriterv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

const configureWriterTransactionSQLV2 = `select set_config('synchronous_commit','on',true),set_config('statement_timeout','12s',true),set_config('lock_timeout','4s',true)`
const loadApprovedWriterCommandSQLV2 = `select command_raw,security_key_id,security_signature,operations_key_id,operations_signature from w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2.load_approved_writer_command_v2($1,$2,$3)`
const executeWriterRotationSQLV2 = `select principal_id,new_policy_revision,new_manifest_sha256,new_mapping_generation,new_client_spki_sha256 from w2cpay_finality_anchor_witness_credential_rotation_writer_pg_v2.execute_writer_rotation_v2($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35)`

var (
	identifierV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,126}[a-z0-9]$`)
	digestV2     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	locatorV2    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,255}$`)
)

func (store *storeV2) ExecuteAuthorizedV2(
	ctx context.Context,
	command finalityanchorwitnesscredentialrotationwriterv2.AuthorizedCommandV2,
) (finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2, error) {
	if store == nil || store.pool == nil || store.writer == nil || ctx == nil || ctx.Err() != nil {
		return finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2{}, ErrUnavailableV2
	}
	authorized, err := store.writer.ViewAuthorizedV2(command)
	if err != nil {
		return finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2{}, ErrInvariantV2
	}
	tx, err := store.pool.BeginV2(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2{}, classifyPreCommitV2(err)
	}
	closed := false
	defer func() {
		if !closed {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = tx.Rollback(cleanupCtx)
		}
	}()
	if _, err = tx.Exec(ctx, configureWriterTransactionSQLV2); err != nil {
		return finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2{}, classifyPreCommitV2(err)
	}
	var raw, securitySignature, operationsSignature []byte
	var securityKeyID, operationsKeyID string
	err = tx.QueryRow(ctx, loadApprovedWriterCommandSQLV2,
		authorized.CommandSHA256, authorized.CommandID, authorized.ActorUserID,
	).Scan(&raw, &securityKeyID, &securitySignature, &operationsKeyID, &operationsSignature)
	if err != nil {
		return finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2{}, classifyPreCommitV2(err)
	}
	approved, err := store.verifier.VerifyCanonicalRawV2(raw,
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{KeyID: securityKeyID, Signature: securitySignature},
		finalityanchorwitnesscredentialrotationapprovalv2.ApprovalV2{KeyID: operationsKeyID, Signature: operationsSignature},
	)
	if err != nil {
		return finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2{}, ErrInvariantV2
	}
	view, err := store.verifier.ViewV2(approved)
	if err != nil || view.CommandSHA256 != authorized.CommandSHA256 || view.CommandID != authorized.CommandID ||
		view.ActorID != authorized.ActorUserID || !bytes.Equal(view.CommandRaw, raw) {
		return finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2{}, ErrInvariantV2
	}
	manifest, manifestRaw, manifestSHA, err := validateRotationV2(store.principal, view.Rotation)
	if err != nil {
		return finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2{}, err
	}
	manifestFields, err := manifest.FieldsV2()
	if err != nil {
		return finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2{}, ErrInvariantV2
	}
	selector := finalityanchorwitnesscredentialrotationpgv2.CredentialSelectorV2{
		CredentialLocator: view.Rotation.CredentialLocator, PrincipalID: store.principal,
		MappingGeneration:           manifestFields.ClientSPKIMappingGeneration,
		ClientCertificateSPKISHA256: manifestFields.ClientCertificateSPKISHA256,
	}
	proofCtx, cancelProof := context.WithTimeout(ctx, 4*time.Second)
	lease, err := acquireCredentialProofV2(store.provisioner, proofCtx, selector)
	cancelProof()
	if err != nil || lease == nil || proveCredentialPrivateKeyV2(lease, view.Rotation.ClientCertificateChainDER[0], selector) != nil {
		if lease != nil {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = releaseCredentialProofV2(lease, cleanupCtx)
		}
		return finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2{}, ErrInvariantV2
	}
	released := false
	defer func() {
		if !released {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = releaseCredentialProofV2(lease, cleanupCtx)
		}
	}()
	arguments := []any{
		store.principal, view.Rotation.ExpectedPolicyRevision, view.Rotation.ExpectedOldManifestSHA256,
		view.Rotation.ExpectedOldMappingGeneration, view.Rotation.ExpectedOldClientSPKISHA256,
		manifestSHA, manifestRaw, manifestFields.HTTPSAuthority, manifestFields.ServerName,
		manifestFields.ServerSPKISHA256, manifestFields.ServerCABundleSHA256,
		int64(manifestFields.ServerCAGeneration), int64(manifestFields.ClientSPKIMappingGeneration),
		manifestFields.ClientCertificateSPKISHA256, cloneChainV2(view.Rotation.ClientCertificateChainDER),
		view.Rotation.CredentialLocator, view.CommandID, view.ActorID, view.CommandSHA256, view.CommandRaw,
		view.SecurityKeyID, view.SecuritySignature, view.OperationsKeyID, view.OperationsSignature,
		authorized.SessionID, authorized.StepUpProofSHA256[:], authorized.StepUpBindingSHA256[:],
		authorized.RawBodySHA256[:], authorized.IdempotencySHA256[:], authorized.ClientIP.String(),
		authorized.Reason, authorized.RequestID, authorized.UserAgent,
		finalityanchorwitnesscredentialrotationwriterv2.ResourceIDV2,
		finalityanchorwitnesscredentialrotationwriterv2.RouteV2,
	}
	var outcome finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2
	err = tx.QueryRow(ctx, executeWriterRotationSQLV2, arguments...).Scan(
		&outcome.PrincipalID, &outcome.PolicyRevision, &outcome.EndpointManifestSHA256,
		&outcome.ClientMappingGeneration, &outcome.ClientCertificateSPKISHA256,
	)
	if err != nil {
		return finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2{}, classifyPreCommitV2(err)
	}
	outcome.CommandSHA256 = authorized.CommandSHA256
	if outcome.PrincipalID != store.principal || outcome.PolicyRevision != view.Rotation.ExpectedPolicyRevision+1 ||
		outcome.EndpointManifestSHA256 != manifestSHA ||
		outcome.ClientMappingGeneration != int64(manifestFields.ClientSPKIMappingGeneration) ||
		outcome.ClientCertificateSPKISHA256 != manifestFields.ClientCertificateSPKISHA256 {
		return finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2{}, ErrInvariantV2
	}
	if err = tx.Commit(ctx); err != nil {
		closed = true
		return finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2{}, ErrCommitUnknownV2
	}
	closed = true
	cleanupCtx, cancelCleanup := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	releaseErr := releaseCredentialProofV2(lease, cleanupCtx)
	cancelCleanup()
	released = releaseErr == nil
	if releaseErr != nil {
		return finalityanchorwitnesscredentialrotationwriterv2.OutcomeV2{}, ErrCommitUnknownV2
	}
	return outcome, nil
}

func validateRotationV2(principal string, fields finalityanchorwitnesscredentialrotationv2.RotationFieldsV2) (finalityanchorwitnessintentv2.EndpointManifestV2, []byte, string, error) {
	if fields.ExpectedPolicyRevision < 1 || fields.ExpectedOldMappingGeneration < 1 ||
		!digestV2.MatchString(fields.ExpectedOldManifestSHA256) || !digestV2.MatchString(fields.ExpectedOldClientSPKISHA256) ||
		!locatorV2.MatchString(fields.CredentialLocator) || fields.NewManifestFields.ClientPrincipalID != principal ||
		fields.NewManifestFields.ClientSPKIMappingGeneration > uint64(^uint64(0)>>1) ||
		int64(fields.NewManifestFields.ClientSPKIMappingGeneration) <= fields.ExpectedOldMappingGeneration ||
		len(fields.ClientCertificateChainDER) == 0 || len(fields.ClientCertificateChainDER) > 8 {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "", ErrInvariantV2
	}
	manifest, err := finalityanchorwitnessintentv2.NewEndpointManifestV2(fields.NewManifestFields)
	if err != nil {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "", ErrInvariantV2
	}
	raw, err := manifest.CanonicalCopyV2()
	if err != nil {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "", ErrInvariantV2
	}
	digest, err := manifest.SHA256V2()
	if err != nil {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "", ErrInvariantV2
	}
	total := 0
	for _, der := range fields.ClientCertificateChainDER {
		total += len(der)
		if len(der) == 0 || len(der) > 131072 || total > 262144 {
			return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "", ErrInvariantV2
		}
		if _, err = x509.ParseCertificate(der); err != nil {
			return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "", ErrInvariantV2
		}
	}
	leaf, _ := x509.ParseCertificate(fields.ClientCertificateChainDER[0])
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(spki[:])), []byte(fields.NewManifestFields.ClientCertificateSPKISHA256)) != 1 {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "", ErrInvariantV2
	}
	return manifest, raw, digest, nil
}

func acquireCredentialProofV2(provider finalityanchorwitnesscredentialrotationpgv2.CredentialProvisionerV2, ctx context.Context, selector finalityanchorwitnesscredentialrotationpgv2.CredentialSelectorV2) (lease finalityanchorwitnesscredentialrotationpgv2.CredentialProofLeaseV2, err error) {
	defer func() {
		if recover() != nil {
			lease, err = nil, ErrInvariantV2
		}
	}()
	return provider.AcquireCredentialProofV2(ctx, selector)
}

func releaseCredentialProofV2(lease finalityanchorwitnesscredentialrotationpgv2.CredentialProofLeaseV2, ctx context.Context) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrInvariantV2
		}
	}()
	return lease.ReleaseV2(ctx)
}

func proveCredentialPrivateKeyV2(lease finalityanchorwitnesscredentialrotationpgv2.CredentialProofLeaseV2, leafDER []byte, selector finalityanchorwitnesscredentialrotationpgv2.CredentialSelectorV2) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrInvariantV2
		}
	}()
	signer := lease.SignerV2()
	if signer == nil || (reflect.ValueOf(signer).Kind() == reflect.Ptr && reflect.ValueOf(signer).IsNil()) {
		return ErrInvariantV2
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return ErrInvariantV2
	}
	publicRaw, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return ErrInvariantV2
	}
	publicDigest := sha256.Sum256(publicRaw)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(publicDigest[:])), []byte(selector.ClientCertificateSPKISHA256)) != 1 ||
		subtle.ConstantTimeCompare(publicRaw, leaf.RawSubjectPublicKeyInfo) != 1 {
		return ErrInvariantV2
	}
	challenge := make([]byte, 32)
	if _, err = rand.Read(challenge); err != nil {
		return ErrInvariantV2
	}
	digest := sha256.Sum256(challenge)
	options, message := crypto.SignerOpts(crypto.SHA256), digest[:]
	if _, ok := signer.Public().(ed25519.PublicKey); ok {
		options, message = crypto.Hash(0), challenge
	}
	signature, err := signer.Sign(rand.Reader, message, options)
	if err != nil {
		return ErrInvariantV2
	}
	switch public := signer.Public().(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(public, digest[:], signature) {
			return ErrInvariantV2
		}
	case *rsa.PublicKey:
		if rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature) != nil {
			return ErrInvariantV2
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(public, challenge, signature) {
			return ErrInvariantV2
		}
	default:
		return ErrInvariantV2
	}
	return nil
}

func classifyPreCommitV2(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "P2401", "P2301", "P2103", "23505":
			return ErrConflictV2
		case "P2402", "P2302", "42501", "22000", "22023", "23502", "23503", "23514":
			return ErrInvariantV2
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, pgx.ErrTxClosed) {
		return ErrUnavailableV2
	}
	return ErrUnavailableV2
}

func cloneChainV2(chain [][]byte) [][]byte {
	result := make([][]byte, len(chain))
	for index := range chain {
		result[index] = bytes.Clone(chain[index])
	}
	return result
}
