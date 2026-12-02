package finalityanchorwitnesscredentialrotationpgv2

import (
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
	"fmt"
	"io"
	"reflect"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesscredentialrotationapprovalv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

const rotateSQLV2 = `select w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_client_credential_v2(
$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)`

const rotateApprovedSQLV2 = `select w2cpay_finality_anchor_witness_credential_rotation_pg_v2.rotate_approved_client_credential_v2(
$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24)`

var (
	identifierV2 = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,126}[a-z0-9]$`)
	digestV2     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	locatorV2    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,255}$`)
)

func newStoreV2(pool *pgxpool.Pool, config ConfigV2) (*storeV2, error) {
	if pool == nil || config.Provisioner == nil || !identifierV2.MatchString(config.PrincipalID) {
		return nil, ErrStoreInvariantV2
	}
	return &storeV2{pool: pool, principal: config.PrincipalID, provider: config.Provisioner}, nil
}

func NewApproved(
	pool *pgxpool.Pool,
	config ConfigV2,
	verifier *finalityanchorwitnesscredentialrotationapprovalv2.VerifierV2,
) (*ApprovedStoreV2, error) {
	if verifier == nil {
		return nil, ErrStoreInvariantV2
	}
	store, err := newStoreV2(pool, config)
	if err != nil {
		return nil, err
	}
	return &ApprovedStoreV2{store: store, verifier: verifier}, nil
}

func (store *ApprovedStoreV2) RotateApproved(
	ctx context.Context,
	approved finalityanchorwitnesscredentialrotationapprovalv2.ApprovedRotationV2,
) (OutcomeV2, error) {
	if store == nil || store.store == nil || store.verifier == nil {
		return OutcomeV2{}, ErrStoreInvariantV2
	}
	view, err := store.verifier.ViewV2(approved)
	if err != nil {
		return OutcomeV2{}, ErrStoreInvariantV2
	}
	return store.store.rotateV2(ctx, view.Rotation, &view)
}

func (store *storeV2) rotateV2(
	ctx context.Context,
	fields RotationFieldsV2,
	approval *finalityanchorwitnesscredentialrotationapprovalv2.ApprovedViewV2,
) (OutcomeV2, error) {
	if store == nil || store.pool == nil {
		return OutcomeV2{}, ErrStoreInvariantV2
	}
	manifest, manifestRaw, manifestSHA, err := validateRotationV2(store.principal, fields)
	if err != nil {
		return OutcomeV2{}, fmt.Errorf("validate rotation: %w", err)
	}
	manifestFields, err := manifest.FieldsV2()
	if err != nil {
		return OutcomeV2{}, fmt.Errorf("snapshot rotation manifest: %w", ErrStoreInvariantV2)
	}
	selector := CredentialSelectorV2{
		CredentialLocator: fields.CredentialLocator, PrincipalID: store.principal,
		MappingGeneration:           manifestFields.ClientSPKIMappingGeneration,
		ClientCertificateSPKISHA256: manifestFields.ClientCertificateSPKISHA256,
	}
	proofCtx, cancelProof := context.WithTimeout(ctx, 4*time.Second)
	lease, err := acquireCredentialProofV2(store.provider, proofCtx, selector)
	cancelProof()
	if err != nil || lease == nil || proveCredentialPrivateKeyV2(lease, fields.ClientCertificateChainDER[0], selector) != nil {
		if lease != nil {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = releaseCredentialProofV2(lease, cleanupCtx)
		}
		return OutcomeV2{}, ErrStoreInvariantV2
	}
	released := false
	defer func() {
		if !released {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = releaseCredentialProofV2(lease, cleanupCtx)
		}
	}()

	tx, err := store.pool.BeginTx(ctx, pgx.TxOptions{
		IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite,
	})
	if err != nil {
		return OutcomeV2{}, classifyPreCommitV2(err)
	}
	closed := false
	defer func() {
		if !closed {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_ = tx.Rollback(cleanupCtx)
		}
	}()

	if _, err = tx.Exec(ctx, `select set_config('synchronous_commit','on',true)`); err != nil {
		return OutcomeV2{}, classifyPreCommitV2(err)
	}
	var accepted bool
	arguments := []any{
		store.principal,
		fields.ExpectedPolicyRevision,
		fields.ExpectedOldManifestSHA256,
		fields.ExpectedOldMappingGeneration,
		fields.ExpectedOldClientSPKISHA256,
		manifestSHA,
		manifestRaw,
		manifestFields.HTTPSAuthority,
		manifestFields.ServerName,
		manifestFields.ServerSPKISHA256,
		manifestFields.ServerCABundleSHA256,
		int64(manifestFields.ServerCAGeneration),
		int64(manifestFields.ClientSPKIMappingGeneration),
		manifestFields.ClientCertificateSPKISHA256,
		cloneChainV2(fields.ClientCertificateChainDER),
		fields.CredentialLocator,
	}
	statement := rotateSQLV2
	if approval != nil {
		statement = rotateApprovedSQLV2
		arguments = append(arguments,
			approval.CommandID, approval.ActorID, approval.CommandSHA256, approval.CommandRaw,
			approval.SecurityKeyID, approval.SecuritySignature,
			approval.OperationsKeyID, approval.OperationsSignature,
		)
	}
	err = tx.QueryRow(ctx, statement, arguments...).Scan(&accepted)
	if err != nil {
		return OutcomeV2{}, classifyPreCommitV2(err)
	}
	if !accepted {
		return OutcomeV2{}, fmt.Errorf("rotation entry returned false: %w", ErrStoreInvariantV2)
	}
	if err = tx.Commit(ctx); err != nil {
		closed = true
		return OutcomeV2{}, ErrCommitUnknownV2
	}
	closed = true
	cleanupCtx, cancelCleanup := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	releaseErr := releaseCredentialProofV2(lease, cleanupCtx)
	cancelCleanup()
	released = releaseErr == nil
	if releaseErr != nil {
		return OutcomeV2{}, ErrCommitUnknownV2
	}
	return OutcomeV2{
		PrincipalID:                 store.principal,
		PolicyRevision:              fields.ExpectedPolicyRevision + 1,
		EndpointManifestSHA256:      manifestSHA,
		ClientMappingGeneration:     int64(manifestFields.ClientSPKIMappingGeneration),
		ClientCertificateSPKISHA256: manifestFields.ClientCertificateSPKISHA256,
	}, nil
}

func acquireCredentialProofV2(
	provider CredentialProvisionerV2,
	ctx context.Context,
	selector CredentialSelectorV2,
) (lease CredentialProofLeaseV2, err error) {
	defer func() {
		if recover() != nil {
			lease, err = nil, ErrStoreInvariantV2
		}
	}()
	return provider.AcquireCredentialProofV2(ctx, selector)
}

func releaseCredentialProofV2(lease CredentialProofLeaseV2, ctx context.Context) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrStoreInvariantV2
		}
	}()
	return lease.ReleaseV2(ctx)
}

func proveCredentialPrivateKeyV2(
	lease CredentialProofLeaseV2,
	leafDER []byte,
	selector CredentialSelectorV2,
) (err error) {
	defer func() {
		if recover() != nil {
			err = ErrStoreInvariantV2
		}
	}()
	signer := lease.SignerV2()
	if signer == nil || (reflect.ValueOf(signer).Kind() == reflect.Ptr && reflect.ValueOf(signer).IsNil()) {
		return ErrStoreInvariantV2
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return ErrStoreInvariantV2
	}
	publicRaw, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil {
		return ErrStoreInvariantV2
	}
	publicDigest := sha256.Sum256(publicRaw)
	if subtle.ConstantTimeCompare([]byte(hex.EncodeToString(publicDigest[:])), []byte(selector.ClientCertificateSPKISHA256)) != 1 ||
		subtle.ConstantTimeCompare(publicRaw, leaf.RawSubjectPublicKeyInfo) != 1 {
		return ErrStoreInvariantV2
	}
	challenge := make([]byte, 32)
	if _, err = rand.Read(challenge); err != nil {
		return ErrStoreInvariantV2
	}
	digest := sha256.Sum256(challenge)
	options := crypto.SignerOpts(crypto.SHA256)
	message := digest[:]
	if _, ok := signer.Public().(ed25519.PublicKey); ok {
		options, message = crypto.Hash(0), challenge
	}
	signature, err := signer.Sign(rand.Reader, message, options)
	if err != nil {
		return ErrStoreInvariantV2
	}
	switch public := signer.Public().(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(public, digest[:], signature) {
			return ErrStoreInvariantV2
		}
	case *rsa.PublicKey:
		if rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature) != nil {
			return ErrStoreInvariantV2
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(public, challenge, signature) {
			return ErrStoreInvariantV2
		}
	default:
		return ErrStoreInvariantV2
	}
	return nil
}

func validateRotationV2(
	principal string,
	fields RotationFieldsV2,
) (finalityanchorwitnessintentv2.EndpointManifestV2, []byte, string, error) {
	if fields.ExpectedPolicyRevision < 1 || fields.ExpectedPolicyRevision >= int64(^uint64(0)>>1) ||
		fields.ExpectedOldMappingGeneration < 1 ||
		!digestV2.MatchString(fields.ExpectedOldManifestSHA256) ||
		!digestV2.MatchString(fields.ExpectedOldClientSPKISHA256) {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "",
			fmt.Errorf("expected rotation identity: %w", ErrStoreInvariantV2)
	}
	if !locatorV2.MatchString(fields.CredentialLocator) ||
		fields.NewManifestFields.ClientPrincipalID != principal ||
		fields.NewManifestFields.ClientSPKIMappingGeneration > uint64(^uint64(0)>>1) ||
		int64(fields.NewManifestFields.ClientSPKIMappingGeneration) <= fields.ExpectedOldMappingGeneration {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "",
			fmt.Errorf(
				"new rotation identity locator_ok=%t principal_ok=%t generation=%d old_generation=%d: %w",
				locatorV2.MatchString(fields.CredentialLocator),
				fields.NewManifestFields.ClientPrincipalID == principal,
				fields.NewManifestFields.ClientSPKIMappingGeneration,
				fields.ExpectedOldMappingGeneration,
				ErrStoreInvariantV2,
			)
	}
	if len(fields.ClientCertificateChainDER) == 0 || len(fields.ClientCertificateChainDER) > 8 {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "",
			fmt.Errorf("certificate chain cardinality: %w", ErrStoreInvariantV2)
	}
	manifest, err := finalityanchorwitnessintentv2.NewEndpointManifestV2(fields.NewManifestFields)
	if err != nil {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "",
			fmt.Errorf("canonical endpoint manifest: %w", ErrStoreInvariantV2)
	}
	manifestRaw, err := manifest.CanonicalCopyV2()
	if err != nil {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "", ErrStoreInvariantV2
	}
	manifestSHA, err := manifest.SHA256V2()
	if err != nil {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "", ErrStoreInvariantV2
	}
	var total int
	for _, der := range fields.ClientCertificateChainDER {
		if len(der) == 0 || len(der) > 131072 {
			return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "",
				fmt.Errorf("certificate item size: %w", ErrStoreInvariantV2)
		}
		total += len(der)
		if total > 262144 {
			return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "",
				fmt.Errorf("certificate chain size: %w", ErrStoreInvariantV2)
		}
		if _, err = x509.ParseCertificate(der); err != nil {
			return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "",
				fmt.Errorf("certificate parse: %w", ErrStoreInvariantV2)
		}
	}
	leaf, err := x509.ParseCertificate(fields.ClientCertificateChainDER[0])
	if err != nil {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "", ErrStoreInvariantV2
	}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if !constantStringV2(hex.EncodeToString(spki[:]), fields.NewManifestFields.ClientCertificateSPKISHA256) {
		return finalityanchorwitnessintentv2.EndpointManifestV2{}, nil, "",
			fmt.Errorf("certificate leaf SPKI: %w", ErrStoreInvariantV2)
	}
	return manifest, manifestRaw, manifestSHA, nil
}

func classifyPreCommitV2(err error) error {
	if err == nil {
		return nil
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "P2301", "P2103", "23505":
			return fmt.Errorf("%w: SQLSTATE %s", ErrConflictV2, pgErr.Code)
		case "P2302", "42501", "22000", "22023", "23502", "23503", "23514":
			return fmt.Errorf("%w: SQLSTATE %s", ErrStoreInvariantV2, pgErr.Code)
		}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) || errors.Is(err, pgx.ErrTxClosed) {
		return ErrUnavailableV2
	}
	return ErrUnavailableV2
}

func cloneChainV2(chain [][]byte) [][]byte {
	result := make([][]byte, len(chain))
	for index := range chain {
		result[index] = append([]byte(nil), chain[index]...)
	}
	return result
}

func constantStringV2(left, right string) bool {
	if len(left) != len(right) {
		return false
	}
	var different byte
	for index := range left {
		different |= left[index] ^ right[index]
	}
	return different == 0
}
