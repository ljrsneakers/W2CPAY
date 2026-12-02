package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerpgv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshafencepgv3"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshafencev3"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesshttpv2"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityv5fixture"
)

const fencedAuthorityV3 = "witness.example:8443"
const fencedServerNameV3 = "witness.example"
const fencedV3Case = "fenced-v3"

func runFencedV3() error {
	adminDSN := os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_ADMIN_DSN")
	mutatorDSN := os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_MUTATOR_DSN")
	resolverDSN := os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_RESOLVER_DSN")
	if adminDSN == "" || mutatorDSN == "" || resolverDSN == "" {
		return errors.New("fenced candidate DSNs are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	chain, err := finalityv5fixture.BuildExactResultAnchorChain(time.Now().UTC().Truncate(time.Microsecond), 8, 7)
	if err != nil {
		return err
	}
	principalBinding := digest([]byte("opaque-pg-store-principal-binding"))
	pendingState := digest([]byte("canonical-pg-store-pending-state"))
	prepare, _, err := buildMutations(chain, principalBinding, pendingState)
	if err != nil {
		return err
	}
	genesis, err := finalityanchorexactledgerv2.NewStateV2(finalityanchorexactledgerv2.StateFieldsV2{
		StateNamespace: stateNamespace, Sequence: 1,
		CurrentCheckpointSHA256: digest(chain.CurrentCheckpointRaw),
		PendingPrepareSHA256:    zeroDigest, PendingStateSHA256: zeroDigest,
	})
	if err != nil {
		return err
	}
	genesisRaw, _ := genesis.CanonicalCopyV2()
	genesisSHA, _ := genesis.SHA256V2()
	admin, err := pgxpool.New(ctx, adminDSN)
	if err != nil {
		return err
	}
	defer admin.Close()
	if err = resetSeed(ctx, admin, chain, principalBinding, genesisRaw, genesisSHA); err != nil {
		return err
	}
	mutatorPool, err := pgxpool.New(ctx, mutatorDSN)
	if err != nil {
		return err
	}
	defer mutatorPool.Close()
	resolverPool, err := pgxpool.New(ctx, resolverDSN)
	if err != nil {
		return err
	}
	defer resolverPool.Close()
	resolverStore, err := finalityanchorexactledgerpgv2.New(resolverPool, finalityanchorexactledgerpgv2.ConfigV2{
		PrincipalID: principalID, Mode: finalityanchorexactledgerpgv2.ModeResolverV2,
	})
	if err != nil {
		return err
	}
	resolverEngine, err := finalityanchorexactledgerv2.NewEngineV2(resolverStore)
	if err != nil {
		return err
	}
	call, err := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: principalID},
	)
	if err != nil {
		return err
	}
	return exerciseFencedHTTPV3(ctx, admin, mutatorPool, resolverEngine, call, chain, prepare)
}

func exerciseFencedHTTPV3(
	ctx context.Context,
	admin *pgxpool.Pool,
	mutatorPool *pgxpool.Pool,
	resolverEngine *finalityanchorexactledgerv2.EngineV2,
	call finalityanchorexactledgerv2.AuthenticatedCallV2,
	chain finalityv5fixture.ExactResultAnchorChain,
	fixture mutationFixture,
) error {
	entered := make(chan struct{})
	release := make(chan struct{})
	var factoryCalls int
	var once sync.Once
	factory := func(
		_ context.Context,
		_ finalityanchorexactledgerv2.StateV2,
		requestRaw []byte,
		signing finalityanchorexactledgerv2.SigningContextV2,
	) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
		factoryCalls++
		once.Do(func() { close(entered) })
		select {
		case <-release:
		case <-ctx.Done():
			return finalityanchorexactledgerv2.ResultMaterialV2{}, ctx.Err()
		}
		return fencedMaterialV3(chain, fixture, requestRaw, signing)
	}
	executor, err := finalityanchorwitnesshafencepgv3.New(
		mutatorPool,
		finalityanchorwitnesshafencepgv3.ConfigV3{PrincipalID: principalID},
		factory,
		factory,
	)
	if err != nil {
		return fmt.Errorf("construct fenced executor: %w", err)
	}
	resolverStore, err := finalityanchorexactledgerpgv2.New(
		mutatorPool,
		finalityanchorexactledgerpgv2.ConfigV2{
			PrincipalID: principalID, Mode: finalityanchorexactledgerpgv2.ModeMutatorV2,
		},
	)
	if err != nil {
		return err
	}
	legacyMutator, err := finalityanchorexactledgerv2.NewEngineV2(resolverStore)
	if err != nil {
		return err
	}
	backend, err := finalityanchorwitnesshttpv2.NewEngineBackendV2(
		call, legacyMutator, resolverEngine, factory, factory,
	)
	if err != nil {
		return err
	}
	service, err := finalityanchorwitnesshttpv2.NewPrincipalServiceV2(backend)
	if err != nil {
		return err
	}
	leaf := &x509.Certificate{RawSubjectPublicKeyInfo: []byte("fenced-http-v3-client-spki")}
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	registry, err := finalityanchorwitnesshttpv2.NewPeerRegistryV2([]finalityanchorwitnesshttpv2.PeerBindingV2{{
		ClientLeafSPKISHA256: hex.EncodeToString(pin[:]),
		Permissions: finalityanchorwitnesshttpv2.PermitPrepareV2 |
			finalityanchorwitnesshttpv2.PermitResolveV2,
		Service: service,
	}})
	if err != nil {
		return err
	}
	handler, err := finalityanchorwitnesshttpv2.NewHandlerV3(
		registry, executor,
		finalityanchorwitnesshttpv2.DefaultHandlerConfigV2(fencedAuthorityV3, fencedServerNameV3),
	)
	if err != nil {
		return err
	}
	envelope, err := finalityanchorwitnesshafencev3.NewEnvelopeV3(
		"deployment.witness.primary", 1, 3, fixture.requestRaw,
	)
	if err != nil {
		return err
	}
	envelopeRaw, err := envelope.CanonicalCopyV3()
	if err != nil {
		return err
	}
	responseDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		responseDone <- serveFencedHTTPV3(handler, leaf, envelopeRaw)
	}()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		return errors.New("fenced mutation factory did not enter")
	}
	advanceDone := make(chan error, 1)
	go func() {
		_, advanceErr := admin.Exec(context.WithoutCancel(ctx), `select
 w2cpay_finality_anchor_exact_ledger_pg_v2.advance_ha_fence_v3($1,$2,$3,$4,$5,$6,$7)`,
			"deployment.witness.primary", int64(1), int64(3),
			"deployment.witness.promoted", int64(2), int64(4), principalID)
		advanceDone <- advanceErr
	}()
	blocked := false
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		var count int
		queryErr := admin.QueryRow(ctx, `select count(*) from pg_catalog.pg_stat_activity
where wait_event_type='Lock' and query like '%advance_ha_fence_v3%'`).Scan(&count)
		if queryErr == nil && count > 0 {
			blocked = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !blocked {
		return errors.New("generation advance did not block behind fenced mutation")
	}
	close(release)
	response := <-responseDone
	if response.Code != http.StatusOK || response.Body.Len() == 0 || factoryCalls != 1 {
		return fmt.Errorf("fenced mutation response=%d body=%d factory=%d", response.Code, response.Body.Len(), factoryCalls)
	}
	if advanceErr := <-advanceDone; advanceErr != nil {
		return fmt.Errorf("advance after mutation: %w", advanceErr)
	}
	stale := serveFencedHTTPV3(handler, leaf, envelopeRaw)
	if stale.Code != http.StatusConflict || stale.Body.Len() != 0 || factoryCalls != 1 {
		return fmt.Errorf("stale mutation response=%d body=%d factory=%d", stale.Code, stale.Body.Len(), factoryCalls)
	}
	resolvedRecord, err := finalityanchorexactledgerv2.ParseCanonicalRecordV2(response.Body.Bytes())
	if err != nil {
		return fmt.Errorf("parse fenced Record: %w", err)
	}
	recordRaw, err := resolvedRecord.CanonicalCopyV2()
	if err != nil || !bytes.Equal(recordRaw, response.Body.Bytes()) {
		return errors.New("fenced HTTP did not return canonical Record")
	}
	fmt.Println("FINALITY_ANCHOR_WITNESS_HA_FENCE_PG_V3_HTTP_RECORD_OK|1")
	fmt.Println("FINALITY_ANCHOR_WITNESS_HA_FENCE_PG_V3_ADVANCE_RACE_OK|1")
	fmt.Println("FINALITY_ANCHOR_WITNESS_HA_FENCE_PG_V3_STALE_ZERO_FACTORY_OK|1")
	return nil
}

func fencedMaterialV3(
	chain finalityv5fixture.ExactResultAnchorChain,
	fixture mutationFixture,
	requestRaw []byte,
	signing finalityanchorexactledgerv2.SigningContextV2,
) (finalityanchorexactledgerv2.ResultMaterialV2, error) {
	if !bytes.Equal(requestRaw, fixture.requestRaw) {
		return finalityanchorexactledgerv2.ResultMaterialV2{}, errors.New("fenced factory request drift")
	}
	startedAt, err := signing.StartedAtV2()
	if err != nil {
		return finalityanchorexactledgerv2.ResultMaterialV2{}, err
	}
	receipt := fixture.receiptTemplate
	receipt.CompletedAt = startedAt.UTC().Truncate(time.Microsecond).Format(timeFormat)
	receiptRaw, err := chain.SignExactResultReceipt(receipt)
	if err != nil {
		return finalityanchorexactledgerv2.ResultMaterialV2{}, err
	}
	return finalityanchorexactledgerv2.NewResultMaterialV2(
		finalityanchorexactledgerv2.ResultMaterialFieldsV2{
			CanonicalRequestRaw: fixture.requestRaw, CanonicalResponseRaw: fixture.responseRaw,
			SignedReceiptRaw: receiptRaw, ArtifactRaw: fixture.artifactRaw,
			BeforeCheckpointRaw: fixture.checkpointRaw, BeforePrepareRaw: fixture.beforePrepare,
		},
	)
}

func serveFencedHTTPV3(
	handler *finalityanchorwitnesshttpv2.HandlerV3,
	leaf *x509.Certificate,
	body []byte,
) *httptest.ResponseRecorder {
	request := httptest.NewRequest(
		http.MethodPost, finalityanchorwitnesshttpv2.PreparePathV3, bytes.NewReader(body),
	)
	request.Host = fencedAuthorityV3
	request.Header.Set("Content-Type", "application/json")
	request.TLS = &tls.ConnectionState{
		Version: tls.VersionTLS13, HandshakeComplete: true,
		ServerName: fencedServerNameV3, NegotiatedProtocol: "http/1.1",
		PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains:   [][]*x509.Certificate{{leaf}},
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}
