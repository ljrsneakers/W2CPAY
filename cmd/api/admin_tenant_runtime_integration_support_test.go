package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/apikey"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/internal/tenant"
)

type adminTenantHTTPIntegrationFixture struct {
	currencyID   string
	currencyCode string
	merchantID   string
	merchantNo   string
	storeID      string
	storeNo      string
	keyID        string
	issuanceID   string
	keyRef       string
}

func seedAdminTenantHTTPIntegrationFixture(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
) adminTenantHTTPIntegrationFixture {
	t.Helper()
	fixture := adminTenantHTTPIntegrationFixture{
		currencyID: newAdminAuthHTTPIntegrationID(t),
		merchantID: newAdminAuthHTTPIntegrationID(t),
		storeID:    newAdminAuthHTTPIntegrationID(t),
		keyID:      newAdminAuthHTTPIntegrationID(t),
		issuanceID: newAdminAuthHTTPIntegrationID(t),
	}
	suffix := strings.ReplaceAll(fixture.merchantID, "-", "")[:12]
	fixture.merchantNo = "m_http" + suffix
	fixture.storeNo = "s_http" + suffix
	fixture.keyRef = "w2c_pk_live_abcdefghijklmnopqrstuvwxyz234567"
	fixture.currencyCode = "HT" + strings.ToUpper(suffix)

	transaction, err := adminPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin administrator tenant fixture transaction: %v", err)
	}
	defer func() { _ = transaction.Rollback(context.Background()) }()
	if _, err := transaction.Exec(ctx, `
		INSERT INTO pricing.currencies (
			id, code, kind, name, display_decimals, calculation_decimals
		)
		VALUES ($1::uuid, $2, 'CRYPTO', 'HTTP tenant crypto', 6, 18)
	`, fixture.currencyID, fixture.currencyCode); err != nil {
		t.Fatalf("insert administrator tenant currency: %v", err)
	}
	if _, err := transaction.Exec(ctx, `
		INSERT INTO merchant.merchants (
			id, merchant_no, name, timezone, default_pricing_currency_id
		)
		VALUES ($1::uuid, $2, 'HTTP Tenant Merchant', 'UTC', $3::uuid)
	`, fixture.merchantID, fixture.merchantNo, fixture.currencyID); err != nil {
		t.Fatalf("insert administrator tenant Merchant: %v", err)
	}
	if _, err := transaction.Exec(ctx, `
		INSERT INTO merchant.stores (
			id, merchant_id, store_no, name, domain,
			default_pricing_currency_id, checkout_settings
		)
		VALUES (
			$1::uuid, $2::uuid, $3, 'HTTP Tenant Store', $4, $5::uuid,
			$6::jsonb
		)
	`,
		fixture.storeID,
		fixture.merchantID,
		fixture.storeNo,
		fixture.storeNo+".example.invalid",
		fixture.currencyID,
		`{"api_secret":"must-not-leak"}`,
	); err != nil {
		t.Fatalf("insert administrator tenant Store: %v", err)
	}
	if _, err := transaction.Exec(ctx, `
		INSERT INTO merchant.api_keys (
			id, issuance_id, merchant_id, store_id, key_id,
			secret_envelope_version, secret_ciphertext, secret_nonce,
			secret_key_version, secret_hash, secret_fingerprint,
			permissions, allowed_ips, status
		)
		VALUES (
			$1::uuid, $2::uuid, $3::uuid, $4::uuid, $5,
			1,
			decode(repeat('da', 71), 'hex'),
			decode(repeat('db', 12), 'hex'),
			1,
			decode(repeat('dc', 32), 'hex'),
			'dcdcdcdcdcdcdcdc',
			ARRAY['payment_intent.create'],
			ARRAY['203.0.113.0/24'::cidr],
			'ACTIVE'
		)
	`,
		fixture.keyID,
		fixture.issuanceID,
		fixture.merchantID,
		fixture.storeID,
		fixture.keyRef,
	); err != nil {
		t.Fatalf("insert administrator tenant API Key: %v", err)
	}
	if err := transaction.Commit(ctx); err != nil {
		t.Fatalf("commit administrator tenant fixture transaction: %v", err)
	}
	return fixture
}

func requireAdminTenantHTTPIntegrationReads(
	t *testing.T,
	client *http.Client,
	baseURL string,
	accessToken string,
	fixture adminTenantHTTPIntegrationFixture,
) {
	t.Helper()

	merchants := doAdminAuthHTTPIntegrationAuthorizedRequest(
		t,
		client,
		baseURL+AdminMerchantsPath+"?limit=100",
		accessToken,
	)
	requireAdminAuthHTTPIntegrationStatus(t, merchants, http.StatusOK)
	var merchantPayload struct {
		Success bool `json:"success"`
		Data    struct {
			Items []struct {
				MerchantNo string `json:"merchant_no"`
				Currency   struct {
					Kind string `json:"kind"`
				} `json:"default_pricing_currency"`
			} `json:"items"`
		} `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		merchants.body,
		&merchantPayload,
	)
	foundMerchant := false
	for _, merchant := range merchantPayload.Data.Items {
		if merchant.MerchantNo == fixture.merchantNo {
			foundMerchant = true
			if merchant.Currency.Kind != "CRYPTO" {
				t.Fatalf(
					"tenant pricing currency kind = %q; want CRYPTO",
					merchant.Currency.Kind,
				)
			}
		}
	}
	if !merchantPayload.Success || !foundMerchant {
		t.Fatalf("tenant Merchant missing from response: %s", merchants.body)
	}

	storeTarget := baseURL + "/api/admin/v1/merchants/" +
		fixture.merchantNo + "/stores/" + fixture.storeNo
	store := doAdminAuthHTTPIntegrationAuthorizedRequest(
		t,
		client,
		storeTarget,
		accessToken,
	)
	requireAdminAuthHTTPIntegrationStatus(t, store, http.StatusOK)
	if !bytes.Contains(store.body, []byte(`"store_no":"`+fixture.storeNo+`"`)) {
		t.Fatalf("tenant Store missing from response: %s", store.body)
	}
	for _, forbidden := range [][]byte{
		[]byte(`"checkout_settings":`),
		[]byte("must-not-leak"),
	} {
		if bytes.Contains(bytes.ToLower(store.body), forbidden) {
			t.Fatalf(
				"tenant Store response leaked untyped settings %q: %s",
				forbidden,
				store.body,
			)
		}
	}

	keyTarget := storeTarget + "/api-keys/" + fixture.keyRef
	key := doAdminAuthHTTPIntegrationAuthorizedRequest(
		t,
		client,
		keyTarget,
		accessToken,
	)
	requireAdminAuthHTTPIntegrationStatus(t, key, http.StatusOK)
	var keyPayload map[string]any
	if err := json.Unmarshal(key.body, &keyPayload); err != nil {
		t.Fatalf("decode tenant API Key response: %v", err)
	}
	lowerBody := bytes.ToLower(key.body)
	for _, forbidden := range []string{
		fixture.merchantID,
		fixture.storeID,
		fixture.keyID,
		"secret_ciphertext",
		"secret_nonce",
		"secret_hash",
		"secret_key_version",
		"checkout_settings",
		strings.Repeat("da", 32),
	} {
		if bytes.Contains(lowerBody, []byte(strings.ToLower(forbidden))) {
			t.Fatalf("tenant API Key response leaked %q: %s", forbidden, key.body)
		}
	}
	if !bytes.Contains(key.body, []byte(`"key_id":"`+fixture.keyRef+`"`)) ||
		!bytes.Contains(
			key.body,
			[]byte(`"secret_fingerprint":"dcdcdcdcdcdcdcdc"`),
		) {
		t.Fatalf("tenant API Key metadata incomplete: %s", key.body)
	}

	rejectedScope := doAdminAuthHTTPIntegrationAuthorizedRequest(
		t,
		client,
		baseURL+AdminMerchantsPath+"?merchant_id="+fixture.merchantID,
		accessToken,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		rejectedScope,
		http.StatusBadRequest,
	)
}

type adminTenantHTTPIntegrationWriteResult struct {
	rateLimitKeys []string
}

type adminAPIKeyHTTPIntegrationPayload struct {
	Success bool `json:"success"`
	Data    struct {
		APIKey          tenant.APIKeyMetadata `json:"api_key"`
		APISecret       string                `json:"api_secret"`
		SecretDisclosed bool                  `json:"secret_disclosed"`
		RecoveryAction  string                `json:"recovery_action"`
	} `json:"data"`
}

func requireAdminAPIKeyHTTPIntegrationLifecycle(
	t *testing.T,
	ctx context.Context,
	browserClients [2]*http.Client,
	baseURL string,
	origin string,
	adminPool *pgxpool.Pool,
	rateLimitKey []byte,
	clientIP string,
	authFixtures [2]adminAuthHTTPIntegrationFixture,
	fixture adminTenantHTTPIntegrationFixture,
	keyring *apikey.SecretKeyring,
) []string {
	t.Helper()

	writers := [2]adminTenantHTTPIntegrationAuthenticatedWriter{}
	rateLimitKeys := make([]string, 0)
	for index := range writers {
		writers[index] = loginAdminTenantHTTPIntegrationWriter(
			t,
			ctx,
			browserClients[index],
			baseURL,
			origin,
			adminPool,
			rateLimitKey,
			clientIP,
			authFixtures[index],
		)
		rateLimitKeys = append(
			rateLimitKeys,
			writers[index].rateLimitKeys...,
		)
	}

	// The generic read fixture is intentionally born DISABLED. API Key
	// issuance has a stricter parent lifecycle precondition, so activate only
	// this disposable fixture before requesting the create Step-up binding.
	setAdminAPIKeyHTTPIntegrationParentStatuses(
		t,
		ctx,
		adminPool,
		fixture,
		"ACTIVE",
	)

	storeReference := fixture.merchantNo + "/" + fixture.storeNo
	createTarget := baseURL + "/api/admin/v1/merchants/" +
		fixture.merchantNo + "/stores/" + fixture.storeNo + "/api-keys"
	expiresBase := time.Now().UTC().Add(24 * time.Hour)
	expiresAt := time.Date(
		expiresBase.Year(),
		expiresBase.Month(),
		expiresBase.Day(),
		expiresBase.Hour(),
		expiresBase.Minute(),
		expiresBase.Second(),
		123456000,
		time.UTC,
	)
	createBody := fmt.Sprintf(
		`{"permissions":["payment_intent.create"],"allowed_ips":["203.0.113.10/32","2001:db8::/128"],"expires_at":%q,"reason":"Verify one-time API Secret issuance"}`,
		expiresAt.Format(time.RFC3339Nano),
	)
	createStepUp := performAdminTenantHTTPIntegrationStepUp(
		t,
		browserClients[0],
		baseURL,
		origin,
		writers[0].csrfToken,
		writers[0].accessToken,
		writers[0].totp,
		authFixtures[0].totpSecret,
		writers[0].usedTimeSteps,
		adminAPIKeyCreateAction,
		adminStoreStepUpResourceType,
		storeReference,
		createBody,
	)
	writers[0].challengeTokens = append(
		writers[0].challengeTokens,
		createStepUp.challengeToken,
	)
	createReplayClient := cloneAdminTenantHTTPIntegrationClientForTarget(
		t,
		browserClients[0],
		createTarget,
	)
	createIdempotencyKey := "api-key-create-" +
		strings.ReplaceAll(authFixtures[0].userID, "-", "")

	created := doAdminTenantHTTPIntegrationStateChange(
		t,
		browserClients[0],
		http.MethodPost,
		createTarget,
		origin,
		writers[0].csrfToken,
		writers[0].accessToken,
		createStepUp.proofToken,
		createIdempotencyKey,
		createBody,
	)
	requireAdminAuthHTTPIntegrationStatus(t, created, http.StatusCreated)
	if created.response.Header.Get("X-W2CPay-Idempotent-Replayed") != "" {
		t.Fatal("first API Key creation was marked as an idempotent replay")
	}
	var createdPayload adminAPIKeyHTTPIntegrationPayload
	decodeAdminAuthHTTPIntegrationJSON(t, created.body, &createdPayload)
	if !createdPayload.Success ||
		!createdPayload.Data.SecretDisclosed ||
		createdPayload.Data.RecoveryAction != "" ||
		createdPayload.Data.APIKey.MerchantNo != fixture.merchantNo ||
		createdPayload.Data.APIKey.StoreNo != fixture.storeNo ||
		createdPayload.Data.APIKey.Status != "ACTIVE" ||
		createdPayload.Data.APIKey.Version != 1 ||
		createdPayload.Data.APIKey.ExpiresAt == nil ||
		!createdPayload.Data.APIKey.ExpiresAt.Equal(expiresAt) ||
		!strings.HasPrefix(
			createdPayload.Data.APISecret,
			apikey.SecretPrefix,
		) ||
		len(createdPayload.Data.APISecret) != len(apikey.SecretPrefix)+43 {
		t.Fatalf("unexpected first API Key response: %s", created.body)
	}
	secretHash := sha256.Sum256([]byte(createdPayload.Data.APISecret))
	if createdPayload.Data.APIKey.SecretFingerprint !=
		fmt.Sprintf("%x", secretHash[:8]) {
		t.Fatalf(
			"API Key fingerprint does not match one-time Secret: %s",
			created.body,
		)
	}
	assertAdminAPIKeyHTTPIntegrationCreateShape(
		t,
		created.body,
		createdPayload.Data.APISecret,
		false,
	)

	createReplay := doAdminTenantHTTPIntegrationStateChange(
		t,
		createReplayClient,
		http.MethodPost,
		createTarget,
		origin,
		writers[0].csrfToken,
		writers[0].accessToken,
		createStepUp.proofToken,
		createIdempotencyKey,
		createBody,
	)
	requireAdminAuthHTTPIntegrationStatus(t, createReplay, http.StatusOK)
	var createReplayPayload adminAPIKeyHTTPIntegrationPayload
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		createReplay.body,
		&createReplayPayload,
	)
	if !createReplayPayload.Success ||
		createReplay.response.Header.Get(
			"X-W2CPay-Idempotent-Replayed",
		) != "true" ||
		createReplayPayload.Data.SecretDisclosed ||
		createReplayPayload.Data.APISecret != "" ||
		createReplayPayload.Data.RecoveryAction !=
			"create_new_key_then_revoke_old" ||
		!sameAdminAPIKeyHTTPIntegrationMetadata(
			createdPayload.Data.APIKey,
			createReplayPayload.Data.APIKey,
		) {
		t.Fatalf(
			"API Key exact create replay diverged: headers=%v body=%s",
			createReplay.response.Header,
			createReplay.body,
		)
	}
	assertAdminAPIKeyHTTPIntegrationCreateShape(
		t,
		createReplay.body,
		createdPayload.Data.APISecret,
		true,
	)

	setAdminAPIKeyHTTPIntegrationParentStatuses(
		t,
		ctx,
		adminPool,
		fixture,
		"DISABLED",
	)

	revokeTarget := createTarget + "/" +
		createdPayload.Data.APIKey.KeyID + "/actions/revoke"
	wrongVersionBody :=
		`{"expected_version":2,"reason":"Reject stale API Key version"}`
	wrongVersionStepUp := performAdminTenantHTTPIntegrationStepUp(
		t,
		browserClients[1],
		baseURL,
		origin,
		writers[1].csrfToken,
		writers[1].accessToken,
		writers[1].totp,
		authFixtures[1].totpSecret,
		writers[1].usedTimeSteps,
		adminAPIKeyRevokeAction,
		adminAPIKeyStepUpResourceType,
		storeReference+"/"+createdPayload.Data.APIKey.KeyID,
		wrongVersionBody,
	)
	writers[1].challengeTokens = append(
		writers[1].challengeTokens,
		wrongVersionStepUp.challengeToken,
	)
	wrongVersion := doAdminTenantHTTPIntegrationStateChange(
		t,
		browserClients[1],
		http.MethodPost,
		revokeTarget,
		origin,
		writers[1].csrfToken,
		writers[1].accessToken,
		wrongVersionStepUp.proofToken,
		"api-key-revoke-wrong-"+
			strings.ReplaceAll(authFixtures[1].userID, "-", ""),
		wrongVersionBody,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		wrongVersion,
		http.StatusConflict,
	)
	if !bytes.Contains(
		wrongVersion.body,
		[]byte(`"code":"VERSION_CONFLICT"`),
	) {
		t.Fatalf(
			"API Key stale CAS was not VERSION_CONFLICT: %s",
			wrongVersion.body,
		)
	}

	revokeBody :=
		`{"expected_version":1,"reason":"Revoke API Key after parent disablement"}`
	revokeStepUp := performAdminTenantHTTPIntegrationStepUp(
		t,
		browserClients[1],
		baseURL,
		origin,
		writers[1].csrfToken,
		writers[1].accessToken,
		writers[1].totp,
		authFixtures[1].totpSecret,
		writers[1].usedTimeSteps,
		adminAPIKeyRevokeAction,
		adminAPIKeyStepUpResourceType,
		storeReference+"/"+createdPayload.Data.APIKey.KeyID,
		revokeBody,
	)
	writers[1].challengeTokens = append(
		writers[1].challengeTokens,
		revokeStepUp.challengeToken,
	)
	revokeReplayClient := cloneAdminTenantHTTPIntegrationClientForTarget(
		t,
		browserClients[1],
		revokeTarget,
	)
	revokeIdempotencyKey := "api-key-revoke-" +
		strings.ReplaceAll(authFixtures[1].userID, "-", "")
	revoked := doAdminTenantHTTPIntegrationStateChange(
		t,
		browserClients[1],
		http.MethodPost,
		revokeTarget,
		origin,
		writers[1].csrfToken,
		writers[1].accessToken,
		revokeStepUp.proofToken,
		revokeIdempotencyKey,
		revokeBody,
	)
	requireAdminAuthHTTPIntegrationStatus(t, revoked, http.StatusOK)
	var revokedPayload struct {
		Success bool                  `json:"success"`
		Data    tenant.APIKeyMetadata `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(t, revoked.body, &revokedPayload)
	if !revokedPayload.Success ||
		revokedPayload.Data.KeyID != createdPayload.Data.APIKey.KeyID ||
		revokedPayload.Data.Status != "REVOKED" ||
		revokedPayload.Data.Version != 2 ||
		revokedPayload.Data.RevokedAt == nil ||
		revoked.response.Header.Get("X-W2CPay-Idempotent-Replayed") != "" {
		t.Fatalf("unexpected API Key revoke response: %s", revoked.body)
	}
	assertAdminAPIKeyHTTPIntegrationNoSecretMaterial(
		t,
		revoked.body,
		createdPayload.Data.APISecret,
	)

	revokeReplay := doAdminTenantHTTPIntegrationStateChange(
		t,
		revokeReplayClient,
		http.MethodPost,
		revokeTarget,
		origin,
		writers[1].csrfToken,
		writers[1].accessToken,
		revokeStepUp.proofToken,
		revokeIdempotencyKey,
		revokeBody,
	)
	requireAdminAuthHTTPIntegrationStatus(t, revokeReplay, http.StatusOK)
	var revokeReplayPayload struct {
		Success bool                  `json:"success"`
		Data    tenant.APIKeyMetadata `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		revokeReplay.body,
		&revokeReplayPayload,
	)
	if !revokeReplayPayload.Success ||
		revokeReplay.response.Header.Get(
			"X-W2CPay-Idempotent-Replayed",
		) != "true" ||
		!sameAdminAPIKeyHTTPIntegrationMetadata(
			revokedPayload.Data,
			revokeReplayPayload.Data,
		) {
		t.Fatalf(
			"API Key exact revoke replay diverged: headers=%v body=%s",
			revokeReplay.response.Header,
			revokeReplay.body,
		)
	}
	assertAdminAPIKeyHTTPIntegrationNoSecretMaterial(
		t,
		revokeReplay.body,
		createdPayload.Data.APISecret,
	)

	assertAdminAPIKeyHTTPIntegrationPersistence(
		t,
		ctx,
		adminPool,
		fixture,
		createdPayload.Data.APIKey,
		createdPayload.Data.APISecret,
		keyring,
	)

	for index := range writers {
		rateLimitKeys = append(
			rateLimitKeys,
			adminTenantHTTPIntegrationStepUpRateLimitKeys(
				t,
				rateLimitKey,
				authFixtures[index].userID,
				writers[index].sessionID,
				clientIP,
				writers[index].challengeTokens,
			)...,
		)
	}
	return rateLimitKeys
}

func sameAdminAPIKeyHTTPIntegrationMetadata(
	left tenant.APIKeyMetadata,
	right tenant.APIKeyMetadata,
) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil &&
		rightErr == nil &&
		bytes.Equal(leftJSON, rightJSON)
}

func assertAdminAPIKeyHTTPIntegrationCreateShape(
	t *testing.T,
	body []byte,
	secret string,
	replayed bool,
) {
	t.Helper()
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		t.Fatalf("decode API Key response envelope: %v", err)
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal(envelope["data"], &data); err != nil {
		t.Fatalf("decode API Key response data: %v", err)
	}
	if replayed {
		if _, exists := data["api_secret"]; exists ||
			len(data) != 3 {
			t.Fatalf(
				"API Key replay contains unexpected fields: %s",
				body,
			)
		}
		assertAdminAPIKeyHTTPIntegrationNoSecretMaterial(
			t,
			body,
			secret,
		)
		return
	}
	if _, exists := data["api_secret"]; !exists ||
		len(data) != 3 {
		t.Fatalf(
			"first API Key response one-time field shape changed: %s",
			body,
		)
	}
	lowerBody := bytes.ToLower(body)
	for _, forbidden := range []string{
		"secret_ciphertext",
		"secret_nonce",
		"secret_hash",
		"secret_key_version",
		"secret_envelope_version",
		"issuance_id",
		"recovery_action",
	} {
		if bytes.Contains(lowerBody, []byte(forbidden)) {
			t.Fatalf(
				"first API Key response leaked %q: %s",
				forbidden,
				body,
			)
		}
	}
}

func assertAdminAPIKeyHTTPIntegrationNoSecretMaterial(
	t *testing.T,
	body []byte,
	secret string,
) {
	t.Helper()
	lowerBody := bytes.ToLower(body)
	for _, forbidden := range []string{
		strings.ToLower(secret),
		`"api_secret"`,
		"secret_ciphertext",
		"secret_nonce",
		"secret_hash",
		"secret_key_version",
		"secret_envelope_version",
		"issuance_id",
	} {
		if forbidden != "" &&
			bytes.Contains(lowerBody, []byte(forbidden)) {
			t.Fatalf(
				"API Key evidence leaked %q: %s",
				forbidden,
				body,
			)
		}
	}
}

func setAdminAPIKeyHTTPIntegrationParentStatuses(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	fixture adminTenantHTTPIntegrationFixture,
	status string,
) {
	t.Helper()
	transaction, err := adminPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin API Key parent status transaction: %v", err)
	}
	defer func() { _ = transaction.Rollback(context.Background()) }()
	storeResult, err := transaction.Exec(ctx, `
		UPDATE merchant.stores
		SET status = $2,
		    version = version + 1,
		    updated_at = clock_timestamp()
		WHERE id = $1::uuid
	`, fixture.storeID, status)
	if err != nil {
		t.Fatalf("disable API Key parent Store: %v", err)
	}
	merchantResult, err := transaction.Exec(ctx, `
		UPDATE merchant.merchants
		SET status = $2,
		    version = version + 1,
		    updated_at = clock_timestamp()
		WHERE id = $1::uuid
	`, fixture.merchantID, status)
	if err != nil {
		t.Fatalf("disable API Key parent Merchant: %v", err)
	}
	if storeResult.RowsAffected() != 1 ||
		merchantResult.RowsAffected() != 1 {
		t.Fatal("API Key parent status update did not affect exact parents")
	}
	if err := transaction.Commit(ctx); err != nil {
		t.Fatalf("commit API Key parent status transaction: %v", err)
	}
}

func assertAdminAPIKeyHTTPIntegrationPersistence(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	fixture adminTenantHTTPIntegrationFixture,
	metadata tenant.APIKeyMetadata,
	secret string,
	keyring *apikey.SecretKeyring,
) {
	t.Helper()
	var (
		apiKeyID        string
		issuanceID      string
		envelopeVersion int32
		ciphertext      []byte
		nonce           []byte
		keyVersion      int32
		persistedHash   []byte
		fingerprint     string
		status          string
		version         int64
	)
	if err := adminPool.QueryRow(ctx, `
		SELECT
			id::text,
			issuance_id::text,
			secret_envelope_version,
			secret_ciphertext,
			secret_nonce,
			secret_key_version,
			secret_hash,
			secret_fingerprint,
			status,
			version
		FROM merchant.api_keys
		WHERE merchant_id = $1::uuid
		  AND store_id = $2::uuid
		  AND key_id = $3
	`, fixture.merchantID, fixture.storeID, metadata.KeyID).Scan(
		&apiKeyID,
		&issuanceID,
		&envelopeVersion,
		&ciphertext,
		&nonce,
		&keyVersion,
		&persistedHash,
		&fingerprint,
		&status,
		&version,
	); err != nil {
		t.Fatalf("load persisted API Key Secret envelope: %v", err)
	}
	if issuanceID == "" ||
		status != "REVOKED" ||
		version != 2 ||
		fingerprint != metadata.SecretFingerprint {
		t.Fatalf(
			"unexpected persisted API Key lifecycle state status=%s version=%d fingerprint=%s",
			status,
			version,
			fingerprint,
		)
	}
	plaintext, err := keyring.Decrypt(
		apikey.SecretEnvelope{
			Ciphertext:      ciphertext,
			Nonce:           nonce,
			EnvelopeVersion: envelopeVersion,
			KeyVersion:      keyVersion,
		},
		apikey.SecretBinding{
			MerchantID: fixture.merchantID,
			StoreID:    fixture.storeID,
			APIKeyID:   apiKeyID,
			KeyID:      metadata.KeyID,
		},
	)
	if err != nil {
		t.Fatalf("decrypt persisted API Key Secret carrier: %v", err)
	}
	defer wipeAdminAuthHTTPIntegrationBytes(plaintext)
	if !bytes.Equal(plaintext, []byte(secret)) {
		t.Fatal("persisted API Key Secret does not match first disclosure")
	}
	expectedHash := sha256.Sum256([]byte(secret))
	if !bytes.Equal(persistedHash, expectedHash[:]) ||
		bytes.Contains(ciphertext, []byte(secret)) {
		t.Fatal("persisted API Key Secret hash/envelope is inconsistent")
	}

	rows, err := adminPool.Query(ctx, `
		SELECT
			audit_row.action,
			COALESCE(audit_row.old_data::text, ''),
			audit_row.new_data::text
		FROM audit.audit_logs AS audit_row
		WHERE audit_row.resource_type = 'API_KEY'
		  AND audit_row.resource_id = $1::uuid
		ORDER BY audit_row.created_at, audit_row.id
	`, apiKeyID)
	if err != nil {
		t.Fatalf("load API Key Audit evidence: %v", err)
	}
	defer rows.Close()
	auditCounts := map[string]int{}
	for rows.Next() {
		var action, oldData, newData string
		if err := rows.Scan(&action, &oldData, &newData); err != nil {
			t.Fatalf("scan API Key Audit evidence: %v", err)
		}
		auditCounts[action]++
		assertAdminAPIKeyHTTPIntegrationNoSecretMaterial(
			t,
			[]byte(oldData),
			secret,
		)
		assertAdminAPIKeyHTTPIntegrationNoSecretMaterial(
			t,
			[]byte(newData),
			secret,
		)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate API Key Audit evidence: %v", err)
	}
	if auditCounts[adminAPIKeyCreateAction] != 1 ||
		auditCounts[adminAPIKeyRevokeAction] != 1 ||
		len(auditCounts) != 2 {
		t.Fatalf("unexpected API Key Audit counts: %#v", auditCounts)
	}

	snapshotRows, err := adminPool.Query(ctx, `
		SELECT
			receipt.route_scope,
			receipt.response_status,
			snapshot.response_payload::text
		FROM infra.admin_command_idempotency AS receipt
		JOIN infra.admin_command_response_snapshots AS snapshot
		  ON snapshot.receipt_id = receipt.id
		WHERE receipt.resource_type = 'API_KEY'
		  AND receipt.resource_id = $1::uuid
		  AND receipt.state = 'COMPLETED'
		ORDER BY receipt.completed_at, receipt.id
	`, apiKeyID)
	if err != nil {
		t.Fatalf("load API Key idempotency snapshots: %v", err)
	}
	defer snapshotRows.Close()
	statusCounts := map[int16]int{}
	for snapshotRows.Next() {
		var routeScope, snapshot string
		var responseStatus int16
		if err := snapshotRows.Scan(
			&routeScope,
			&responseStatus,
			&snapshot,
		); err != nil {
			t.Fatalf("scan API Key idempotency snapshot: %v", err)
		}
		if !strings.Contains(routeScope, metadata.KeyID) &&
			responseStatus != http.StatusCreated {
			t.Fatalf(
				"API Key receipt scope/status mismatch: %s %d",
				routeScope,
				responseStatus,
			)
		}
		statusCounts[responseStatus]++
		assertAdminAPIKeyHTTPIntegrationNoSecretMaterial(
			t,
			[]byte(snapshot),
			secret,
		)
	}
	if err := snapshotRows.Err(); err != nil {
		t.Fatalf("iterate API Key idempotency snapshots: %v", err)
	}
	if statusCounts[http.StatusCreated] != 1 ||
		statusCounts[http.StatusOK] != 1 ||
		len(statusCounts) != 2 {
		t.Fatalf(
			"API Key receipt/snapshot counts=%#v; want one 201 and one 200",
			statusCounts,
		)
	}
}

type adminTenantHTTPIntegrationStepUp struct {
	challengeToken string
	proofToken     string
	timeStep       int64
}

type adminTenantHTTPIntegrationAuthenticatedWriter struct {
	csrfToken       string
	accessToken     string
	sessionID       string
	totp            *auth.TOTP
	usedTimeSteps   map[int64]struct{}
	rateLimitKeys   []string
	challengeTokens []string
}

func requireAdminTenantHTTPIntegrationWrites(
	t *testing.T,
	ctx context.Context,
	browserClient *http.Client,
	bareClient *http.Client,
	baseURL string,
	origin string,
	adminPool *pgxpool.Pool,
	rateLimitKey []byte,
	clientIP string,
	authFixture adminAuthHTTPIntegrationFixture,
	tenantFixture adminTenantHTTPIntegrationFixture,
	mutationAuthFixtures [3]adminAuthHTTPIntegrationFixture,
	mutationBrowserClients [3]*http.Client,
) adminTenantHTTPIntegrationWriteResult {
	t.Helper()

	csrfResponse := doAdminAuthHTTPIntegrationRequest(
		t,
		browserClient,
		http.MethodGet,
		baseURL+AdminAuthCSRFPath,
		origin,
		"",
		"",
		true,
		nil,
	)
	requireAdminAuthHTTPIntegrationStatus(t, csrfResponse, http.StatusOK)
	var csrfPayload struct {
		Token string `json:"token"`
	}
	decodeAdminAuthHTTPIntegrationJSON(t, csrfResponse.body, &csrfPayload)
	if csrfPayload.Token == "" {
		t.Fatal("tenant write browser did not receive a CSRF token")
	}

	login := performAdminAuthHTTPIntegrationPasswordLogin(
		t,
		browserClient,
		baseURL,
		origin,
		csrfPayload.Token,
		authFixture.username,
		authFixture.password,
	)
	rateLimitKeys := adminAuthHTTPIntegrationLoginRateLimitKeys(
		rateLimitKey,
		authFixture.username,
		clientIP,
	)
	rateLimitKeys = append(
		rateLimitKeys,
		adminAuthHTTPIntegrationMFARateLimitKeys(
			rateLimitKey,
			login.preauthToken,
			clientIP,
		)...,
	)

	totp, err := auth.NewTOTP(auth.TOTPOptions{Window: 1})
	if err != nil {
		t.Fatalf("construct tenant write TOTP: %v", err)
	}
	loginCode, loginTimeStep, err := totp.Code(authFixture.totpSecret)
	if err != nil {
		t.Fatalf("generate tenant write login TOTP: %v", err)
	}
	mfa := performAdminAuthHTTPIntegrationMFA(
		t,
		browserClient,
		baseURL,
		origin,
		csrfPayload.Token,
		login,
		loginCode,
	)
	sessionID := adminTenantHTTPIntegrationActiveSessionID(
		t,
		ctx,
		adminPool,
		authFixture.userID,
	)
	usedTimeSteps := map[int64]struct{}{loginTimeStep: {}}

	merchantBody := fmt.Sprintf(
		`{"name":"HTTP Created Merchant","timezone":"UTC","default_pricing_currency":"%s","default_markup_bps":125,"reason":"Verify create-only Merchant boundary"}`,
		tenantFixture.currencyCode,
	)
	merchantIdempotencyKey := "merchant-" +
		strings.ReplaceAll(authFixture.userID, "-", "")
	merchantStepUp := performAdminTenantHTTPIntegrationStepUp(
		t,
		browserClient,
		baseURL,
		origin,
		mfa.csrfToken,
		mfa.accessToken,
		totp,
		authFixture.totpSecret,
		usedTimeSteps,
		adminMerchantCreateAction,
		adminMerchantCollectionResourceType,
		adminMerchantCollectionReference,
		merchantBody,
	)
	merchantReplayClient := cloneAdminTenantHTTPIntegrationClientForTarget(
		t,
		browserClient,
		baseURL+AdminMerchantsPath,
	)
	challengeTokens := []string{merchantStepUp.challengeToken}

	unauthenticated := doAdminTenantHTTPIntegrationStateChange(
		t,
		bareClient,
		http.MethodPost,
		baseURL+AdminMerchantsPath,
		origin,
		mfa.csrfToken,
		"",
		merchantStepUp.proofToken,
		merchantIdempotencyKey,
		merchantBody,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		unauthenticated,
		http.StatusUnauthorized,
	)

	merchantCreated, merchantConcurrentReplay :=
		doConcurrentAdminTenantHTTPIntegrationStateChanges(
			t,
			browserClient,
			baseURL+AdminMerchantsPath,
			origin,
			mfa.csrfToken,
			mfa.accessToken,
			merchantStepUp.proofToken,
			merchantIdempotencyKey,
			merchantBody,
		)
	var merchantCreatedPayload struct {
		Success bool            `json:"success"`
		Data    tenant.Merchant `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		merchantCreated.body,
		&merchantCreatedPayload,
	)
	var merchantConcurrentReplayPayload struct {
		Success bool            `json:"success"`
		Data    tenant.Merchant `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		merchantConcurrentReplay.body,
		&merchantConcurrentReplayPayload,
	)
	if !merchantCreatedPayload.Success ||
		merchantCreatedPayload.Data.MerchantNo == "" ||
		merchantCreatedPayload.Data.Status != "DISABLED" ||
		merchantCreatedPayload.Data.DefaultPricingCurrency.Code !=
			tenantFixture.currencyCode ||
		merchantCreatedPayload.Data.DefaultPricingCurrency.Kind != "CRYPTO" {
		t.Fatalf(
			"unexpected Merchant create payload: %s",
			merchantCreated.body,
		)
	}
	if !merchantConcurrentReplayPayload.Success ||
		merchantConcurrentReplayPayload.Data.MerchantNo !=
			merchantCreatedPayload.Data.MerchantNo ||
		merchantConcurrentReplay.response.Header.Get(
			"X-W2CPay-Idempotent-Replayed",
		) != "true" {
		t.Fatalf(
			"concurrent Merchant replay diverged: headers=%v body=%s",
			merchantConcurrentReplay.response.Header,
			merchantConcurrentReplay.body,
		)
	}

	merchantSerialReplay := doAdminTenantHTTPIntegrationStateChange(
		t,
		browserClient,
		http.MethodPost,
		baseURL+AdminMerchantsPath,
		origin,
		mfa.csrfToken,
		mfa.accessToken,
		merchantStepUp.proofToken,
		merchantIdempotencyKey,
		merchantBody,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		merchantSerialReplay,
		http.StatusOK,
	)
	var merchantSerialReplayPayload struct {
		Success bool            `json:"success"`
		Data    tenant.Merchant `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		merchantSerialReplay.body,
		&merchantSerialReplayPayload,
	)
	if merchantSerialReplay.response.Header.Get(
		"X-W2CPay-Idempotent-Replayed",
	) != "true" ||
		merchantSerialReplayPayload.Data.MerchantNo !=
			merchantCreatedPayload.Data.MerchantNo {
		t.Fatalf(
			"Merchant idempotent replay diverged: headers=%v body=%s",
			merchantSerialReplay.response.Header,
			merchantSerialReplay.body,
		)
	}

	merchantConflictBody := strings.Replace(
		merchantBody,
		"HTTP Created Merchant",
		"HTTP Conflicting Merchant",
		1,
	)
	merchantConflict := doAdminTenantHTTPIntegrationStateChange(
		t,
		browserClient,
		http.MethodPost,
		baseURL+AdminMerchantsPath,
		origin,
		mfa.csrfToken,
		mfa.accessToken,
		merchantStepUp.proofToken,
		merchantIdempotencyKey,
		merchantConflictBody,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		merchantConflict,
		http.StatusConflict,
	)

	storeBody := fmt.Sprintf(
		`{"name":"HTTP Created Store","domain":"write-%s.example.invalid","default_pricing_currency":"%s","matching_mode":"SHARED_EXACT","invoice_ttl_seconds":900,"late_payment_window_seconds":86400,"markup_bps":50,"reason":"Verify create-only Store boundary"}`,
		strings.ToLower(strings.ReplaceAll(authFixture.userID, "-", "")[:12]),
		tenantFixture.currencyCode,
	)
	storeTarget := baseURL + "/api/admin/v1/merchants/" +
		merchantCreatedPayload.Data.MerchantNo + "/stores"
	storeIdempotencyKey := "store-" +
		strings.ReplaceAll(authFixture.userID, "-", "")
	storeStepUp := performAdminTenantHTTPIntegrationStepUp(
		t,
		browserClient,
		baseURL,
		origin,
		mfa.csrfToken,
		mfa.accessToken,
		totp,
		authFixture.totpSecret,
		usedTimeSteps,
		adminStoreCreateAction,
		adminMerchantStepUpResourceType,
		merchantCreatedPayload.Data.MerchantNo,
		storeBody,
	)
	storeReplayClient := cloneAdminTenantHTTPIntegrationClientForTarget(
		t,
		browserClient,
		storeTarget,
	)
	challengeTokens = append(challengeTokens, storeStepUp.challengeToken)

	storeCreated := doAdminTenantHTTPIntegrationStateChange(
		t,
		browserClient,
		http.MethodPost,
		storeTarget,
		origin,
		mfa.csrfToken,
		mfa.accessToken,
		storeStepUp.proofToken,
		storeIdempotencyKey,
		storeBody,
	)
	requireAdminAuthHTTPIntegrationStatus(t, storeCreated, http.StatusCreated)
	var storeCreatedPayload struct {
		Success bool         `json:"success"`
		Data    tenant.Store `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		storeCreated.body,
		&storeCreatedPayload,
	)
	if !storeCreatedPayload.Success ||
		storeCreatedPayload.Data.MerchantNo !=
			merchantCreatedPayload.Data.MerchantNo ||
		storeCreatedPayload.Data.StoreNo == "" ||
		storeCreatedPayload.Data.Status != "DISABLED" ||
		storeCreatedPayload.Data.DefaultPricingCurrency.Code !=
			tenantFixture.currencyCode ||
		storeCreatedPayload.Data.DefaultPricingCurrency.Kind != "CRYPTO" {
		t.Fatalf("unexpected Store create payload: %s", storeCreated.body)
	}

	storeReplay := doAdminTenantHTTPIntegrationStateChange(
		t,
		browserClient,
		http.MethodPost,
		storeTarget,
		origin,
		mfa.csrfToken,
		mfa.accessToken,
		storeStepUp.proofToken,
		storeIdempotencyKey,
		storeBody,
	)
	requireAdminAuthHTTPIntegrationStatus(t, storeReplay, http.StatusOK)
	var storeReplayPayload struct {
		Success bool         `json:"success"`
		Data    tenant.Store `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		storeReplay.body,
		&storeReplayPayload,
	)
	if storeReplay.response.Header.Get(
		"X-W2CPay-Idempotent-Replayed",
	) != "true" ||
		storeReplayPayload.Data.StoreNo != storeCreatedPayload.Data.StoreNo {
		t.Fatalf(
			"Store idempotent replay diverged: headers=%v body=%s",
			storeReplay.response.Header,
			storeReplay.body,
		)
	}

	storeConflictBody := strings.Replace(
		storeBody,
		"HTTP Created Store",
		"HTTP Conflicting Store",
		1,
	)
	storeConflict := doAdminTenantHTTPIntegrationStateChange(
		t,
		browserClient,
		http.MethodPost,
		storeTarget,
		origin,
		mfa.csrfToken,
		mfa.accessToken,
		storeStepUp.proofToken,
		storeIdempotencyKey,
		storeConflictBody,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		storeConflict,
		http.StatusConflict,
	)

	mutationRateLimitKeys :=
		requireAdminTenantHTTPIntegrationMutations(
			t,
			ctx,
			mutationBrowserClients,
			baseURL,
			origin,
			adminPool,
			rateLimitKey,
			clientIP,
			mutationAuthFixtures,
			tenantFixture.currencyCode,
			merchantCreatedPayload.Data.MerchantNo,
			storeCreatedPayload.Data.StoreNo,
			merchantReplayClient,
			storeReplayClient,
			mfa.csrfToken,
			mfa.accessToken,
			merchantStepUp.proofToken,
			merchantIdempotencyKey,
			merchantBody,
			storeStepUp.proofToken,
			storeIdempotencyKey,
			storeBody,
			merchantCreated.body,
			storeCreated.body,
		)
	rateLimitKeys = append(rateLimitKeys, mutationRateLimitKeys...)

	setAdminTenantHTTPIntegrationMerchantAdminScope(
		t,
		ctx,
		adminPool,
		authFixture.userID,
		tenantFixture.merchantID,
	)
	crossTenantTargetBody := strings.Replace(
		storeBody,
		"HTTP Created Store",
		"HTTP Cross Tenant Store",
		1,
	)
	crossTenantChallenge := requestAdminTenantHTTPIntegrationStepUpChallenge(
		t,
		browserClient,
		baseURL,
		origin,
		mfa.csrfToken,
		mfa.accessToken,
		adminStoreCreateAction,
		adminMerchantStepUpResourceType,
		merchantCreatedPayload.Data.MerchantNo,
		crossTenantTargetBody,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		crossTenantChallenge,
		http.StatusForbidden,
	)

	removeAdminTenantHTTPIntegrationRoleBindings(
		t,
		ctx,
		adminPool,
		authFixture.userID,
	)
	revokedReplay := doAdminTenantHTTPIntegrationStateChange(
		t,
		storeReplayClient,
		http.MethodPost,
		storeTarget,
		origin,
		mfa.csrfToken,
		mfa.accessToken,
		storeStepUp.proofToken,
		storeIdempotencyKey,
		storeBody,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		revokedReplay,
		http.StatusForbidden,
	)

	assertAdminTenantHTTPIntegrationWriteState(
		t,
		ctx,
		adminPool,
		authFixture.userID,
		clientIP,
		merchantCreatedPayload.Data.MerchantNo,
		storeCreatedPayload.Data.StoreNo,
		merchantCreated.body,
		storeCreated.body,
	)
	rateLimitKeys = append(
		rateLimitKeys,
		adminTenantHTTPIntegrationStepUpRateLimitKeys(
			t,
			rateLimitKey,
			authFixture.userID,
			sessionID,
			clientIP,
			challengeTokens,
		)...,
	)
	return adminTenantHTTPIntegrationWriteResult{
		rateLimitKeys: rateLimitKeys,
	}
}

func requireAdminTenantHTTPIntegrationMutations(
	t *testing.T,
	ctx context.Context,
	browserClients [3]*http.Client,
	baseURL string,
	origin string,
	adminPool *pgxpool.Pool,
	rateLimitKey []byte,
	clientIP string,
	authFixtures [3]adminAuthHTTPIntegrationFixture,
	currencyCode string,
	merchantNo string,
	storeNo string,
	createMerchantReplayClient *http.Client,
	createStoreReplayClient *http.Client,
	createCSRFToken string,
	createAccessToken string,
	createMerchantProof string,
	createMerchantIdempotencyKey string,
	createMerchantBody string,
	createStoreProof string,
	createStoreIdempotencyKey string,
	createStoreBody string,
	createMerchantResponse []byte,
	createStoreResponse []byte,
) []string {
	t.Helper()

	writers := [3]adminTenantHTTPIntegrationAuthenticatedWriter{}
	rateLimitKeys := make([]string, 0)
	for index := range writers {
		writers[index] = loginAdminTenantHTTPIntegrationWriter(
			t,
			ctx,
			browserClients[index],
			baseURL,
			origin,
			adminPool,
			rateLimitKey,
			clientIP,
			authFixtures[index],
		)
		rateLimitKeys = append(
			rateLimitKeys,
			writers[index].rateLimitKeys...,
		)
	}

	merchantTarget := baseURL + "/api/admin/v1/merchants/" + merchantNo
	updateBodies := [2]string{
		fmt.Sprintf(
			`{"expected_version":1,"name":"Concurrent Merchant Alpha","timezone":"UTC","default_pricing_currency":"%s","default_markup_bps":210,"reason":"Concurrent optimistic update alpha"}`,
			currencyCode,
		),
		fmt.Sprintf(
			`{"expected_version":1,"name":"Concurrent Merchant Beta","timezone":"UTC","default_pricing_currency":"%s","default_markup_bps":220,"reason":"Concurrent optimistic update beta"}`,
			currencyCode,
		),
	}
	updateProofs := [2]string{}
	updateIdempotencyKeys := [2]string{}
	updateReplayClients := [2]*http.Client{}
	for index := range updateProofs {
		stepUp := performAdminTenantHTTPIntegrationStepUp(
			t,
			browserClients[index],
			baseURL,
			origin,
			writers[index].csrfToken,
			writers[index].accessToken,
			writers[index].totp,
			authFixtures[index].totpSecret,
			writers[index].usedTimeSteps,
			adminMerchantUpdateAction,
			adminMerchantStepUpResourceType,
			merchantNo,
			updateBodies[index],
		)
		writers[index].challengeTokens = append(
			writers[index].challengeTokens,
			stepUp.challengeToken,
		)
		updateProofs[index] = stepUp.proofToken
		updateReplayClients[index] =
			cloneAdminTenantHTTPIntegrationClientForTarget(
				t,
				browserClients[index],
				merchantTarget,
			)
		updateIdempotencyKeys[index] = fmt.Sprintf(
			"merchant-update-%d-%s",
			index+1,
			strings.ReplaceAll(authFixtures[index].userID, "-", ""),
		)
	}

	updateResponses :=
		doConcurrentAdminTenantHTTPIntegrationMutations(
			t,
			[2]adminTenantHTTPIntegrationMutationRequest{
				{
					client:         browserClients[0],
					method:         http.MethodPut,
					target:         merchantTarget,
					origin:         origin,
					csrfToken:      writers[0].csrfToken,
					accessToken:    writers[0].accessToken,
					stepUpProof:    updateProofs[0],
					idempotencyKey: updateIdempotencyKeys[0],
					body:           updateBodies[0],
				},
				{
					client:         browserClients[1],
					method:         http.MethodPut,
					target:         merchantTarget,
					origin:         origin,
					csrfToken:      writers[1].csrfToken,
					accessToken:    writers[1].accessToken,
					stepUpProof:    updateProofs[1],
					idempotencyKey: updateIdempotencyKeys[1],
					body:           updateBodies[1],
				},
			},
		)

	successIndex := -1
	conflictIndex := -1
	for index, response := range updateResponses {
		switch response.response.StatusCode {
		case http.StatusOK:
			if successIndex >= 0 {
				t.Fatalf(
					"concurrent Merchant update returned two successes: %d/%d",
					updateResponses[0].response.StatusCode,
					updateResponses[1].response.StatusCode,
				)
			}
			successIndex = index
		case http.StatusConflict:
			if conflictIndex >= 0 ||
				!bytes.Contains(
					response.body,
					[]byte(`"code":"VERSION_CONFLICT"`),
				) {
				t.Fatalf(
					"concurrent Merchant conflict was not VERSION_CONFLICT: %s",
					response.body,
				)
			}
			conflictIndex = index
		default:
			t.Fatalf(
				"concurrent Merchant update statuses=%d/%d bodies=%s / %s",
				updateResponses[0].response.StatusCode,
				updateResponses[1].response.StatusCode,
				updateResponses[0].body,
				updateResponses[1].body,
			)
		}
	}
	if successIndex < 0 || conflictIndex < 0 {
		t.Fatalf(
			"concurrent Merchant update must return exactly 200/409; got %d/%d",
			updateResponses[0].response.StatusCode,
			updateResponses[1].response.StatusCode,
		)
	}
	if updateResponses[successIndex].response.Header.Get(
		"X-W2CPay-Idempotent-Replayed",
	) != "" {
		t.Fatal("winning concurrent Merchant update was marked replayed")
	}
	var updatedMerchantPayload struct {
		Success bool            `json:"success"`
		Data    tenant.Merchant `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		updateResponses[successIndex].body,
		&updatedMerchantPayload,
	)
	if !updatedMerchantPayload.Success ||
		updatedMerchantPayload.Data.MerchantNo != merchantNo ||
		updatedMerchantPayload.Data.Status != "DISABLED" ||
		updatedMerchantPayload.Data.Version != 2 {
		t.Fatalf(
			"unexpected winning Merchant update: %s",
			updateResponses[successIndex].body,
		)
	}

	activationBody :=
		`{"expected_version":2,"reason":"Activate concurrently reviewed Merchant"}`
	activationStepUp := performAdminTenantHTTPIntegrationStepUp(
		t,
		browserClients[0],
		baseURL,
		origin,
		writers[0].csrfToken,
		writers[0].accessToken,
		writers[0].totp,
		authFixtures[0].totpSecret,
		writers[0].usedTimeSteps,
		adminMerchantActivateAction,
		adminMerchantStepUpResourceType,
		merchantNo,
		activationBody,
	)
	writers[0].challengeTokens = append(
		writers[0].challengeTokens,
		activationStepUp.challengeToken,
	)
	merchantActivated := doAdminTenantHTTPIntegrationStateChange(
		t,
		browserClients[0],
		http.MethodPost,
		merchantTarget+"/actions/activate",
		origin,
		writers[0].csrfToken,
		writers[0].accessToken,
		activationStepUp.proofToken,
		"merchant-activate-"+
			strings.ReplaceAll(authFixtures[0].userID, "-", ""),
		activationBody,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		merchantActivated,
		http.StatusOK,
	)
	var activatedMerchantPayload struct {
		Success bool            `json:"success"`
		Data    tenant.Merchant `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		merchantActivated.body,
		&activatedMerchantPayload,
	)
	if !activatedMerchantPayload.Success ||
		activatedMerchantPayload.Data.Status != "ACTIVE" ||
		activatedMerchantPayload.Data.Version != 3 {
		t.Fatalf(
			"unexpected Merchant activation: %s",
			merchantActivated.body,
		)
	}

	storeTarget := merchantTarget + "/stores/" + storeNo
	storeUpdateBody := fmt.Sprintf(
		`{"expected_version":1,"name":"HTTP Updated Store","domain":"updated-%s.example.invalid","default_pricing_currency":"%s","matching_mode":"EXCLUSIVE_ADDRESS","invoice_ttl_seconds":1200,"late_payment_window_seconds":172800,"markup_bps":75,"reason":"Update disabled Store before activation"}`,
		strings.ToLower(strings.TrimPrefix(storeNo, "s_")),
		currencyCode,
	)
	storeUpdateStepUp := performAdminTenantHTTPIntegrationStepUp(
		t,
		browserClients[2],
		baseURL,
		origin,
		writers[2].csrfToken,
		writers[2].accessToken,
		writers[2].totp,
		authFixtures[2].totpSecret,
		writers[2].usedTimeSteps,
		adminStoreUpdateAction,
		adminStoreStepUpResourceType,
		merchantNo+"/"+storeNo,
		storeUpdateBody,
	)
	storeUpdateReplayClient :=
		cloneAdminTenantHTTPIntegrationClientForTarget(
			t,
			browserClients[2],
			storeTarget,
		)
	writers[2].challengeTokens = append(
		writers[2].challengeTokens,
		storeUpdateStepUp.challengeToken,
	)
	storeUpdateKey := "store-update-" +
		strings.ReplaceAll(authFixtures[2].userID, "-", "")
	storeUpdated := doAdminTenantHTTPIntegrationStateChange(
		t,
		browserClients[2],
		http.MethodPut,
		storeTarget,
		origin,
		writers[2].csrfToken,
		writers[2].accessToken,
		storeUpdateStepUp.proofToken,
		storeUpdateKey,
		storeUpdateBody,
	)
	requireAdminAuthHTTPIntegrationStatus(t, storeUpdated, http.StatusOK)
	var updatedStorePayload struct {
		Success bool         `json:"success"`
		Data    tenant.Store `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		storeUpdated.body,
		&updatedStorePayload,
	)
	if !updatedStorePayload.Success ||
		updatedStorePayload.Data.MerchantNo != merchantNo ||
		updatedStorePayload.Data.StoreNo != storeNo ||
		updatedStorePayload.Data.Status != "DISABLED" ||
		updatedStorePayload.Data.Version != 2 {
		t.Fatalf("unexpected Store update: %s", storeUpdated.body)
	}

	storeActivationBody :=
		`{"expected_version":2,"reason":"Activate reviewed Store configuration"}`
	storeActivationStepUp := performAdminTenantHTTPIntegrationStepUp(
		t,
		browserClients[2],
		baseURL,
		origin,
		writers[2].csrfToken,
		writers[2].accessToken,
		writers[2].totp,
		authFixtures[2].totpSecret,
		writers[2].usedTimeSteps,
		adminStoreActivateAction,
		adminStoreStepUpResourceType,
		merchantNo+"/"+storeNo,
		storeActivationBody,
	)
	writers[2].challengeTokens = append(
		writers[2].challengeTokens,
		storeActivationStepUp.challengeToken,
	)
	storeActivated := doAdminTenantHTTPIntegrationStateChange(
		t,
		browserClients[2],
		http.MethodPost,
		storeTarget+"/actions/activate",
		origin,
		writers[2].csrfToken,
		writers[2].accessToken,
		storeActivationStepUp.proofToken,
		"store-activate-"+
			strings.ReplaceAll(authFixtures[2].userID, "-", ""),
		storeActivationBody,
	)
	requireAdminAuthHTTPIntegrationStatus(t, storeActivated, http.StatusOK)
	var activatedStorePayload struct {
		Success bool         `json:"success"`
		Data    tenant.Store `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		storeActivated.body,
		&activatedStorePayload,
	)
	if !activatedStorePayload.Success ||
		activatedStorePayload.Data.Status != "ACTIVE" ||
		activatedStorePayload.Data.Version != 3 {
		t.Fatalf("unexpected Store activation: %s", storeActivated.body)
	}

	updateReplay := doAdminTenantHTTPIntegrationStateChange(
		t,
		updateReplayClients[successIndex],
		http.MethodPut,
		merchantTarget,
		origin,
		writers[successIndex].csrfToken,
		writers[successIndex].accessToken,
		updateProofs[successIndex],
		updateIdempotencyKeys[successIndex],
		updateBodies[successIndex],
	)
	requireAdminAuthHTTPIntegrationStatus(t, updateReplay, http.StatusOK)
	var updateReplayPayload struct {
		Success bool            `json:"success"`
		Data    tenant.Merchant `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		updateReplay.body,
		&updateReplayPayload,
	)
	if updateReplay.response.Header.Get(
		"X-W2CPay-Idempotent-Replayed",
	) != "true" ||
		updateReplayPayload.Data.Status != "DISABLED" ||
		updateReplayPayload.Data.Version != 2 {
		t.Fatalf(
			"Merchant update replay did not return its immutable v2 snapshot: headers=%v body=%s",
			updateReplay.response.Header,
			updateReplay.body,
		)
	}

	storeUpdateReplay := doAdminTenantHTTPIntegrationStateChange(
		t,
		storeUpdateReplayClient,
		http.MethodPut,
		storeTarget,
		origin,
		writers[2].csrfToken,
		writers[2].accessToken,
		storeUpdateStepUp.proofToken,
		storeUpdateKey,
		storeUpdateBody,
	)
	requireAdminAuthHTTPIntegrationStatus(t, storeUpdateReplay, http.StatusOK)
	var storeUpdateReplayPayload struct {
		Success bool         `json:"success"`
		Data    tenant.Store `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		storeUpdateReplay.body,
		&storeUpdateReplayPayload,
	)
	if storeUpdateReplay.response.Header.Get(
		"X-W2CPay-Idempotent-Replayed",
	) != "true" ||
		storeUpdateReplayPayload.Data.Status != "DISABLED" ||
		storeUpdateReplayPayload.Data.Version != 2 {
		t.Fatalf(
			"Store update replay did not return its immutable v2 snapshot: headers=%v body=%s",
			storeUpdateReplay.response.Header,
			storeUpdateReplay.body,
		)
	}

	merchantCreateReplay := doAdminTenantHTTPIntegrationStateChange(
		t,
		createMerchantReplayClient,
		http.MethodPost,
		baseURL+AdminMerchantsPath,
		origin,
		createCSRFToken,
		createAccessToken,
		createMerchantProof,
		createMerchantIdempotencyKey,
		createMerchantBody,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		merchantCreateReplay,
		http.StatusOK,
	)
	var merchantCreateReplayPayload struct {
		Success bool            `json:"success"`
		Data    tenant.Merchant `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		merchantCreateReplay.body,
		&merchantCreateReplayPayload,
	)
	if merchantCreateReplay.response.Header.Get(
		"X-W2CPay-Idempotent-Replayed",
	) != "true" ||
		merchantCreateReplayPayload.Data.Status != "DISABLED" ||
		merchantCreateReplayPayload.Data.Version != 1 {
		t.Fatalf(
			"Merchant create replay drifted after mutation: headers=%v body=%s",
			merchantCreateReplay.response.Header,
			merchantCreateReplay.body,
		)
	}

	storeCreateReplay := doAdminTenantHTTPIntegrationStateChange(
		t,
		createStoreReplayClient,
		http.MethodPost,
		merchantTarget+"/stores",
		origin,
		createCSRFToken,
		createAccessToken,
		createStoreProof,
		createStoreIdempotencyKey,
		createStoreBody,
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		storeCreateReplay,
		http.StatusOK,
	)
	var storeCreateReplayPayload struct {
		Success bool         `json:"success"`
		Data    tenant.Store `json:"data"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		storeCreateReplay.body,
		&storeCreateReplayPayload,
	)
	if storeCreateReplay.response.Header.Get(
		"X-W2CPay-Idempotent-Replayed",
	) != "true" ||
		storeCreateReplayPayload.Data.Status != "DISABLED" ||
		storeCreateReplayPayload.Data.Version != 1 {
		t.Fatalf(
			"Store create replay drifted after mutation: headers=%v body=%s",
			storeCreateReplay.response.Header,
			storeCreateReplay.body,
		)
	}

	assertAdminTenantHTTPIntegrationMutationEvidence(
		t,
		ctx,
		adminPool,
		merchantNo,
		storeNo,
		authFixtures[successIndex].userID,
		[][]byte{
			createMerchantResponse,
			createStoreResponse,
			updateResponses[0].body,
			updateResponses[1].body,
			merchantActivated.body,
			storeUpdated.body,
			storeActivated.body,
			updateReplay.body,
			storeUpdateReplay.body,
			merchantCreateReplay.body,
			storeCreateReplay.body,
		},
	)

	for index := range writers {
		rateLimitKeys = append(
			rateLimitKeys,
			adminTenantHTTPIntegrationStepUpRateLimitKeys(
				t,
				rateLimitKey,
				authFixtures[index].userID,
				writers[index].sessionID,
				clientIP,
				writers[index].challengeTokens,
			)...,
		)
	}
	return rateLimitKeys
}

func cloneAdminTenantHTTPIntegrationClientForTarget(
	t *testing.T,
	source *http.Client,
	target string,
) *http.Client {
	t.Helper()
	if source == nil || source.Jar == nil {
		t.Fatal("tenant replay source client must have a cookie jar")
	}
	targetURL, err := url.Parse(target)
	if err != nil {
		t.Fatalf("parse tenant replay target: %v", err)
	}
	clonedJar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create tenant replay cookie jar: %v", err)
	}
	targetCookies := source.Jar.Cookies(targetURL)
	if len(targetCookies) == 0 {
		t.Fatal("tenant replay source client has no target cookies")
	}
	clonedJar.SetCookies(targetURL, targetCookies)
	return &http.Client{
		Transport: source.Transport,
		Jar:       clonedJar,
		Timeout:   source.Timeout,
	}
}

func loginAdminTenantHTTPIntegrationWriter(
	t *testing.T,
	ctx context.Context,
	browserClient *http.Client,
	baseURL string,
	origin string,
	adminPool *pgxpool.Pool,
	rateLimitKey []byte,
	clientIP string,
	fixture adminAuthHTTPIntegrationFixture,
) adminTenantHTTPIntegrationAuthenticatedWriter {
	t.Helper()

	csrfResponse := doAdminAuthHTTPIntegrationRequest(
		t,
		browserClient,
		http.MethodGet,
		baseURL+AdminAuthCSRFPath,
		origin,
		"",
		"",
		true,
		nil,
	)
	requireAdminAuthHTTPIntegrationStatus(t, csrfResponse, http.StatusOK)
	var csrfPayload struct {
		Token string `json:"token"`
	}
	decodeAdminAuthHTTPIntegrationJSON(t, csrfResponse.body, &csrfPayload)
	if csrfPayload.Token == "" {
		t.Fatal("tenant mutation browser did not receive a CSRF token")
	}

	login := performAdminAuthHTTPIntegrationPasswordLogin(
		t,
		browserClient,
		baseURL,
		origin,
		csrfPayload.Token,
		fixture.username,
		fixture.password,
	)
	rateLimitKeys := adminAuthHTTPIntegrationLoginRateLimitKeys(
		rateLimitKey,
		fixture.username,
		clientIP,
	)
	rateLimitKeys = append(
		rateLimitKeys,
		adminAuthHTTPIntegrationMFARateLimitKeys(
			rateLimitKey,
			login.preauthToken,
			clientIP,
		)...,
	)

	totp, err := auth.NewTOTP(auth.TOTPOptions{Window: 1})
	if err != nil {
		t.Fatalf("construct tenant mutation TOTP: %v", err)
	}
	loginCode, loginTimeStep, err := totp.Code(fixture.totpSecret)
	if err != nil {
		t.Fatalf("generate tenant mutation login TOTP: %v", err)
	}
	mfa := performAdminAuthHTTPIntegrationMFA(
		t,
		browserClient,
		baseURL,
		origin,
		csrfPayload.Token,
		login,
		loginCode,
	)
	browserURL, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parse tenant mutation browser URL: %v", err)
	}
	csrfCookieFound := false
	csrfCookieCount := 0
	for _, cookie := range browserClient.Jar.Cookies(browserURL) {
		if cookie.Name != auth.AdminCSRFCookieName {
			continue
		}
		csrfCookieCount++
		csrfCookieFound = cookie.Value == mfa.csrfToken
	}
	if !csrfCookieFound || csrfCookieCount != 1 {
		t.Fatalf(
			"tenant mutation browser jar CSRF cookies=%d matching=%t; want 1/true",
			csrfCookieCount,
			csrfCookieFound,
		)
	}
	return adminTenantHTTPIntegrationAuthenticatedWriter{
		csrfToken:   mfa.csrfToken,
		accessToken: mfa.accessToken,
		sessionID: adminTenantHTTPIntegrationActiveSessionID(
			t,
			ctx,
			adminPool,
			fixture.userID,
		),
		totp:          totp,
		usedTimeSteps: map[int64]struct{}{loginTimeStep: {}},
		rateLimitKeys: rateLimitKeys,
	}
}

type adminTenantHTTPIntegrationMutationRequest struct {
	client         *http.Client
	method         string
	target         string
	origin         string
	csrfToken      string
	accessToken    string
	stepUpProof    string
	idempotencyKey string
	body           string
}

func doConcurrentAdminTenantHTTPIntegrationMutations(
	t *testing.T,
	requests [2]adminTenantHTTPIntegrationMutationRequest,
) [2]adminAuthHTTPIntegrationResponse {
	t.Helper()
	type result struct {
		index    int
		response adminAuthHTTPIntegrationResponse
		err      error
	}
	start := make(chan struct{})
	results := make(chan result, len(requests))
	for index, request := range requests {
		go func() {
			<-start
			response, err := executeAdminTenantHTTPIntegrationStateChange(
				request.client,
				request.method,
				request.target,
				request.origin,
				request.csrfToken,
				request.accessToken,
				request.stepUpProof,
				request.idempotencyKey,
				request.body,
			)
			results <- result{
				index:    index,
				response: response,
				err:      err,
			}
		}()
	}
	close(start)

	responses := [2]adminAuthHTTPIntegrationResponse{}
	for range requests {
		concurrentResult := <-results
		if concurrentResult.err != nil {
			t.Fatalf(
				"execute concurrent Tenant mutation %d: %v",
				concurrentResult.index+1,
				concurrentResult.err,
			)
		}
		requireAdminAuthHTTPIntegrationNoStoreHeaders(
			t,
			concurrentResult.response.response,
		)
		responses[concurrentResult.index] = concurrentResult.response
	}
	return responses
}

func assertAdminTenantHTTPIntegrationMutationEvidence(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	merchantNo string,
	storeNo string,
	updateActorUserID string,
	responses [][]byte,
) {
	t.Helper()
	var (
		merchantID      string
		storeID         string
		merchantStatus  string
		storeStatus     string
		merchantVersion int64
		storeVersion    int64
	)
	if err := adminPool.QueryRow(ctx, `
		SELECT id::text, status, version
		FROM merchant.merchants
		WHERE merchant_no = $1
	`, merchantNo).Scan(
		&merchantID,
		&merchantStatus,
		&merchantVersion,
	); err != nil {
		t.Fatalf("read mutated Merchant state: %v", err)
	}
	if err := adminPool.QueryRow(ctx, `
		SELECT store.id::text, store.status, store.version
		FROM merchant.stores AS store
		JOIN merchant.merchants AS merchant
		  ON merchant.id = store.merchant_id
		WHERE merchant.merchant_no = $1
		  AND store.store_no = $2
	`, merchantNo, storeNo).Scan(
		&storeID,
		&storeStatus,
		&storeVersion,
	); err != nil {
		t.Fatalf("read mutated Store state: %v", err)
	}
	if merchantStatus != "ACTIVE" ||
		merchantVersion != 3 ||
		storeStatus != "ACTIVE" ||
		storeVersion != 3 {
		t.Fatalf(
			"final Tenant state Merchant=%s/v%d Store=%s/v%d; want ACTIVE/v3 each",
			merchantStatus,
			merchantVersion,
			storeStatus,
			storeVersion,
		)
	}
	for _, response := range responses {
		lowerResponse := bytes.ToLower(response)
		for _, internalID := range []string{merchantID, storeID} {
			if bytes.Contains(
				lowerResponse,
				[]byte(strings.ToLower(internalID)),
			) {
				t.Fatalf(
					"Tenant mutation response leaked internal UUID %s: %s",
					internalID,
					response,
				)
			}
		}
	}

	var (
		merchantUpdateAudit      int
		merchantActivateAudit    int
		storeUpdateAudit         int
		storeActivateAudit       int
		merchantUpdateReceipts   int
		merchantActivateReceipts int
		storeUpdateReceipts      int
		storeActivateReceipts    int
		merchantUpdateSnapshots  int
		exactUpdateEvidence      bool
	)
	if err := adminPool.QueryRow(ctx, `
		SELECT
			count(*) FILTER (
				WHERE action = 'merchant.update_configuration'
				  AND resource_id = $1::uuid
			)::integer,
			count(*) FILTER (
				WHERE action = 'merchant.activate'
				  AND resource_id = $1::uuid
			)::integer,
			count(*) FILTER (
				WHERE action = 'store.update_configuration'
				  AND resource_id = $2::uuid
			)::integer,
			count(*) FILTER (
				WHERE action = 'store.activate'
				  AND resource_id = $2::uuid
			)::integer
		FROM audit.audit_logs
		WHERE resource_id IN ($1::uuid, $2::uuid)
	`, merchantID, storeID).Scan(
		&merchantUpdateAudit,
		&merchantActivateAudit,
		&storeUpdateAudit,
		&storeActivateAudit,
	); err != nil {
		t.Fatalf("count Tenant mutation Audit evidence: %v", err)
	}
	if err := adminPool.QueryRow(ctx, `
		SELECT
			count(*) FILTER (
				WHERE route_scope = $3
			)::integer,
			count(*) FILTER (
				WHERE route_scope = $3 || '/actions/activate'
			)::integer,
			count(*) FILTER (
				WHERE route_scope = $4
			)::integer,
			count(*) FILTER (
				WHERE route_scope = $4 || '/actions/activate'
			)::integer
		FROM infra.admin_command_idempotency
		WHERE resource_id IN ($1::uuid, $2::uuid)
		  AND state = 'COMPLETED'
		  AND response_status = 200
	`, merchantID, storeID,
		"/api/admin/v1/merchants/"+merchantNo,
		"/api/admin/v1/merchants/"+merchantNo+"/stores/"+storeNo,
	).Scan(
		&merchantUpdateReceipts,
		&merchantActivateReceipts,
		&storeUpdateReceipts,
		&storeActivateReceipts,
	); err != nil {
		t.Fatalf("count Tenant mutation receipt evidence: %v", err)
	}
	if err := adminPool.QueryRow(ctx, `
		SELECT
			count(*)::integer,
			COALESCE(bool_and(
				audit_row.user_id = $2::uuid
				AND audit_row.old_data->>'version' = '1'
				AND audit_row.new_data->>'version' = '2'
				AND snapshot.response_payload = audit_row.new_data
			), false)
		FROM audit.audit_logs AS audit_row
		JOIN infra.admin_command_idempotency AS receipt
		  ON receipt.admin_step_up_grant_id =
		     audit_row.admin_step_up_grant_id
		JOIN infra.admin_command_response_snapshots AS snapshot
		  ON snapshot.receipt_id = receipt.id
		WHERE audit_row.action = 'merchant.update_configuration'
		  AND audit_row.resource_id = $1::uuid
	`, merchantID, updateActorUserID).Scan(
		&merchantUpdateSnapshots,
		&exactUpdateEvidence,
	); err != nil {
		t.Fatalf("verify exact Merchant update snapshot evidence: %v", err)
	}
	if merchantUpdateAudit != 1 ||
		merchantActivateAudit != 1 ||
		storeUpdateAudit != 1 ||
		storeActivateAudit != 1 ||
		merchantUpdateReceipts != 1 ||
		merchantActivateReceipts != 1 ||
		storeUpdateReceipts != 1 ||
		storeActivateReceipts != 1 ||
		merchantUpdateSnapshots != 1 ||
		!exactUpdateEvidence {
		t.Fatalf(
			"Tenant mutation evidence Audit=%d/%d/%d/%d receipt=%d/%d/%d/%d update snapshot=%d exact=%t; want all 1/true",
			merchantUpdateAudit,
			merchantActivateAudit,
			storeUpdateAudit,
			storeActivateAudit,
			merchantUpdateReceipts,
			merchantActivateReceipts,
			storeUpdateReceipts,
			storeActivateReceipts,
			merchantUpdateSnapshots,
			exactUpdateEvidence,
		)
	}
}

func performAdminTenantHTTPIntegrationStepUp(
	t *testing.T,
	client *http.Client,
	baseURL string,
	origin string,
	csrfToken string,
	accessToken string,
	totp *auth.TOTP,
	totpSecret []byte,
	usedTimeSteps map[int64]struct{},
	action string,
	resourceType string,
	resourceRef string,
	rawRequestBody string,
) adminTenantHTTPIntegrationStepUp {
	t.Helper()
	challengeResponse := requestAdminTenantHTTPIntegrationStepUpChallenge(
		t,
		client,
		baseURL,
		origin,
		csrfToken,
		accessToken,
		action,
		resourceType,
		resourceRef,
		rawRequestBody,
	)
	if challengeResponse.response.StatusCode != http.StatusCreated {
		t.Fatalf(
			"tenant Step-up challenge status=%d, want %d: %s",
			challengeResponse.response.StatusCode,
			http.StatusCreated,
			challengeResponse.body,
		)
	}
	var challengePayload struct {
		ChallengeToken string `json:"challenge_token"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		challengeResponse.body,
		&challengePayload,
	)
	bindingCookie := requireAdminAuthHTTPIntegrationCookie(
		t,
		challengeResponse.response,
		auth.AdminStepUpBindingCookieName,
	)
	requireAdminAuthHTTPIntegrationCookiePolicy(
		t,
		bindingCookie,
		true,
		false,
	)
	if challengePayload.ChallengeToken == "" {
		t.Fatal("step-up challenge omitted its one-time carrier")
	}

	code, timeStep := adminTenantHTTPIntegrationUnusedTOTPCode(
		t,
		totp,
		totpSecret,
		usedTimeSteps,
	)
	verifyBodyBytes, err := json.Marshal(map[string]string{
		"challenge_token": challengePayload.ChallengeToken,
		"code":            code,
	})
	if err != nil {
		t.Fatalf("encode step-up verification: %v", err)
	}
	verifyResponse := doAdminTenantHTTPIntegrationStateChange(
		t,
		client,
		http.MethodPost,
		baseURL+AdminStepUpVerifyPath,
		origin,
		csrfToken,
		accessToken,
		"",
		"",
		string(verifyBodyBytes),
	)
	requireAdminAuthHTTPIntegrationStatus(
		t,
		verifyResponse,
		http.StatusOK,
	)
	var verifyPayload struct {
		ProofToken string `json:"proof_token"`
	}
	decodeAdminAuthHTTPIntegrationJSON(
		t,
		verifyResponse.body,
		&verifyPayload,
	)
	if !strings.HasPrefix(
		verifyPayload.ProofToken,
		auth.AdminStepUpProofTokenPrefix,
	) {
		t.Fatalf("step-up verification returned invalid proof")
	}
	return adminTenantHTTPIntegrationStepUp{
		challengeToken: challengePayload.ChallengeToken,
		proofToken:     verifyPayload.ProofToken,
		timeStep:       timeStep,
	}
}

func requestAdminTenantHTTPIntegrationStepUpChallenge(
	t *testing.T,
	client *http.Client,
	baseURL string,
	origin string,
	csrfToken string,
	accessToken string,
	action string,
	resourceType string,
	resourceRef string,
	rawRequestBody string,
) adminAuthHTTPIntegrationResponse {
	t.Helper()
	rawBodyHash := sha256.Sum256([]byte(rawRequestBody))
	challengeBody, err := json.Marshal(map[string]string{
		"action":              action,
		"resource_type":       resourceType,
		"resource_ref":        resourceRef,
		"request_body_sha256": fmt.Sprintf("%x", rawBodyHash),
	})
	if err != nil {
		t.Fatalf("encode step-up challenge: %v", err)
	}
	return doAdminTenantHTTPIntegrationStateChange(
		t,
		client,
		http.MethodPost,
		baseURL+AdminStepUpChallengePath,
		origin,
		csrfToken,
		accessToken,
		"",
		"",
		string(challengeBody),
	)
}

func doAdminTenantHTTPIntegrationStateChange(
	t *testing.T,
	client *http.Client,
	method string,
	target string,
	origin string,
	csrfToken string,
	accessToken string,
	stepUpProof string,
	idempotencyKey string,
	body string,
) adminAuthHTTPIntegrationResponse {
	t.Helper()
	result, err := executeAdminTenantHTTPIntegrationStateChange(
		client,
		method,
		target,
		origin,
		csrfToken,
		accessToken,
		stepUpProof,
		idempotencyKey,
		body,
	)
	if err != nil {
		t.Fatalf("execute tenant administrator state change: %v", err)
	}
	requireAdminAuthHTTPIntegrationNoStoreHeaders(t, result.response)
	return result
}

func doConcurrentAdminTenantHTTPIntegrationStateChanges(
	t *testing.T,
	client *http.Client,
	target string,
	origin string,
	csrfToken string,
	accessToken string,
	stepUpProof string,
	idempotencyKey string,
	body string,
) (
	adminAuthHTTPIntegrationResponse,
	adminAuthHTTPIntegrationResponse,
) {
	t.Helper()

	type result struct {
		response adminAuthHTTPIntegrationResponse
		err      error
	}
	start := make(chan struct{})
	results := make(chan result, 2)
	for range 2 {
		go func() {
			<-start
			response, err := executeAdminTenantHTTPIntegrationStateChange(
				client,
				http.MethodPost,
				target,
				origin,
				csrfToken,
				accessToken,
				stepUpProof,
				idempotencyKey,
				body,
			)
			results <- result{response: response, err: err}
		}()
	}
	close(start)

	first := <-results
	second := <-results
	for index, concurrentResult := range []result{first, second} {
		if concurrentResult.err != nil {
			t.Fatalf(
				"execute concurrent tenant administrator state change %d: %v",
				index+1,
				concurrentResult.err,
			)
		}
		requireAdminAuthHTTPIntegrationNoStoreHeaders(
			t,
			concurrentResult.response.response,
		)
	}

	var created adminAuthHTTPIntegrationResponse
	var replay adminAuthHTTPIntegrationResponse
	for _, concurrentResult := range []result{first, second} {
		switch concurrentResult.response.response.StatusCode {
		case http.StatusCreated:
			if created.response != nil {
				t.Fatalf(
					"concurrent tenant create returned more than one 201: first=%d second=%d",
					first.response.response.StatusCode,
					second.response.response.StatusCode,
				)
			}
			created = concurrentResult.response
		case http.StatusOK:
			if replay.response != nil {
				t.Fatalf(
					"concurrent tenant create returned more than one 200: first=%d second=%d",
					first.response.response.StatusCode,
					second.response.response.StatusCode,
				)
			}
			replay = concurrentResult.response
		default:
			t.Fatalf(
				"concurrent tenant create statuses must be exactly 201 and 200: first=%d body=%s second=%d body=%s",
				first.response.response.StatusCode,
				first.response.body,
				second.response.response.StatusCode,
				second.response.body,
			)
		}
	}
	if created.response == nil || replay.response == nil {
		t.Fatalf(
			"concurrent tenant create statuses must be exactly 201 and 200: first=%d body=%s second=%d body=%s",
			first.response.response.StatusCode,
			first.response.body,
			second.response.response.StatusCode,
			second.response.body,
		)
	}
	if created.response.Header.Get("X-W2CPay-Idempotent-Replayed") != "" {
		t.Fatalf(
			"created tenant response unexpectedly marked replayed: headers=%v",
			created.response.Header,
		)
	}
	if replay.response.Header.Get("X-W2CPay-Idempotent-Replayed") != "true" {
		t.Fatalf(
			"replayed tenant response missing replay marker: headers=%v",
			replay.response.Header,
		)
	}
	return created, replay
}

func executeAdminTenantHTTPIntegrationStateChange(
	client *http.Client,
	method string,
	target string,
	origin string,
	csrfToken string,
	accessToken string,
	stepUpProof string,
	idempotencyKey string,
	body string,
) (adminAuthHTTPIntegrationResponse, error) {
	request, err := http.NewRequestWithContext(
		context.Background(),
		method,
		target,
		strings.NewReader(body),
	)
	if err != nil {
		return adminAuthHTTPIntegrationResponse{}, fmt.Errorf(
			"construct request: %w",
			err,
		)
	}
	request.Header.Set("Origin", origin)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", adminAuthHTTPIntegrationUserAgent)
	if csrfToken != "" {
		request.Header.Set(auth.AdminCSRFHeaderName, csrfToken)
	}
	if accessToken != "" {
		request.Header.Set("Authorization", "Bearer "+accessToken)
	}
	if stepUpProof != "" {
		request.Header.Set(tenant.AdminStepUpProofHeaderName, stepUpProof)
	}
	if idempotencyKey != "" {
		request.Header.Set(tenant.AdminIdempotencyHeaderName, idempotencyKey)
	}

	response, err := client.Do(request)
	if err != nil {
		return adminAuthHTTPIntegrationResponse{}, fmt.Errorf(
			"send request: %w",
			err,
		)
	}
	responseBody, readErr := io.ReadAll(
		io.LimitReader(response.Body, 64<<10),
	)
	closeErr := response.Body.Close()
	if readErr != nil {
		return adminAuthHTTPIntegrationResponse{}, fmt.Errorf(
			"read response: %w",
			readErr,
		)
	}
	if closeErr != nil {
		return adminAuthHTTPIntegrationResponse{}, fmt.Errorf(
			"close response: %w",
			closeErr,
		)
	}
	return adminAuthHTTPIntegrationResponse{
		response: response,
		body:     responseBody,
	}, nil
}

func adminTenantHTTPIntegrationUnusedTOTPCode(
	t *testing.T,
	totp *auth.TOTP,
	secret []byte,
	used map[int64]struct{},
) (string, int64) {
	t.Helper()
	deadline := time.Now().Add(auth.DefaultTOTPPeriod + 5*time.Second)
	for {
		now := time.Now()
		for _, offset := range []int{1, 0, -1} {
			code, timeStep, err := totp.CodeAt(
				secret,
				now.Add(time.Duration(offset)*auth.DefaultTOTPPeriod),
			)
			if err != nil {
				t.Fatalf("generate unused step-up TOTP: %v", err)
			}
			if _, exists := used[timeStep]; exists {
				continue
			}
			if offset == -1 {
				nextBoundary := time.Unix(
					(timeStep+2)*int64(auth.DefaultTOTPPeriod/time.Second),
					0,
				)
				if time.Until(nextBoundary) < 3*time.Second {
					break
				}
			}
			used[timeStep] = struct{}{}
			return code, timeStep
		}
		if !time.Now().Before(deadline) {
			t.Fatal("no unused TOTP timestep became available")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func adminTenantHTTPIntegrationActiveSessionID(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	userID string,
) string {
	t.Helper()
	var sessionID string
	if err := adminPool.QueryRow(ctx, `
		SELECT id::text
		FROM auth.auth_sessions
		WHERE user_id = $1::uuid
		  AND status = 'ACTIVE'
		ORDER BY created_at DESC, id DESC
		LIMIT 1
	`, userID).Scan(&sessionID); err != nil {
		t.Fatalf("resolve tenant write Session: %v", err)
	}
	return sessionID
}

func setAdminTenantHTTPIntegrationMerchantAdminScope(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	userID string,
	merchantID string,
) {
	t.Helper()
	transaction, err := adminPool.Begin(ctx)
	if err != nil {
		t.Fatalf("begin Merchant-scoped RBAC replacement: %v", err)
	}
	defer func() { _ = transaction.Rollback(context.Background()) }()
	if _, err := transaction.Exec(
		ctx,
		`DELETE FROM auth.user_role_bindings WHERE user_id = $1::uuid`,
		userID,
	); err != nil {
		t.Fatalf("remove platform RBAC binding: %v", err)
	}
	command, err := transaction.Exec(ctx, `
		INSERT INTO auth.user_role_bindings (
			user_id, role_id, merchant_id, scope
		)
		SELECT $1::uuid, role_row.id, $2::uuid, '{}'::jsonb
		FROM auth.roles AS role_row
		WHERE role_row.code = 'MERCHANT_ADMIN'
		  AND role_row.scope_type = 'MERCHANT'
	`, userID, merchantID)
	if err != nil {
		t.Fatalf("install Merchant-scoped RBAC binding: %v", err)
	}
	if command.RowsAffected() != 1 {
		t.Fatalf(
			"Merchant-scoped RBAC insertion affected %d rows",
			command.RowsAffected(),
		)
	}
	if err := transaction.Commit(ctx); err != nil {
		t.Fatalf("commit Merchant-scoped RBAC replacement: %v", err)
	}
}

func removeAdminTenantHTTPIntegrationRoleBindings(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	userID string,
) {
	t.Helper()
	command, err := adminPool.Exec(
		ctx,
		`DELETE FROM auth.user_role_bindings WHERE user_id = $1::uuid`,
		userID,
	)
	if err != nil {
		t.Fatalf("remove tenant write RBAC bindings: %v", err)
	}
	if command.RowsAffected() != 1 {
		t.Fatalf(
			"tenant write RBAC removal affected %d rows",
			command.RowsAffected(),
		)
	}
}

func assertAdminTenantHTTPIntegrationWriteState(
	t *testing.T,
	ctx context.Context,
	adminPool *pgxpool.Pool,
	userID string,
	clientIP string,
	merchantNo string,
	storeNo string,
	merchantResponse []byte,
	storeResponse []byte,
) {
	t.Helper()
	var (
		merchantID          string
		merchantRows        int
		storeID             string
		storeRows           int
		merchantAuditRows   int
		storeAuditRows      int
		merchantReceiptRows int
		storeReceiptRows    int
	)
	if err := adminPool.QueryRow(ctx, `
		SELECT min(id::text), count(*)::integer
		FROM merchant.merchants
		WHERE merchant_no = $1
	`, merchantNo).Scan(&merchantID, &merchantRows); err != nil {
		t.Fatalf("verify created Merchant rows: %v", err)
	}
	if err := adminPool.QueryRow(ctx, `
		SELECT min(id::text), count(*)::integer
		FROM merchant.stores
		WHERE store_no = $1
	`, storeNo).Scan(&storeID, &storeRows); err != nil {
		t.Fatalf("verify created Store rows: %v", err)
	}
	if merchantRows != 1 || storeRows != 1 {
		t.Fatalf(
			"create-only exact-once rows Merchant=%d Store=%d",
			merchantRows,
			storeRows,
		)
	}
	if bytes.Contains(merchantResponse, []byte(merchantID)) ||
		bytes.Contains(storeResponse, []byte(storeID)) {
		t.Fatal("tenant write response leaked an internal UUID")
	}
	if err := adminPool.QueryRow(ctx, `
		SELECT
			count(*) FILTER (
				WHERE action = 'merchant.create'
			)::integer,
			count(*) FILTER (
				WHERE action = 'store.create'
			)::integer
		FROM audit.audit_logs
		WHERE user_id = $1::uuid
		  AND action IN ('merchant.create', 'store.create')
		  AND mfa_step_up_id IS NOT NULL
		  AND admin_step_up_grant_id IS NOT NULL
		  AND host(ip_address) = $2
	`, userID, clientIP).Scan(
		&merchantAuditRows,
		&storeAuditRows,
	); err != nil {
		t.Fatalf("verify tenant write Audit rows: %v", err)
	}
	if err := adminPool.QueryRow(ctx, `
		SELECT
			count(*) FILTER (
				WHERE resource_type = 'MERCHANT'
			)::integer,
			count(*) FILTER (
				WHERE resource_type = 'STORE'
			)::integer
		FROM infra.admin_command_idempotency
		WHERE actor_user_id = $1::uuid
		  AND state = 'COMPLETED'
		  AND response_status = 201
	`, userID).Scan(
		&merchantReceiptRows,
		&storeReceiptRows,
	); err != nil {
		t.Fatalf("verify tenant write idempotency receipts: %v", err)
	}
	if merchantAuditRows != 1 ||
		storeAuditRows != 1 ||
		merchantReceiptRows != 1 ||
		storeReceiptRows != 1 {
		t.Fatalf(
			"atomic evidence Merchant Audit/receipt=%d/%d Store Audit/receipt=%d/%d; want 1/1 each",
			merchantAuditRows,
			merchantReceiptRows,
			storeAuditRows,
			storeReceiptRows,
		)
	}
}

func adminTenantHTTPIntegrationStepUpRateLimitKeys(
	t *testing.T,
	key []byte,
	userID string,
	sessionID string,
	clientIP string,
	challengeTokens []string,
) []string {
	t.Helper()
	options := auth.DefaultAdminStepUpOptions()
	keys := []string{
		adminAuthHTTPIntegrationRateLimitKey(
			key,
			"step_up_issue_user",
			userID,
			options.IssueUserLimit,
			options.RateLimitWindow,
		),
		adminAuthHTTPIntegrationRateLimitKey(
			key,
			"step_up_issue_session",
			sessionID,
			options.IssueSessionLimit,
			options.RateLimitWindow,
		),
		adminAuthHTTPIntegrationRateLimitKey(
			key,
			"step_up_issue_ip",
			clientIP,
			options.IssueIPLimit,
			options.RateLimitWindow,
		),
		adminAuthHTTPIntegrationRateLimitKey(
			key,
			"step_up_issue_global",
			"admin_step_up",
			options.GlobalLimit,
			options.RateLimitWindow,
		),
		adminAuthHTTPIntegrationRateLimitKey(
			key,
			"step_up_verify_session",
			sessionID,
			options.VerifySessionLimit,
			options.RateLimitWindow,
		),
		adminAuthHTTPIntegrationRateLimitKey(
			key,
			"step_up_verify_ip",
			clientIP,
			options.VerifyIPLimit,
			options.RateLimitWindow,
		),
		adminAuthHTTPIntegrationRateLimitKey(
			key,
			"step_up_verify_global",
			"admin_step_up",
			options.GlobalLimit,
			options.RateLimitWindow,
		),
	}
	for _, challengeToken := range challengeTokens {
		challengeHash, err := auth.HashAdminStepUpChallengeToken(
			challengeToken,
		)
		if err != nil {
			t.Fatalf("hash integration step-up challenge: %v", err)
		}
		keys = append(keys, adminAuthHTTPIntegrationRateLimitKey(
			key,
			"step_up_verify_challenge",
			fmt.Sprintf("%x", challengeHash),
			options.VerifyChallengeLimit,
			options.RateLimitWindow,
		))
	}
	return keys
}
