package merchantauth

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"reflect"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/apikey"
)

func TestAuthenticatorConsumesPostgresNonceBeforeSuccess(t *testing.T) {
	repository := &repositoryStub{
		lookupResult:  validCandidate(),
		consumeResult: validConsumeResult(ConsumeNonceStatusConsumed),
	}
	mac := &macStub{
		realKey:  testRealMACKey,
		dummyKey: testDummyMACKey,
	}
	cache := &cacheStub{}
	authenticator := newValidAuthenticator(repository, mac, cache)
	evidence := validEvidence()

	principal, err := authenticator.Authenticate(
		context.Background(),
		evidence,
		testPermission,
	)
	if err != nil {
		t.Fatal(err)
	}
	if principal.APIKeyID != testAPIKeyID ||
		principal.MerchantID != testMerchantID ||
		principal.StoreID != testStoreID ||
		principal.KeyID != testKeyID ||
		principal.APIKeyVersion != 1 ||
		principal.MerchantVersion != 2 ||
		principal.StoreVersion != 3 ||
		!reflect.DeepEqual(
			principal.Permissions,
			[]string{testPermission},
		) {
		t.Fatalf("unexpected principal: %#v", principal)
	}
	if repository.lookupCalls != 1 ||
		repository.consumeCalls != 1 ||
		mac.realCalls != 1 ||
		mac.dummyCalls != 0 ||
		cache.seenCalls != 1 ||
		cache.rememberCalls != 1 {
		t.Fatalf(
			"calls lookup=%d consume=%d real=%d dummy=%d seen=%d remember=%d",
			repository.lookupCalls,
			repository.consumeCalls,
			mac.realCalls,
			mac.dummyCalls,
			cache.seenCalls,
			cache.rememberCalls,
		)
	}
	if repository.lookupCommand.KeyID != evidence.KeyID ||
		repository.lookupCommand.ClientIP != testClientIP ||
		repository.lookupCommand.RequestTimestamp != testTimestamp {
		t.Fatalf(
			"unexpected lookup command: %#v",
			repository.lookupCommand,
		)
	}
	consume := repository.consumeCommand
	if consume.APIKeyID != testAPIKeyID ||
		consume.MerchantID != testMerchantID ||
		consume.StoreID != testStoreID ||
		consume.APIKeyVersion != 1 ||
		consume.MerchantVersion != 2 ||
		consume.StoreVersion != 3 ||
		consume.KeyID != testKeyID ||
		consume.ClientIP != testClientIP ||
		consume.RequestTimestamp != testTimestamp ||
		consume.RequiredPermission != testPermission ||
		consume.NonceHash != evidence.NonceHash {
		t.Fatalf("unexpected consume command: %#v", consume)
	}
	if cache.apiKeyID != testAPIKeyID ||
		cache.nonceHash != evidence.NonceHash ||
		!cache.expiresAt.Equal(testExpiresAt) {
		t.Fatalf("unexpected cache evidence: %#v", cache)
	}
}

func TestAuthenticatorUnknownAndIneligibleUseOnlyDummyHMAC(t *testing.T) {
	tests := []CredentialCandidate{
		{},
		{Found: true},
	}
	for _, candidate := range tests {
		repository := &repositoryStub{lookupResult: candidate}
		mac := &macStub{
			realKey:  testRealMACKey,
			dummyKey: testDummyMACKey,
		}
		authenticator := newValidAuthenticator(repository, mac, nil)
		_, err := authenticator.Authenticate(
			context.Background(),
			validEvidence(),
			testPermission,
		)
		if !errors.Is(err, ErrAuthenticationFailed) {
			t.Fatalf("candidate=%#v error=%v", candidate, err)
		}
		if mac.realCalls != 0 ||
			mac.dummyCalls != 1 ||
			repository.consumeCalls != 0 {
			t.Fatalf(
				"candidate=%#v real=%d dummy=%d consume=%d",
				candidate,
				mac.realCalls,
				mac.dummyCalls,
				repository.consumeCalls,
			)
		}
	}
}

func TestAuthenticatorNonCanonicalSignatureStillRunsRealHMAC(t *testing.T) {
	repository := &repositoryStub{lookupResult: validCandidate()}
	mac := &macStub{
		realKey:  testRealMACKey,
		dummyKey: testDummyMACKey,
	}
	authenticator := newValidAuthenticator(repository, mac, nil)
	evidence := validEvidence()
	evidence.SignatureCanonical = false
	evidence.Signature = [32]byte{}

	_, err := authenticator.Authenticate(
		context.Background(),
		evidence,
		testPermission,
	)
	if !errors.Is(err, ErrAuthenticationFailed) ||
		mac.realCalls != 1 ||
		mac.dummyCalls != 0 ||
		repository.consumeCalls != 0 {
		t.Fatalf(
			"error=%v real=%d dummy=%d consume=%d",
			err,
			mac.realCalls,
			mac.dummyCalls,
			repository.consumeCalls,
		)
	}
}

func TestAuthenticatorDependencyFailuresAreNeverAuthenticationFailures(
	t *testing.T,
) {
	tests := []struct {
		name       string
		repository *repositoryStub
		mac        *macStub
	}{
		{
			name: "lookup",
			repository: &repositoryStub{
				lookupErr: errTestDependency,
			},
			mac: &macStub{},
		},
		{
			name: "real decrypt",
			repository: &repositoryStub{
				lookupResult: validCandidate(),
			},
			mac: &macStub{realErr: errTestDependency},
		},
		{
			name:       "dummy",
			repository: &repositoryStub{},
			mac:        &macStub{dummyErr: errTestDependency},
		},
		{
			name: "consume",
			repository: &repositoryStub{
				lookupResult: validCandidate(),
				consumeErr:   errTestDependency,
			},
			mac: &macStub{realKey: testRealMACKey},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			authenticator := newValidAuthenticator(
				test.repository,
				test.mac,
				nil,
			)
			_, err := authenticator.Authenticate(
				context.Background(),
				validEvidence(),
				testPermission,
			)
			if !errors.Is(err, ErrAuthDependencyUnavailable) ||
				errors.Is(err, ErrAuthenticationFailed) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestAuthenticatorRedisIsOnlyAReplayDenialCache(t *testing.T) {
	t.Run("hit rejects without PostgreSQL consume", func(t *testing.T) {
		repository := &repositoryStub{lookupResult: validCandidate()}
		cache := &cacheStub{seen: true}
		authenticator := newValidAuthenticator(
			repository,
			&macStub{realKey: testRealMACKey},
			cache,
		)
		_, err := authenticator.Authenticate(
			context.Background(),
			validEvidence(),
			testPermission,
		)
		if !errors.Is(err, ErrAuthenticationFailed) ||
			repository.consumeCalls != 0 {
			t.Fatalf(
				"error=%v consume=%d",
				err,
				repository.consumeCalls,
			)
		}
	})

	t.Run("read and write errors degrade to PostgreSQL", func(t *testing.T) {
		repository := &repositoryStub{
			lookupResult: validCandidate(),
			consumeResult: validConsumeResult(
				ConsumeNonceStatusConsumed,
			),
		}
		cache := &cacheStub{
			seenErr:     errTestDependency,
			rememberErr: errTestDependency,
		}
		authenticator := newValidAuthenticator(
			repository,
			&macStub{realKey: testRealMACKey},
			cache,
		)
		if _, err := authenticator.Authenticate(
			context.Background(),
			validEvidence(),
			testPermission,
		); err != nil {
			t.Fatalf("cache failure escaped: %v", err)
		}
		if repository.consumeCalls != 1 ||
			cache.seenCalls != 1 ||
			cache.rememberCalls != 1 {
			t.Fatalf(
				"consume=%d seen=%d remember=%d",
				repository.consumeCalls,
				cache.seenCalls,
				cache.rememberCalls,
			)
		}
	})
}

func TestAuthenticatorConsumeOutcomes(t *testing.T) {
	tests := []struct {
		status      ConsumeNonceStatus
		expectedErr error
		remember    int
	}{
		{
			status:      ConsumeNonceStatusForbidden,
			expectedErr: ErrPermissionDenied,
			remember:    1,
		},
		{
			status:      ConsumeNonceStatusReplay,
			expectedErr: ErrAuthenticationFailed,
			remember:    1,
		},
		{
			status:      ConsumeNonceStatusIneligible,
			expectedErr: ErrAuthenticationFailed,
			remember:    0,
		},
	}
	for _, test := range tests {
		repository := &repositoryStub{
			lookupResult:  validCandidate(),
			consumeResult: validConsumeResult(test.status),
		}
		cache := &cacheStub{}
		authenticator := newValidAuthenticator(
			repository,
			&macStub{realKey: testRealMACKey},
			cache,
		)
		_, err := authenticator.Authenticate(
			context.Background(),
			validEvidence(),
			testPermission,
		)
		if !errors.Is(err, test.expectedErr) ||
			cache.rememberCalls != test.remember {
			t.Fatalf(
				"status=%s error=%v remember=%d",
				test.status,
				err,
				cache.rememberCalls,
			)
		}
	}
}

func TestAuthenticatorRejectsTamperedEvidenceBeforeDependencies(t *testing.T) {
	tests := []func(*RequestEvidence){
		func(evidence *RequestEvidence) {
			evidence.SigningString[0] ^= 1
		},
		func(evidence *RequestEvidence) {
			evidence.NonceHash[0] ^= 1
		},
		func(evidence *RequestEvidence) {
			evidence.TimestampText = "01785231600"
		},
		func(evidence *RequestEvidence) {
			evidence.ClientIP = netip.Addr{}
		},
	}
	for _, mutate := range tests {
		repository := &repositoryStub{}
		mac := &macStub{}
		authenticator := newValidAuthenticator(repository, mac, nil)
		evidence := validEvidence()
		mutate(&evidence)
		_, err := authenticator.Authenticate(
			context.Background(),
			evidence,
			testPermission,
		)
		if !errors.Is(err, ErrAuthDependencyUnavailable) ||
			repository.lookupCalls != 0 ||
			mac.realCalls != 0 ||
			mac.dummyCalls != 0 {
			t.Fatalf(
				"error=%v lookup=%d real=%d dummy=%d",
				err,
				repository.lookupCalls,
				mac.realCalls,
				mac.dummyCalls,
			)
		}
	}
}

func TestPrincipalAndCandidateSlicesAreDefensiveCopies(t *testing.T) {
	candidate := validCandidate()
	repository := &repositoryStub{
		lookupResult:  candidate,
		consumeResult: validConsumeResult(ConsumeNonceStatusConsumed),
	}
	authenticator := newValidAuthenticator(
		repository,
		&macStub{realKey: testRealMACKey},
		nil,
	)
	principal, err := authenticator.Authenticate(
		context.Background(),
		validEvidence(),
		testPermission,
	)
	if err != nil {
		t.Fatal(err)
	}
	principal.Permissions[0] = "mutated.permission"
	if bytes.Equal(
		[]byte(repository.lookupResult.Permissions[0]),
		[]byte(principal.Permissions[0]),
	) {
		t.Fatal("principal shares repository permission storage")
	}
}

func TestAuthenticatorUsesSecretKeyringWithoutExposingPlaintext(t *testing.T) {
	keyring, err := apikey.NewSecretKeyring(
		map[int32][]byte{1: bytes.Repeat([]byte{0x42}, 32)},
		1,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = keyring.Close() }()
	issued, err := keyring.Issue(apikey.SecretBinding{
		MerchantID: testMerchantID,
		StoreID:    testStoreID,
		APIKeyID:   testAPIKeyID,
		KeyID:      testKeyID,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer issued.Wipe()

	candidate := validCandidate()
	candidate.Envelope = apikey.SecretEnvelope{
		Ciphertext: append(
			[]byte(nil),
			issued.Envelope.Ciphertext...,
		),
		Nonce:           append([]byte(nil), issued.Envelope.Nonce...),
		EnvelopeVersion: issued.Envelope.EnvelopeVersion,
		KeyVersion:      issued.Envelope.KeyVersion,
	}
	repository := &repositoryStub{
		lookupResult:  candidate,
		consumeResult: validConsumeResult(ConsumeNonceStatusConsumed),
	}
	authenticator, err := NewAuthenticator(
		repository,
		keyring,
		nil,
		AuthenticatorOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}
	evidence := validEvidence()
	signature := computeTestMAC(issued.Secret, evidence.SigningString)
	copy(evidence.Signature[:], signature)
	wipeBytes(signature)

	principal, err := authenticator.Authenticate(
		context.Background(),
		evidence,
		testPermission,
	)
	if err != nil || principal.APIKeyID != testAPIKeyID {
		t.Fatalf("principal=%#v error=%v", principal, err)
	}
}
