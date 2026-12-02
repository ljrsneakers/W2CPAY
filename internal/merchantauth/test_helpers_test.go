package merchantauth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/apikey"
)

const (
	testKeyID      = "w2c_pk_live_abcdefghijklmnopqrstuvwxyz234567"
	testAPIKeyID   = "019fa802-1234-7123-8123-1234567890ab"
	testMerchantID = "019fa803-1234-7123-8123-1234567890ab"
	testStoreID    = "019fa804-1234-7123-8123-1234567890ab"
	testPermission = "payment_intent.create"
	testPath       = "/api/v1/auth/probe"
	testTimestamp  = int64(1785231600)
)

var (
	testClientIP    = netip.MustParseAddr("203.0.113.10")
	testCreatedAt   = time.Date(2026, 7, 30, 12, 0, 0, 0, time.UTC)
	testExpiresAt   = testCreatedAt.Add(11 * time.Minute)
	testRealMACKey  = []byte("real-test-hmac-secret-carrier")
	testDummyMACKey = []byte("dummy-test-hmac-secret-carrier")
)

type repositoryStub struct {
	lookupResult   CredentialCandidate
	lookupErr      error
	consumeResult  ConsumeNonceResult
	consumeErr     error
	lookupCalls    int
	consumeCalls   int
	lookupCommand  LookupCommand
	consumeCommand ConsumeNonceCommand
}

func (stub *repositoryStub) LookupCredential(
	_ context.Context,
	command LookupCommand,
) (CredentialCandidate, error) {
	stub.lookupCalls++
	stub.lookupCommand = command
	return cloneCandidate(stub.lookupResult), stub.lookupErr
}

func (stub *repositoryStub) ConsumeNonce(
	_ context.Context,
	command ConsumeNonceCommand,
) (ConsumeNonceResult, error) {
	stub.consumeCalls++
	stub.consumeCommand = command
	return stub.consumeResult, stub.consumeErr
}

type macStub struct {
	realKey     []byte
	dummyKey    []byte
	realErr     error
	dummyErr    error
	realCalls   int
	dummyCalls  int
	lastPayload []byte
}

func (stub *macStub) ComputeHMAC(
	_ apikey.SecretEnvelope,
	_ apikey.SecretBinding,
	payload []byte,
) ([]byte, error) {
	stub.realCalls++
	stub.lastPayload = append([]byte(nil), payload...)
	if stub.realErr != nil {
		return nil, stub.realErr
	}
	return computeTestMAC(stub.realKey, payload), nil
}

func (stub *macStub) ComputeDummyHMAC(payload []byte) ([]byte, error) {
	stub.dummyCalls++
	stub.lastPayload = append([]byte(nil), payload...)
	if stub.dummyErr != nil {
		return nil, stub.dummyErr
	}
	return computeTestMAC(stub.dummyKey, payload), nil
}

type cacheStub struct {
	seen          bool
	seenErr       error
	rememberErr   error
	seenCalls     int
	rememberCalls int
	apiKeyID      string
	nonceHash     [sha256.Size]byte
	expiresAt     time.Time
}

func (stub *cacheStub) Seen(
	_ context.Context,
	apiKeyID string,
	nonceHash [sha256.Size]byte,
) (bool, error) {
	stub.seenCalls++
	stub.apiKeyID = apiKeyID
	stub.nonceHash = nonceHash
	return stub.seen, stub.seenErr
}

func (stub *cacheStub) Remember(
	_ context.Context,
	apiKeyID string,
	nonceHash [sha256.Size]byte,
	expiresAt time.Time,
) error {
	stub.rememberCalls++
	stub.apiKeyID = apiKeyID
	stub.nonceHash = nonceHash
	stub.expiresAt = expiresAt
	return stub.rememberErr
}

type clientIPResolverStub struct {
	address netip.Addr
	err     error
}

func (stub clientIPResolverStub) ResolveMerchantClientIP(
	_ *http.Request,
) (netip.Addr, error) {
	return stub.address, stub.err
}

func validCandidate() CredentialCandidate {
	return CredentialCandidate{
		Found:           true,
		Eligible:        true,
		APIKeyID:        testAPIKeyID,
		MerchantID:      testMerchantID,
		StoreID:         testStoreID,
		APIKeyVersion:   1,
		MerchantVersion: 2,
		StoreVersion:    3,
		KeyID:           testKeyID,
		Permissions:     []string{testPermission},
		Envelope: apikey.SecretEnvelope{
			Ciphertext:      []byte{1, 2, 3},
			Nonce:           []byte("123456789012"),
			EnvelopeVersion: apikey.SecretEnvelopeVersion,
			KeyVersion:      1,
		},
	}
}

func validConsumeResult(status ConsumeNonceStatus) ConsumeNonceResult {
	if status == ConsumeNonceStatusIneligible {
		return ConsumeNonceResult{Status: status}
	}
	return ConsumeNonceResult{
		Status:    status,
		CreatedAt: testCreatedAt,
		ExpiresAt: testExpiresAt,
	}
}

func validEvidence() RequestEvidence {
	bodyHash := sha256.Sum256([]byte("{}"))
	nonceBytes := make([]byte, canonicalNonceBytes)
	for index := range nonceBytes {
		nonceBytes[index] = byte(index)
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	nonceHash := sha256.Sum256([]byte(nonce))
	timestampText := "1785231600"
	signingString := buildSigningString(
		http.MethodPost,
		testPath,
		timestampText,
		nonce,
		bodyHash,
	)
	signatureBytes := computeTestMAC(testRealMACKey, signingString)
	var signature [sha256.Size]byte
	copy(signature[:], signatureBytes)
	wipeBytes(signatureBytes)
	return RequestEvidence{
		KeyID:              testKeyID,
		Method:             http.MethodPost,
		RawRequestTarget:   testPath,
		TimestampText:      timestampText,
		Timestamp:          testTimestamp,
		Nonce:              nonce,
		NonceHash:          nonceHash,
		Signature:          signature,
		SignatureCanonical: true,
		IdempotencyKeyHash: sha256.Sum256([]byte("idempotency-key-0001")),
		BodySHA256:         bodyHash,
		SigningString:      signingString,
		ClientIP:           testClientIP,
	}
}

func newValidAuthenticator(
	repository *repositoryStub,
	mac *macStub,
	cache NonceReplayCache,
) *Authenticator {
	authenticator, err := NewAuthenticator(
		repository,
		mac,
		cache,
		AuthenticatorOptions{},
	)
	if err != nil {
		panic(err)
	}
	return authenticator
}

func computeTestMAC(key, payload []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(payload)
	return mac.Sum(nil)
}

func cloneCandidate(candidate CredentialCandidate) CredentialCandidate {
	candidate.Permissions = append([]string(nil), candidate.Permissions...)
	candidate.Envelope.Ciphertext = append(
		[]byte(nil),
		candidate.Envelope.Ciphertext...,
	)
	candidate.Envelope.Nonce = append(
		[]byte(nil),
		candidate.Envelope.Nonce...,
	)
	return candidate
}

var errTestDependency = errors.New("test dependency failure")
