package webhookendpoint

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"io"
	"regexp"
	"sync"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/webhooksecret"
	"github.com/w2cpay/w2c-crypto-pay/pkg/id"
)

const recoveryAction = "rotate_secret_then_update_consumer"

var publicIDPattern = regexp.MustCompile(`^whep_[0-9A-Za-z]{16,64}$`)

type Options struct {
	GenerateUUID func() (string, error)
	Entropy      io.Reader
	Now          func() time.Time
}

func DefaultOptions() Options {
	return Options{GenerateUUID: id.NewUUIDv7, Entropy: rand.Reader, Now: time.Now}
}

type Service struct {
	repo      Repository
	secrets   SecretManager
	uuid      func() (string, error)
	entropy   io.Reader
	now       func() time.Time
	entropyMu sync.Mutex
}

// Resolve returns an authorization-scoped aggregate projection through the
// repository's reviewed database boundary. It is used before encrypting a
// verification challenge so the AEAD can bind the immutable internal IDs.
func (s *Service) Resolve(ctx context.Context, merchantID, storeID, endpointNo string) (Endpoint, error) {
	if s == nil || s.repo == nil || contextOK(ctx) != nil || merchantID == "" || storeID == "" || !publicIDPattern.MatchString(endpointNo) {
		return Endpoint{}, ErrInvalidRequest
	}
	e, err := s.repo.Resolve(ctx, merchantID, storeID, endpointNo)
	if err != nil {
		return Endpoint{}, normalizeRepo(err)
	}
	if e.MerchantID != merchantID || e.StoreID != storeID || e.EndpointNo != endpointNo {
		return Endpoint{}, ErrUnavailable
	}
	return e, nil
}

func New(repo Repository, secrets SecretManager, o Options) (*Service, error) {
	if repo == nil || secrets == nil || o.GenerateUUID == nil || o.Entropy == nil || o.Now == nil {
		return nil, ErrInvalidConfig
	}
	return &Service{repo: repo, secrets: secrets, uuid: o.GenerateUUID, entropy: o.Entropy, now: o.Now}, nil
}

func (s *Service) Create(ctx context.Context, c CreateCommand) (SecretResult, error) {
	if err := contextOK(ctx); err != nil {
		return SecretResult{}, err
	}
	normalized, err := NormalizeURL(c.URL)
	if err != nil || !validCreate(c) {
		return SecretResult{}, ErrInvalidRequest
	}
	c.URL = normalized
	endpointID, err := s.uuid()
	if err != nil || !canonicalUUID(endpointID) {
		return SecretResult{}, ErrUnavailable
	}
	issuanceID, err := s.uuid()
	if err != nil || !canonicalUUID(issuanceID) || issuanceID == endpointID {
		return SecretResult{}, ErrUnavailable
	}
	secret, record, err := s.issue(endpointID, issuanceID, 1)
	if err != nil {
		return SecretResult{}, err
	}
	defer wipe(secret)
	defer wipeRecord(&record)
	r, err := s.repo.Create(ctx, CreateRepositoryCommand{CreateCommand: c, EndpointID: endpointID, IssuanceID: issuanceID, Secret: record})
	if err != nil {
		return SecretResult{}, normalizeRepo(err)
	}
	return disclose(r, issuanceID, secret, ResultCreated)
}

func (s *Service) RotateSecret(ctx context.Context, c MutationCommand) (SecretResult, error) {
	if err := contextOK(ctx); err != nil {
		return SecretResult{}, err
	}
	if !validMutation(c) || c.GraceSeconds < 60 || c.GraceSeconds > 86400 {
		return SecretResult{}, ErrInvalidRequest
	}
	resolved, err := s.repo.Resolve(ctx, c.MerchantID, c.StoreID, c.EndpointNo)
	if err != nil {
		return SecretResult{}, normalizeRepo(err)
	}
	if resolved.MerchantID != c.MerchantID || resolved.StoreID != c.StoreID || resolved.EndpointNo != c.EndpointNo || !canonicalUUID(resolved.ID) || resolved.Version != c.ExpectedVersion || resolved.SecretVersion < 1 {
		return SecretResult{}, ErrConflict
	}
	issuanceID, err := s.uuid()
	if err != nil || !canonicalUUID(issuanceID) {
		return SecretResult{}, ErrUnavailable
	}
	secret, record, err := s.issue(resolved.ID, issuanceID, resolved.SecretVersion+1)
	if err != nil {
		return SecretResult{}, err
	}
	defer wipe(secret)
	defer wipeRecord(&record)
	r, err := s.repo.RotateSecret(ctx, RotateRepositoryCommand{MutationCommand: c, IssuanceID: issuanceID, Secret: record})
	if err != nil {
		return SecretResult{}, normalizeRepo(err)
	}
	return disclose(r, issuanceID, secret, ResultRotated)
}

func (s *Service) Activate(ctx context.Context, c ActivateCommand) (Endpoint, error) {
	if err := contextOK(ctx); err != nil {
		return Endpoint{}, err
	}
	now := s.now().UTC()
	if !validMutation(c.MutationCommand) || c.GraceSeconds != 0 || c.VerificationID == "" || c.VerificationEndpointNo != c.EndpointNo || zeroHash(c.VerificationProofHash) || zeroHash(c.VerifiedURLHash) || c.VerifiedEndpointVersion != c.ExpectedVersion || c.VerifiedAt.IsZero() || c.VerifiedAt.After(now) || now.Sub(c.VerifiedAt) > 10*time.Minute || !c.VerificationExpiresAt.After(now) || c.VerificationExpiresAt.Sub(c.VerifiedAt) > 10*time.Minute {
		return Endpoint{}, ErrInvalidRequest
	}
	r, err := s.repo.Activate(ctx, c)
	if err != nil {
		return Endpoint{}, normalizeRepo(err)
	}
	if r.Outcome != ResultActivated && r.Outcome != ResultReplayed {
		return Endpoint{}, ErrUnavailable
	}
	return r.Endpoint, nil
}
func (s *Service) Disable(ctx context.Context, c MutationCommand) (Endpoint, error) {
	if err := contextOK(ctx); err != nil {
		return Endpoint{}, err
	}
	if !validMutation(c) || c.GraceSeconds != 0 {
		return Endpoint{}, ErrInvalidRequest
	}
	r, err := s.repo.Disable(ctx, c)
	if err != nil {
		return Endpoint{}, normalizeRepo(err)
	}
	if r.Outcome != ResultDisabled && r.Outcome != ResultReplayed {
		return Endpoint{}, ErrUnavailable
	}
	return r.Endpoint, nil
}

func (s *Service) issue(endpointID, issuanceID string, version int32) ([]byte, SecretRecord, error) {
	secret := make([]byte, webhooksecret.SecretLen)
	s.entropyMu.Lock()
	_, err := io.ReadFull(s.entropy, secret)
	s.entropyMu.Unlock()
	if err != nil {
		wipe(secret)
		return nil, SecretRecord{}, ErrUnavailable
	}
	env, err := s.secrets.Encrypt(secret, webhooksecret.Binding{EndpointID: endpointID, SecretVersion: version})
	if err != nil {
		wipe(secret)
		return nil, SecretRecord{}, ErrUnavailable
	}
	return secret, SecretRecord{EndpointID: endpointID, IssuanceID: issuanceID, SecretVersion: version, Envelope: env}, nil
}
func disclose(r RepositoryResult, issuance string, secret []byte, success string) (SecretResult, error) {
	if r.Outcome == ResultReplayed || r.Replayed {
		return SecretResult{Endpoint: r.Endpoint, Replayed: true, RecoveryAction: recoveryAction}, nil
	}
	if r.Outcome != success || r.IssuanceID != issuance {
		return SecretResult{}, ErrUnavailable
	}
	out := append([]byte(nil), secret...)
	return SecretResult{Endpoint: r.Endpoint, Secret: out, SecretDisclosed: true}, nil
}
func validCreate(c CreateCommand) bool {
	return validSecurity(c.Security) && c.MerchantID != "" && c.StoreID != "" && publicIDPattern.MatchString(c.EndpointNo) && len(c.Description) <= 256 && c.Reason != "" && len(c.Reason) <= 500
}
func validMutation(c MutationCommand) bool {
	return validSecurity(c.Security) && c.MerchantID != "" && c.StoreID != "" && publicIDPattern.MatchString(c.EndpointNo) && c.ExpectedVersion > 0 && c.Reason != "" && len(c.Reason) <= 500
}
func validSecurity(s SecurityContext) bool {
	return s.ActorID != "" && s.SessionID != "" && s.RequestID != "" && !zeroHash(s.StepUpProofHash) && !zeroHash(s.StepUpBindingHash) && !zeroHash(s.RawBodyHash) && !zeroHash(s.IdempotencyKeyHash) && s.ClientIP.IsValid() && s.UserAgent != ""
}
func zeroHash(h [sha256.Size]byte) bool {
	var z [sha256.Size]byte
	return subtle.ConstantTimeCompare(h[:], z[:]) == 1
}
func canonicalUUID(v string) bool {
	if len(v) != 36 || v[8] != '-' || v[13] != '-' || v[18] != '-' || v[23] != '-' {
		return false
	}
	for i, c := range []byte(v) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
func contextOK(ctx context.Context) error {
	if ctx == nil {
		return ErrInvalidRequest
	}
	return ctx.Err()
}
func normalizeRepo(err error) error {
	if err == nil {
		return nil
	}
	if err == ErrConflict {
		return err
	}
	return ErrUnavailable
}
func wipe(v []byte) {
	for i := range v {
		v[i] = 0
	}
}
func wipeRecord(r *SecretRecord) {
	if r == nil {
		return
	}
	wipe(r.Envelope.Ciphertext)
	wipe(r.Envelope.Nonce)
	r.Envelope.Ciphertext = nil
	r.Envelope.Nonce = nil
}
