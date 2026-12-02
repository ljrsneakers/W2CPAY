package tenant

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/apikey"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/pkg/id"
)

const (
	permissionAPIKeyCreate = "api_key.create"
	permissionAPIKeyRevoke = "api_key.revoke"

	adminAPIKeyPermission            = "payment_intent.create"
	adminAPIKeyFulfillmentPermission = "fulfillment.ack"
	adminAPIKeyIDPrefix              = "w2c_pk_live_"
	adminAPIKeyIDRandomSize          = 20
	adminAPIKeyIDEncodedSize         = 32
	maxAdminAPIKeyAllowedIPs         = 64
	adminAPIKeyRecoveryAction        = "create_new_key_then_revoke_old"
	adminAPIKeyCiphertextSizeV1      = len(apikey.SecretPrefix) + 43 + 16
)

var (
	ErrInvalidAdminAPIKeyWriteServiceConfig = errors.New(
		"invalid administrator API key write service configuration",
	)
	ErrInvalidAdminAPIKeyWriteRepositoryConfig = errors.New(
		"invalid administrator API key write repository configuration",
	)
	ErrInvalidAdminAPIKeyWriteCommand = errors.New(
		"invalid administrator API key write command",
	)
	ErrAdminAPIKeyParentInactive = fmt.Errorf(
		"%w: API key parent is inactive",
		ErrAdminWriteConflict,
	)
	ErrAdminAPIKeyMaterialConflict = fmt.Errorf(
		"%w: API key material conflicts with persisted issuance",
		ErrAdminWriteConflict,
	)
)

// AdminAPIKeyParent is an authorization-scoped resolution of public parent
// references. UUIDs are required for the encryption AAD, but the final
// database wrapper must resolve and compare the public references again.
type AdminAPIKeyParent struct {
	MerchantID     string
	StoreID        string
	MerchantNo     string
	StoreNo        string
	MerchantStatus string
	StoreStatus    string
}

// CreateAdminAPIKeyCommand contains only administrator input and hashed
// security carriers. Secret generation happens inside AdminAPIKeyWriteService.
type CreateAdminAPIKeyCommand struct {
	UserID             string
	SessionID          string
	StepUpProofHash    [sha256.Size]byte
	StepUpBindingHash  [sha256.Size]byte
	RawBodyHash        [sha256.Size]byte
	IdempotencyKeyHash [sha256.Size]byte
	MerchantNo         string
	StoreNo            string
	Permissions        []string
	AllowedIPs         []string
	ExpiresAt          *time.Time
	Reason             string
	ClientIP           netip.Addr
	UserAgent          string
	RequestID          string
}

// CreateAdminAPIKeyRepositoryCommand is the complete encrypted database
// command. SecretCiphertext is recoverable only with the external KEK;
// plaintext is never part of this boundary.
type CreateAdminAPIKeyRepositoryCommand struct {
	CreateAdminAPIKeyCommand
	MerchantID        string
	StoreID           string
	APIKeyID          string
	IssuanceID        string
	KeyID             string
	SecretCiphertext  []byte
	SecretNonce       []byte
	EnvelopeVersion   int32
	SecretKeyVersion  int32
	SecretHash        []byte
	SecretFingerprint string
}

// RevokeAdminAPIKeyCommand performs an idempotent, version-CAS revocation.
type RevokeAdminAPIKeyCommand struct {
	UserID             string
	SessionID          string
	StepUpProofHash    [sha256.Size]byte
	StepUpBindingHash  [sha256.Size]byte
	RawBodyHash        [sha256.Size]byte
	IdempotencyKeyHash [sha256.Size]byte
	MerchantNo         string
	StoreNo            string
	KeyID              string
	ExpectedVersion    int64
	Reason             string
	ClientIP           netip.Addr
	UserAgent          string
	RequestID          string
}

type CreateAdminAPIKeyRepositoryResult struct {
	Status     string
	APIKey     APIKeyMetadata
	IssuanceID string
	Replayed   bool
}

type RevokeAdminAPIKeyResult struct {
	APIKey   APIKeyMetadata
	Replayed bool
}

// CreateAdminAPIKeyResult owns a one-time plaintext Secret only when
// SecretDisclosed is true. Callers must call Wipe immediately after writing
// the first response.
type CreateAdminAPIKeyResult struct {
	APIKey          APIKeyMetadata
	Secret          []byte
	SecretDisclosed bool
	RecoveryAction  string
	Replayed        bool
}

func (result *CreateAdminAPIKeyResult) Wipe() {
	if result == nil {
		return
	}
	wipeAdminWriteBytes(result.Secret)
	result.Secret = nil
}

type AdminAPIKeyWriteRepository interface {
	ResolveAPIKeyParent(
		context.Context,
		AuthorizationScope,
		string,
		string,
	) (AdminAPIKeyParent, error)
	CreateAPIKey(
		context.Context,
		CreateAdminAPIKeyRepositoryCommand,
	) (CreateAdminAPIKeyRepositoryResult, error)
	RevokeAPIKey(
		context.Context,
		RevokeAdminAPIKeyCommand,
	) (RevokeAdminAPIKeyResult, error)
}

type AdminAPIKeySecretIssuer interface {
	Issue(apikey.SecretBinding) (apikey.IssuedSecret, error)
}

type AdminAPIKeyWriteServiceOptions struct {
	GenerateUUID func() (string, error)
	KeyIDEntropy io.Reader
	Now          func() time.Time
}

func DefaultAdminAPIKeyWriteServiceOptions() AdminAPIKeyWriteServiceOptions {
	return AdminAPIKeyWriteServiceOptions{
		GenerateUUID: id.NewUUIDv7,
		KeyIDEntropy: rand.Reader,
		Now:          time.Now,
	}
}

// AdminAPIKeyWriteService owns ID and encrypted Secret issuance. It does not
// own or close the process-level SecretKeyring.
type AdminAPIKeyWriteService struct {
	repository   AdminAPIKeyWriteRepository
	secrets      AdminAPIKeySecretIssuer
	generateUUID func() (string, error)
	keyIDEntropy io.Reader
	now          func() time.Time
	entropyMu    sync.Mutex
}

func NewAdminAPIKeyWriteService(
	repository AdminAPIKeyWriteRepository,
	secrets AdminAPIKeySecretIssuer,
	options AdminAPIKeyWriteServiceOptions,
) (*AdminAPIKeyWriteService, error) {
	if isNilDependency(repository) ||
		isNilDependency(secrets) ||
		isNilDependency(options.GenerateUUID) ||
		isNilDependency(options.KeyIDEntropy) ||
		isNilDependency(options.Now) {
		return nil, ErrInvalidAdminAPIKeyWriteServiceConfig
	}
	return &AdminAPIKeyWriteService{
		repository:   repository,
		secrets:      secrets,
		generateUUID: options.GenerateUUID,
		keyIDEntropy: options.KeyIDEntropy,
		now:          options.Now,
	}, nil
}

func (service *AdminAPIKeyWriteService) CreateAPIKey(
	ctx context.Context,
	authorization *auth.Authorization,
	command CreateAdminAPIKeyCommand,
) (CreateAdminAPIKeyResult, error) {
	if !usableAdminAPIKeyWriteService(service) {
		return CreateAdminAPIKeyResult{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return CreateAdminAPIKeyResult{}, err
	}
	scope, err := permissionScope(authorization, permissionAPIKeyCreate)
	if err != nil {
		return CreateAdminAPIKeyResult{}, err
	}
	command.ClientIP = command.ClientIP.Unmap()
	command.Permissions, err = normalizeAdminAPIKeyPermissions(command.Permissions)
	if err != nil {
		return CreateAdminAPIKeyResult{}, ErrInvalidRequest
	}
	now := service.now().UTC()
	if !validCreateAdminAPIKeyCommand(command, now) {
		return CreateAdminAPIKeyResult{}, ErrInvalidRequest
	}
	command.Permissions = append([]string(nil), command.Permissions...)
	command.AllowedIPs, err = normalizeAdminAPIKeyAllowedIPs(command.AllowedIPs)
	if err != nil {
		return CreateAdminAPIKeyResult{}, ErrInvalidRequest
	}
	command.ExpiresAt = cloneAdminAPIKeyTime(command.ExpiresAt)

	parent, err := service.repository.ResolveAPIKeyParent(
		ctx,
		scope,
		command.MerchantNo,
		command.StoreNo,
	)
	if err != nil {
		return CreateAdminAPIKeyResult{},
			normalizeAdminAPIKeyWriteRepositoryError(ctx, err)
	}
	if !validAdminAPIKeyParent(parent) ||
		parent.MerchantNo != command.MerchantNo ||
		parent.StoreNo != command.StoreNo {
		return CreateAdminAPIKeyResult{}, ErrUnavailable
	}
	if parent.MerchantStatus != "ACTIVE" || parent.StoreStatus != "ACTIVE" {
		return CreateAdminAPIKeyResult{}, ErrAdminAPIKeyParentInactive
	}

	apiKeyID, err := service.generateUUID()
	if err != nil || !validAdminAPIKeyUUIDv7(apiKeyID) {
		return CreateAdminAPIKeyResult{}, ErrUnavailable
	}
	issuanceID, err := service.generateUUID()
	if err != nil || !validAdminAPIKeyUUIDv7(issuanceID) ||
		issuanceID == apiKeyID {
		return CreateAdminAPIKeyResult{}, ErrUnavailable
	}
	keyID, err := service.generateKeyID()
	if err != nil {
		return CreateAdminAPIKeyResult{}, ErrUnavailable
	}

	issued, err := service.secrets.Issue(apikey.SecretBinding{
		MerchantID: parent.MerchantID,
		StoreID:    parent.StoreID,
		APIKeyID:   apiKeyID,
		KeyID:      keyID,
	})
	if err != nil {
		return CreateAdminAPIKeyResult{}, ErrUnavailable
	}
	defer issued.Wipe()
	if !validIssuedAdminAPIKeySecret(issued) {
		return CreateAdminAPIKeyResult{}, ErrUnavailable
	}

	repositoryCommand := CreateAdminAPIKeyRepositoryCommand{
		CreateAdminAPIKeyCommand: command,
		MerchantID:               parent.MerchantID,
		StoreID:                  parent.StoreID,
		APIKeyID:                 apiKeyID,
		IssuanceID:               issuanceID,
		KeyID:                    keyID,
		SecretCiphertext:         append([]byte(nil), issued.Envelope.Ciphertext...),
		SecretNonce:              append([]byte(nil), issued.Envelope.Nonce...),
		EnvelopeVersion:          issued.Envelope.EnvelopeVersion,
		SecretKeyVersion:         issued.Envelope.KeyVersion,
		SecretHash:               append([]byte(nil), issued.SecretHash...),
		SecretFingerprint:        issued.SecretFingerprint,
	}
	defer wipeCreateAdminAPIKeyRepositoryCommand(&repositoryCommand)
	if !validCreateAdminAPIKeyRepositoryCommand(repositoryCommand) {
		return CreateAdminAPIKeyResult{}, ErrUnavailable
	}

	repositoryResult, err := service.repository.CreateAPIKey(
		ctx,
		repositoryCommand,
	)
	if err != nil {
		return CreateAdminAPIKeyResult{},
			normalizeAdminAPIKeyWriteRepositoryError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return CreateAdminAPIKeyResult{}, err
	}
	if !validCreatedAdminAPIKeyResult(
		repositoryResult,
		command,
		keyID,
		issued.SecretFingerprint,
	) {
		return CreateAdminAPIKeyResult{}, ErrUnavailable
	}

	if repositoryResult.Status == "REPLAYED" {
		return CreateAdminAPIKeyResult{
			APIKey:          cloneAPIKey(repositoryResult.APIKey),
			SecretDisclosed: false,
			RecoveryAction:  adminAPIKeyRecoveryAction,
			Replayed:        true,
		}, nil
	}
	if repositoryResult.Status != "CREATED" ||
		repositoryResult.Replayed ||
		repositoryResult.IssuanceID != issuanceID {
		return CreateAdminAPIKeyResult{}, ErrUnavailable
	}

	secret := issued.Secret
	issued.Secret = nil
	return CreateAdminAPIKeyResult{
		APIKey:          cloneAPIKey(repositoryResult.APIKey),
		Secret:          secret,
		SecretDisclosed: true,
		Replayed:        false,
	}, nil
}

func (service *AdminAPIKeyWriteService) RevokeAPIKey(
	ctx context.Context,
	authorization *auth.Authorization,
	command RevokeAdminAPIKeyCommand,
) (RevokeAdminAPIKeyResult, error) {
	if !usableAdminAPIKeyWriteService(service) {
		return RevokeAdminAPIKeyResult{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return RevokeAdminAPIKeyResult{}, err
	}
	scope, err := permissionScope(authorization, permissionAPIKeyRevoke)
	if err != nil {
		return RevokeAdminAPIKeyResult{}, err
	}
	command.ClientIP = command.ClientIP.Unmap()
	if !validRevokeAdminAPIKeyCommand(command) {
		return RevokeAdminAPIKeyResult{}, ErrInvalidRequest
	}
	parent, err := service.repository.ResolveAPIKeyParent(
		ctx,
		scope,
		command.MerchantNo,
		command.StoreNo,
	)
	if err != nil {
		return RevokeAdminAPIKeyResult{},
			normalizeAdminAPIKeyWriteRepositoryError(ctx, err)
	}
	if !validAdminAPIKeyParent(parent) ||
		parent.MerchantNo != command.MerchantNo ||
		parent.StoreNo != command.StoreNo {
		return RevokeAdminAPIKeyResult{}, ErrUnavailable
	}

	result, err := service.repository.RevokeAPIKey(ctx, command)
	if err != nil {
		return RevokeAdminAPIKeyResult{},
			normalizeAdminAPIKeyWriteRepositoryError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return RevokeAdminAPIKeyResult{}, err
	}
	if !validAPIKeyMetadata(result.APIKey) ||
		result.APIKey.MerchantNo != command.MerchantNo ||
		result.APIKey.StoreNo != command.StoreNo ||
		result.APIKey.KeyID != command.KeyID ||
		result.APIKey.Status != "REVOKED" ||
		result.APIKey.Version != command.ExpectedVersion+1 {
		return RevokeAdminAPIKeyResult{}, ErrUnavailable
	}
	return RevokeAdminAPIKeyResult{
		APIKey:   cloneAPIKey(result.APIKey),
		Replayed: result.Replayed,
	}, nil
}

func (service *AdminAPIKeyWriteService) generateKeyID() (string, error) {
	var randomMaterial [adminAPIKeyIDRandomSize]byte
	defer wipeAdminWriteBytes(randomMaterial[:])
	service.entropyMu.Lock()
	_, err := io.ReadFull(service.keyIDEntropy, randomMaterial[:])
	service.entropyMu.Unlock()
	if err != nil {
		return "", ErrUnavailable
	}
	var encoded [adminAPIKeyIDEncodedSize]byte
	base32.StdEncoding.WithPadding(base32.NoPadding).Encode(
		encoded[:],
		randomMaterial[:],
	)
	for index, character := range encoded {
		if character >= 'A' && character <= 'Z' {
			encoded[index] = character + ('a' - 'A')
		}
	}
	keyID := adminAPIKeyIDPrefix + string(encoded[:])
	wipeAdminWriteBytes(encoded[:])
	if !validateKeyID(keyID) {
		return "", ErrUnavailable
	}
	return keyID, nil
}

func usableAdminAPIKeyWriteService(service *AdminAPIKeyWriteService) bool {
	return service != nil &&
		!isNilDependency(service.repository) &&
		!isNilDependency(service.secrets) &&
		!isNilDependency(service.generateUUID) &&
		!isNilDependency(service.keyIDEntropy) &&
		!isNilDependency(service.now)
}

func validCreateAdminAPIKeyCommand(
	command CreateAdminAPIKeyCommand,
	now time.Time,
) bool {
	if !validCreateAdminAPIKeyCommandShape(command) || now.IsZero() {
		return false
	}
	return command.ExpiresAt == nil || command.ExpiresAt.After(now)
}

func validCreateAdminAPIKeyCommandShape(
	command CreateAdminAPIKeyCommand,
) bool {
	if !validAdminWriteSecurityContext(
		command.UserID,
		command.SessionID,
		command.StepUpProofHash,
		command.StepUpBindingHash,
		command.RawBodyHash,
		command.IdempotencyKeyHash,
		command.ClientIP,
		command.UserAgent,
		command.RequestID,
	) ||
		!validateMerchantNo(command.MerchantNo) ||
		!validateStoreNo(command.StoreNo) ||
		!validNormalizedAdminAPIKeyPermissions(command.Permissions) ||
		len(command.AllowedIPs) > maxAdminAPIKeyAllowedIPs ||
		!validAdminWriteReason(command.Reason) {
		return false
	}
	if _, err := normalizeAdminAPIKeyAllowedIPs(command.AllowedIPs); err != nil {
		return false
	}
	if command.ExpiresAt != nil {
		expiresAt := command.ExpiresAt
		if !validCanonicalAdminAPIKeyExpiry(*expiresAt) {
			return false
		}
	}
	return true
}

func normalizeAdminAPIKeyPermissions(values []string) ([]string, error) {
	if len(values) == 0 || len(values) > 16 {
		return nil, ErrInvalidRequest
	}
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value != adminAPIKeyPermission && value != adminAPIKeyFulfillmentPermission {
			return nil, ErrInvalidRequest
		}
		seen[value] = struct{}{}
	}
	normalized := make([]string, 0, len(seen))
	for value := range seen {
		normalized = append(normalized, value)
	}
	sort.Strings(normalized)
	return normalized, nil
}

func validNormalizedAdminAPIKeyPermissions(values []string) bool {
	normalized, err := normalizeAdminAPIKeyPermissions(values)
	return err == nil && len(normalized) == len(values) && strings.Join(normalized, "\x00") == strings.Join(values, "\x00")
}

func validCreateAdminAPIKeyRepositoryCommand(
	command CreateAdminAPIKeyRepositoryCommand,
) bool {
	return validCreateAdminAPIKeyCommandShape(
		command.CreateAdminAPIKeyCommand,
	) &&
		validNormalizedAdminAPIKeyAllowedIPs(command.AllowedIPs) &&
		validAdminAPIKeyUUIDv7(command.MerchantID) &&
		validAdminAPIKeyUUIDv7(command.StoreID) &&
		validAdminAPIKeyUUIDv7(command.APIKeyID) &&
		validAdminAPIKeyUUIDv7(command.IssuanceID) &&
		command.APIKeyID != command.IssuanceID &&
		validateKeyID(command.KeyID) &&
		len(command.SecretCiphertext) == adminAPIKeyCiphertextSizeV1 &&
		len(command.SecretNonce) == apikey.SecretNonceSize &&
		command.EnvelopeVersion == apikey.SecretEnvelopeVersion &&
		command.SecretKeyVersion >= 1 &&
		len(command.SecretHash) == sha256.Size &&
		validFingerprint(command.SecretFingerprint)
}

func validRevokeAdminAPIKeyCommand(command RevokeAdminAPIKeyCommand) bool {
	return validAdminWriteSecurityContext(
		command.UserID,
		command.SessionID,
		command.StepUpProofHash,
		command.StepUpBindingHash,
		command.RawBodyHash,
		command.IdempotencyKeyHash,
		command.ClientIP,
		command.UserAgent,
		command.RequestID,
	) &&
		validateMerchantNo(command.MerchantNo) &&
		validateStoreNo(command.StoreNo) &&
		validateKeyID(command.KeyID) &&
		validAdminWriteExpectedVersion(command.ExpectedVersion) &&
		validAdminWriteReason(command.Reason)
}

func validAdminAPIKeyParent(parent AdminAPIKeyParent) bool {
	return validAdminAPIKeyUUIDv7(parent.MerchantID) &&
		validAdminAPIKeyUUIDv7(parent.StoreID) &&
		validateMerchantNo(parent.MerchantNo) &&
		validateStoreNo(parent.StoreNo) &&
		validStatus(parent.MerchantStatus, "ACTIVE", "SUSPENDED", "DISABLED") &&
		validStatus(parent.StoreStatus, "ACTIVE", "SUSPENDED", "DISABLED")
}

func validCreatedAdminAPIKeyResult(
	result CreateAdminAPIKeyRepositoryResult,
	command CreateAdminAPIKeyCommand,
	attemptKeyID string,
	attemptFingerprint string,
) bool {
	if (result.Status != "CREATED" && result.Status != "REPLAYED") ||
		(result.Status == "CREATED" && result.Replayed) ||
		(result.Status == "REPLAYED" && !result.Replayed) ||
		!validAPIKeyMetadata(result.APIKey) ||
		result.APIKey.MerchantNo != command.MerchantNo ||
		result.APIKey.StoreNo != command.StoreNo ||
		result.APIKey.Status != "ACTIVE" ||
		result.APIKey.Version != 1 ||
		!equalAdminAPIKeyStringSlices(
			result.APIKey.Permissions,
			command.Permissions,
		) ||
		!equalAdminAPIKeyStringSlices(
			result.APIKey.AllowedIPs,
			command.AllowedIPs,
		) ||
		!equalAdminAPIKeyTimes(result.APIKey.ExpiresAt, command.ExpiresAt) {
		return false
	}
	if result.Status == "CREATED" {
		return validAdminAPIKeyUUIDv7(result.IssuanceID) &&
			result.APIKey.KeyID == attemptKeyID &&
			result.APIKey.SecretFingerprint == attemptFingerprint
	}
	return result.IssuanceID == "" ||
		validAdminAPIKeyUUIDv7(result.IssuanceID)
}

func equalAdminAPIKeyStringSlices(first, second []string) bool {
	if len(first) != len(second) {
		return false
	}
	for index := range first {
		if first[index] != second[index] {
			return false
		}
	}
	return true
}

func equalAdminAPIKeyTimes(first, second *time.Time) bool {
	if first == nil || second == nil {
		return first == nil && second == nil
	}
	return first.Equal(*second)
}

func normalizeAdminAPIKeyAllowedIPs(values []string) ([]string, error) {
	if len(values) > maxAdminAPIKeyAllowedIPs {
		return nil, ErrInvalidRequest
	}
	normalized := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value == "" || strings.TrimSpace(value) != value {
			return nil, ErrInvalidRequest
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil ||
			prefix.Addr().Is4In6() ||
			isIPv4CompatibleIPv6Prefix(prefix) ||
			prefix.Addr().Zone() != "" {
			return nil, ErrInvalidRequest
		}
		canonical := prefix.Masked().String()
		if _, exists := seen[canonical]; exists {
			return nil, ErrInvalidRequest
		}
		seen[canonical] = struct{}{}
		normalized = append(normalized, canonical)
	}
	sort.Strings(normalized)
	return normalized, nil
}

// isIPv4CompatibleIPv6Prefix rejects prefixes whose complete address range is
// contained in ::/96. PostgreSQL and netip can render those historical
// IPv4-compatible addresses differently (for example ::192.0.2.1 versus
// ::c000:201), so accepting them would make the persisted command snapshot
// differ from the service command. IPv4-mapped IPv6 has a separate rejection
// above and remains forbidden.
func isIPv4CompatibleIPv6Prefix(prefix netip.Prefix) bool {
	if !prefix.Addr().Is6() || prefix.Bits() < 96 {
		return false
	}
	address := prefix.Masked().Addr().As16()
	for index := range 12 {
		if address[index] != 0 {
			return false
		}
	}
	return true
}

func cloneAdminAPIKeyTime(value *time.Time) *time.Time {
	if value == nil {
		return nil
	}
	cloned := value.UTC()
	return &cloned
}

func validAdminAPIKeyUUIDv7(value string) bool {
	return validAdminWriteUUID(value) && value[14] == '7'
}

func validIssuedAdminAPIKeySecret(issued apikey.IssuedSecret) bool {
	if len(issued.SecretHash) != sha256.Size ||
		!validFingerprint(issued.SecretFingerprint) {
		return false
	}
	hash := sha256.Sum256(issued.Secret)
	fingerprint, carrierValid := adminAPIKeySecretFingerprint(issued.Secret)
	valid := carrierValid &&
		bytes.Equal(hash[:], issued.SecretHash) &&
		fingerprint == issued.SecretFingerprint
	wipeAdminWriteBytes(hash[:])
	return valid
}

func adminAPIKeySecretFingerprint(secret []byte) (string, bool) {
	if !validAdminAPIKeySecretCarrier(secret) {
		return "", false
	}
	hash := sha256.Sum256(secret)
	fingerprint := hex.EncodeToString(hash[:8])
	wipeAdminWriteBytes(hash[:])
	return fingerprint, true
}

func validAdminAPIKeySecretCarrier(secret []byte) bool {
	if len(secret) != len(apikey.SecretPrefix)+43 ||
		!bytes.HasPrefix(secret, []byte(apikey.SecretPrefix)) {
		return false
	}
	encoded := secret[len(apikey.SecretPrefix):]
	var decoded [apikey.SecretRandomSize]byte
	count, err := base64.RawURLEncoding.Decode(decoded[:], encoded)
	if err != nil || count != apikey.SecretRandomSize {
		wipeAdminWriteBytes(decoded[:])
		return false
	}
	var canonical [43]byte
	base64.RawURLEncoding.Encode(canonical[:], decoded[:])
	valid := bytes.Equal(canonical[:], encoded)
	wipeAdminWriteBytes(decoded[:])
	wipeAdminWriteBytes(canonical[:])
	return valid
}

func wipeCreateAdminAPIKeyRepositoryCommand(
	command *CreateAdminAPIKeyRepositoryCommand,
) {
	if command == nil {
		return
	}
	wipeAdminWriteBytes(command.SecretCiphertext)
	wipeAdminWriteBytes(command.SecretNonce)
	wipeAdminWriteBytes(command.SecretHash)
	command.SecretCiphertext = nil
	command.SecretNonce = nil
	command.SecretHash = nil
}

func validNormalizedAdminAPIKeyAllowedIPs(values []string) bool {
	normalized, err := normalizeAdminAPIKeyAllowedIPs(values)
	return err == nil && equalAdminAPIKeyStringSlices(normalized, values)
}

func normalizeAdminAPIKeyWriteRepositoryError(
	ctx context.Context,
	err error,
) error {
	if contextErr := ctx.Err(); contextErr != nil {
		return contextErr
	}
	switch {
	case errors.Is(err, context.Canceled),
		errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.Is(err, ErrInvalidRequest):
		return ErrInvalidRequest
	case errors.Is(err, ErrForbidden):
		return ErrForbidden
	case errors.Is(err, ErrNotFound):
		return ErrNotFound
	case errors.Is(err, ErrAdminWriteStepUpRejected):
		return ErrAdminWriteStepUpRejected
	case errors.Is(err, ErrAdminWriteIdempotencyConflict):
		return ErrAdminWriteIdempotencyConflict
	case errors.Is(err, ErrAdminWriteVersionConflict):
		return ErrAdminWriteVersionConflict
	case errors.Is(err, ErrAdminWriteInvalidStateTransition):
		return ErrAdminWriteInvalidStateTransition
	case errors.Is(err, ErrAdminAPIKeyParentInactive):
		return ErrAdminAPIKeyParentInactive
	case errors.Is(err, ErrAdminAPIKeyMaterialConflict):
		return ErrAdminAPIKeyMaterialConflict
	case errors.Is(err, ErrAdminWriteConflict):
		return ErrAdminWriteConflict
	default:
		return fmt.Errorf("%w: API key repository write failed", ErrUnavailable)
	}
}
