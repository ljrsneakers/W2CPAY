package tenant

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	permissionMerchantWrite = "merchant.write"
	permissionStoreWrite    = "store.write"
)

var (
	ErrInvalidAdminWriteServiceConfig = errors.New(
		"invalid tenant administrator write service configuration",
	)
	ErrAdminWriteConflict = errors.New(
		"tenant administrator write conflict",
	)
	ErrAdminWriteIdempotencyConflict = fmt.Errorf(
		"%w: idempotency key conflict",
		ErrAdminWriteConflict,
	)
	ErrAdminWriteVersionConflict = fmt.Errorf(
		"%w: resource version conflict",
		ErrAdminWriteConflict,
	)
	ErrAdminWriteInvalidStateTransition = fmt.Errorf(
		"%w: invalid resource state transition",
		ErrAdminWriteConflict,
	)
	ErrAdminWriteActivationNotReady = fmt.Errorf(
		"%w: resource activation prerequisites are not satisfied",
		ErrAdminWriteConflict,
	)
	ErrAdminWritePricingCurrencyUnavailable = fmt.Errorf(
		"%w: pricing currency is unavailable",
		ErrAdminWriteConflict,
	)
	ErrAdminWriteStepUpRejected = errors.New(
		"tenant administrator step-up proof rejected",
	)
)

// CreateMerchantCommand is the complete, secret-free database command for the
// create-only Merchant boundary. All bearer carriers are hashed by the HTTP
// transport before this value is constructed.
type CreateMerchantCommand struct {
	UserID             string
	SessionID          string
	StepUpProofHash    [sha256.Size]byte
	StepUpBindingHash  [sha256.Size]byte
	RawBodyHash        [sha256.Size]byte
	IdempotencyKeyHash [sha256.Size]byte
	Name               string
	Timezone           string
	PricingCurrency    string
	DefaultMarkupBPS   int
	Reason             string
	ClientIP           netip.Addr
	UserAgent          string
	RequestID          string
}

// CreateStoreCommand is the complete, secret-free database command for the
// create-only Store boundary. MerchantNo is a public reference; the repository
// must resolve it and recheck the actor's live store.write scope atomically.
type CreateStoreCommand struct {
	UserID                string
	SessionID             string
	StepUpProofHash       [sha256.Size]byte
	StepUpBindingHash     [sha256.Size]byte
	RawBodyHash           [sha256.Size]byte
	IdempotencyKeyHash    [sha256.Size]byte
	MerchantNo            string
	Name                  string
	Domain                string
	PricingCurrency       string
	MatchingMode          string
	InvoiceTTLSeconds     int
	LatePaymentWindowSecs int
	MarkupBPS             int
	Reason                string
	ClientIP              netip.Addr
	UserAgent             string
	RequestID             string
}

// UpdateMerchantCommand is a complete replacement of the mutable Merchant
// core configuration. Status is intentionally absent; state transitions are
// exposed only as explicit commands.
type UpdateMerchantCommand struct {
	UserID             string
	SessionID          string
	StepUpProofHash    [sha256.Size]byte
	StepUpBindingHash  [sha256.Size]byte
	RawBodyHash        [sha256.Size]byte
	IdempotencyKeyHash [sha256.Size]byte
	MerchantNo         string
	ExpectedVersion    int64
	Name               string
	Timezone           string
	PricingCurrency    string
	DefaultMarkupBPS   int
	Reason             string
	ClientIP           netip.Addr
	UserAgent          string
	RequestID          string
}

// ActivateMerchantCommand permits only the DISABLED -> ACTIVE edge.
type ActivateMerchantCommand struct {
	UserID             string
	SessionID          string
	StepUpProofHash    [sha256.Size]byte
	StepUpBindingHash  [sha256.Size]byte
	RawBodyHash        [sha256.Size]byte
	IdempotencyKeyHash [sha256.Size]byte
	MerchantNo         string
	ExpectedVersion    int64
	Reason             string
	ClientIP           netip.Addr
	UserAgent          string
	RequestID          string
}

// UpdateStoreCommand is a complete replacement of mutable Store core
// configuration. URLs, branding, origins, IP rules, API keys, checkout
// settings, and settlement fields deliberately remain outside this boundary.
type UpdateStoreCommand struct {
	UserID                string
	SessionID             string
	StepUpProofHash       [sha256.Size]byte
	StepUpBindingHash     [sha256.Size]byte
	RawBodyHash           [sha256.Size]byte
	IdempotencyKeyHash    [sha256.Size]byte
	MerchantNo            string
	StoreNo               string
	ExpectedVersion       int64
	Name                  string
	Domain                string
	PricingCurrency       string
	MatchingMode          string
	InvoiceTTLSeconds     int
	LatePaymentWindowSecs int
	MarkupBPS             int
	Reason                string
	ClientIP              netip.Addr
	UserAgent             string
	RequestID             string
}

// ActivateStoreCommand permits only the DISABLED -> ACTIVE edge.
type ActivateStoreCommand struct {
	UserID             string
	SessionID          string
	StepUpProofHash    [sha256.Size]byte
	StepUpBindingHash  [sha256.Size]byte
	RawBodyHash        [sha256.Size]byte
	IdempotencyKeyHash [sha256.Size]byte
	MerchantNo         string
	StoreNo            string
	ExpectedVersion    int64
	Reason             string
	ClientIP           netip.Addr
	UserAgent          string
	RequestID          string
}

type CreateMerchantResult struct {
	Merchant Merchant
	Replayed bool
}

type CreateStoreResult struct {
	Store    Store
	Replayed bool
}

type MerchantMutationResult struct {
	Merchant Merchant
	Replayed bool
}

type StoreMutationResult struct {
	Store    Store
	Replayed bool
}

// AdminWriteRepository owns the PostgreSQL transaction boundary. Its
// implementation must consume the bound step-up proof, recheck live RBAC,
// claim/compare idempotency, create the resource, and append the audit record
// in one transaction.
type AdminWriteRepository interface {
	CreateMerchant(
		context.Context,
		CreateMerchantCommand,
	) (CreateMerchantResult, error)
	CreateStore(
		context.Context,
		CreateStoreCommand,
	) (CreateStoreResult, error)
	UpdateMerchant(
		context.Context,
		UpdateMerchantCommand,
	) (MerchantMutationResult, error)
	ActivateMerchant(
		context.Context,
		ActivateMerchantCommand,
	) (MerchantMutationResult, error)
	UpdateStore(
		context.Context,
		UpdateStoreCommand,
	) (StoreMutationResult, error)
	ActivateStore(
		context.Context,
		ActivateStoreCommand,
	) (StoreMutationResult, error)
}

// AdminWriteService performs fail-closed request and coarse authorization
// checks before delegating to the database-owned security boundary.
type AdminWriteService struct {
	repository AdminWriteRepository
}

func NewAdminWriteService(
	repository AdminWriteRepository,
) (*AdminWriteService, error) {
	if isNilDependency(repository) {
		return nil, ErrInvalidAdminWriteServiceConfig
	}
	return &AdminWriteService{repository: repository}, nil
}

func (service *AdminWriteService) CreateMerchant(
	ctx context.Context,
	authorization *auth.Authorization,
	command CreateMerchantCommand,
) (CreateMerchantResult, error) {
	if service == nil || isNilDependency(service.repository) {
		return CreateMerchantResult{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return CreateMerchantResult{}, err
	}
	if authorization == nil ||
		!authorization.Allows(permissionMerchantWrite, nil) {
		return CreateMerchantResult{}, ErrForbidden
	}
	command.ClientIP = command.ClientIP.Unmap()
	if !validCreateMerchantCommand(command) {
		return CreateMerchantResult{}, ErrInvalidRequest
	}

	result, err := service.repository.CreateMerchant(ctx, command)
	if err != nil {
		return CreateMerchantResult{}, normalizeAdminWriteRepositoryError(ctx, err)
	}
	if !validMerchant(result.Merchant) ||
		result.Merchant.Status != "DISABLED" {
		return CreateMerchantResult{}, ErrUnavailable
	}
	return result, nil
}

func (service *AdminWriteService) CreateStore(
	ctx context.Context,
	authorization *auth.Authorization,
	command CreateStoreCommand,
) (CreateStoreResult, error) {
	if service == nil || isNilDependency(service.repository) {
		return CreateStoreResult{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return CreateStoreResult{}, err
	}
	// The public Merchant reference cannot prove a UUID-scoped grant here.
	// Reject principals with no store.write grant at all, then require the
	// repository to resolve the Merchant and recheck the exact live scope.
	if !hasAnyAdminWritePermission(authorization, permissionStoreWrite) {
		return CreateStoreResult{}, ErrForbidden
	}
	command.ClientIP = command.ClientIP.Unmap()
	if !validCreateStoreCommand(command) {
		return CreateStoreResult{}, ErrInvalidRequest
	}

	result, err := service.repository.CreateStore(ctx, command)
	if err != nil {
		return CreateStoreResult{}, normalizeAdminWriteRepositoryError(ctx, err)
	}
	if !validStore(result.Store) ||
		result.Store.Status != "DISABLED" ||
		result.Store.MerchantNo != command.MerchantNo {
		return CreateStoreResult{}, ErrUnavailable
	}
	return CreateStoreResult{Store: cloneStore(result.Store), Replayed: result.Replayed}, nil
}

func (service *AdminWriteService) UpdateMerchant(
	ctx context.Context,
	authorization *auth.Authorization,
	command UpdateMerchantCommand,
) (MerchantMutationResult, error) {
	if service == nil || isNilDependency(service.repository) {
		return MerchantMutationResult{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return MerchantMutationResult{}, err
	}
	if !hasAnyAdminWritePermission(authorization, permissionMerchantWrite) {
		return MerchantMutationResult{}, ErrForbidden
	}
	command.ClientIP = command.ClientIP.Unmap()
	if !validUpdateMerchantCommand(command) {
		return MerchantMutationResult{}, ErrInvalidRequest
	}
	result, err := service.repository.UpdateMerchant(ctx, command)
	if err != nil {
		return MerchantMutationResult{}, normalizeAdminWriteRepositoryError(ctx, err)
	}
	if !validMerchant(result.Merchant) ||
		result.Merchant.MerchantNo != command.MerchantNo ||
		result.Merchant.Status != "DISABLED" ||
		result.Merchant.Version != command.ExpectedVersion+1 {
		return MerchantMutationResult{}, ErrUnavailable
	}
	return result, nil
}

func (service *AdminWriteService) ActivateMerchant(
	ctx context.Context,
	authorization *auth.Authorization,
	command ActivateMerchantCommand,
) (MerchantMutationResult, error) {
	if service == nil || isNilDependency(service.repository) {
		return MerchantMutationResult{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return MerchantMutationResult{}, err
	}
	// Merchant activation is deliberately Platform-only even though an exact
	// Merchant grant may update its disabled configuration.
	if authorization == nil ||
		!authorization.Allows(permissionMerchantWrite, nil) {
		return MerchantMutationResult{}, ErrForbidden
	}
	command.ClientIP = command.ClientIP.Unmap()
	if !validActivateMerchantCommand(command) {
		return MerchantMutationResult{}, ErrInvalidRequest
	}
	result, err := service.repository.ActivateMerchant(ctx, command)
	if err != nil {
		return MerchantMutationResult{}, normalizeAdminWriteRepositoryError(ctx, err)
	}
	if !validMerchant(result.Merchant) ||
		result.Merchant.MerchantNo != command.MerchantNo ||
		result.Merchant.Status != "ACTIVE" ||
		result.Merchant.Version != command.ExpectedVersion+1 {
		return MerchantMutationResult{}, ErrUnavailable
	}
	return result, nil
}

func (service *AdminWriteService) UpdateStore(
	ctx context.Context,
	authorization *auth.Authorization,
	command UpdateStoreCommand,
) (StoreMutationResult, error) {
	if service == nil || isNilDependency(service.repository) {
		return StoreMutationResult{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return StoreMutationResult{}, err
	}
	if !hasAnyAdminWritePermission(authorization, permissionStoreWrite) {
		return StoreMutationResult{}, ErrForbidden
	}
	command.ClientIP = command.ClientIP.Unmap()
	if !validUpdateStoreCommand(command) {
		return StoreMutationResult{}, ErrInvalidRequest
	}
	result, err := service.repository.UpdateStore(ctx, command)
	if err != nil {
		return StoreMutationResult{}, normalizeAdminWriteRepositoryError(ctx, err)
	}
	if !validStore(result.Store) ||
		result.Store.MerchantNo != command.MerchantNo ||
		result.Store.StoreNo != command.StoreNo ||
		result.Store.Status != "DISABLED" ||
		result.Store.Version != command.ExpectedVersion+1 {
		return StoreMutationResult{}, ErrUnavailable
	}
	return StoreMutationResult{
		Store:    cloneStore(result.Store),
		Replayed: result.Replayed,
	}, nil
}

func (service *AdminWriteService) ActivateStore(
	ctx context.Context,
	authorization *auth.Authorization,
	command ActivateStoreCommand,
) (StoreMutationResult, error) {
	if service == nil || isNilDependency(service.repository) {
		return StoreMutationResult{}, ErrUnavailable
	}
	if err := validateContext(ctx); err != nil {
		return StoreMutationResult{}, err
	}
	if !hasAnyAdminWritePermission(authorization, permissionStoreWrite) {
		return StoreMutationResult{}, ErrForbidden
	}
	command.ClientIP = command.ClientIP.Unmap()
	if !validActivateStoreCommand(command) {
		return StoreMutationResult{}, ErrInvalidRequest
	}
	result, err := service.repository.ActivateStore(ctx, command)
	if err != nil {
		return StoreMutationResult{}, normalizeAdminWriteRepositoryError(ctx, err)
	}
	if !validStore(result.Store) ||
		result.Store.MerchantNo != command.MerchantNo ||
		result.Store.StoreNo != command.StoreNo ||
		result.Store.Status != "ACTIVE" ||
		result.Store.Version != command.ExpectedVersion+1 {
		return StoreMutationResult{}, ErrUnavailable
	}
	return StoreMutationResult{
		Store:    cloneStore(result.Store),
		Replayed: result.Replayed,
	}, nil
}

func hasAnyAdminWritePermission(
	authorization *auth.Authorization,
	permission string,
) bool {
	if authorization == nil {
		return false
	}
	for _, grant := range authorization.EffectivePermissions() {
		if grant.Permission == permission {
			return true
		}
	}
	return false
}

func validCreateMerchantCommand(command CreateMerchantCommand) bool {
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
		validAdminWriteText(command.Name, 1, 160) &&
		command.Name == strings.TrimSpace(command.Name) &&
		validAdminWriteTimezone(command.Timezone) &&
		validAdminWriteCurrencyCode(command.PricingCurrency) &&
		command.DefaultMarkupBPS >= 0 &&
		command.DefaultMarkupBPS <= 10000 &&
		validAdminWriteReason(command.Reason)
}

func validCreateStoreCommand(command CreateStoreCommand) bool {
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
		validAdminWriteText(command.Name, 1, 160) &&
		command.Name == strings.TrimSpace(command.Name) &&
		validAdminWriteDomain(command.Domain) &&
		validAdminWriteCurrencyCode(command.PricingCurrency) &&
		(command.MatchingMode == "SHARED_EXACT" ||
			command.MatchingMode == "EXCLUSIVE_ADDRESS") &&
		command.InvoiceTTLSeconds >= 60 &&
		command.InvoiceTTLSeconds <= 86400 &&
		command.LatePaymentWindowSecs >= 0 &&
		command.LatePaymentWindowSecs <= 2592000 &&
		command.MarkupBPS >= 0 &&
		command.MarkupBPS <= 10000 &&
		validAdminWriteReason(command.Reason)
}

func validUpdateMerchantCommand(command UpdateMerchantCommand) bool {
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
		validAdminWriteExpectedVersion(command.ExpectedVersion) &&
		validAdminWriteText(command.Name, 1, 160) &&
		command.Name == strings.TrimSpace(command.Name) &&
		validAdminWriteTimezone(command.Timezone) &&
		validAdminWriteCurrencyCode(command.PricingCurrency) &&
		command.DefaultMarkupBPS >= 0 &&
		command.DefaultMarkupBPS <= 10000 &&
		validAdminWriteReason(command.Reason)
}

func validActivateMerchantCommand(command ActivateMerchantCommand) bool {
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
		validAdminWriteExpectedVersion(command.ExpectedVersion) &&
		validAdminWriteReason(command.Reason)
}

func validUpdateStoreCommand(command UpdateStoreCommand) bool {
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
		validAdminWriteExpectedVersion(command.ExpectedVersion) &&
		validAdminWriteText(command.Name, 1, 160) &&
		command.Name == strings.TrimSpace(command.Name) &&
		validAdminWriteDomain(command.Domain) &&
		validAdminWriteCurrencyCode(command.PricingCurrency) &&
		(command.MatchingMode == "SHARED_EXACT" ||
			command.MatchingMode == "EXCLUSIVE_ADDRESS") &&
		command.InvoiceTTLSeconds >= 60 &&
		command.InvoiceTTLSeconds <= 86400 &&
		command.LatePaymentWindowSecs >= 0 &&
		command.LatePaymentWindowSecs <= 2592000 &&
		command.MarkupBPS >= 0 &&
		command.MarkupBPS <= 10000 &&
		validAdminWriteReason(command.Reason)
}

func validActivateStoreCommand(command ActivateStoreCommand) bool {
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
		validAdminWriteExpectedVersion(command.ExpectedVersion) &&
		validAdminWriteReason(command.Reason)
}

func validAdminWriteReason(value string) bool {
	return validAdminWriteText(value, 1, 512) &&
		value == strings.TrimSpace(value) &&
		!containsAdminWriteCredentialMaterial(value)
}

func validAdminWriteExpectedVersion(value int64) bool {
	return value >= 1 && value < 1<<63-1
}

func validAdminWriteSecurityContext(
	userID string,
	sessionID string,
	proofHash [sha256.Size]byte,
	bindingHash [sha256.Size]byte,
	rawBodyHash [sha256.Size]byte,
	idempotencyHash [sha256.Size]byte,
	clientIP netip.Addr,
	userAgent string,
	requestID string,
) bool {
	return validAdminWriteUUID(userID) &&
		validAdminWriteUUID(sessionID) &&
		proofHash != [sha256.Size]byte{} &&
		bindingHash != [sha256.Size]byte{} &&
		rawBodyHash != [sha256.Size]byte{} &&
		idempotencyHash != [sha256.Size]byte{} &&
		clientIP.IsValid() &&
		!clientIP.IsUnspecified() &&
		validOptionalAdminWriteText(userAgent, 512) &&
		!containsAdminWriteCredentialMaterial(userAgent) &&
		validAdminWriteRequestID(requestID)
}

// Audit reason and User-Agent are administrator- or client-controlled strings
// that are persisted verbatim. Reject recognizable credential carriers before
// they can cross that durable logging boundary. This is deliberately a
// fail-closed shape check, not a secret scanner.
func containsAdminWriteCredentialMaterial(value string) bool {
	if value == "" {
		return false
	}
	lower := strings.ToLower(value)
	if strings.Contains(lower, "w2c_sk_live_") ||
		containsAdminWriteCredentialAssignment(lower, "authorization") ||
		containsAdminWriteCredentialAssignment(lower, "api_secret") ||
		containsAdminWriteCredentialAssignment(lower, "webhook_secret") ||
		containsAdminWriteCredentialAssignment(lower, "password") ||
		containsAdminWriteCredentialAssignment(lower, "access_token") ||
		containsAdminWriteCredentialAssignment(lower, "refresh_token") ||
		containsAdminWriteCredentialAssignment(lower, "preauth_token") ||
		containsAdminWriteCredentialAssignment(lower, "challenge_token") ||
		containsAdminWriteCredentialAssignment(lower, "proof_token") ||
		containsAdminWriteBearerCarrier(lower) {
		return true
	}
	return containsAdminWriteCompactJWT(value)
}

func containsAdminWriteCredentialAssignment(value, field string) bool {
	searchFrom := 0
	for searchFrom < len(value) {
		relative := strings.Index(value[searchFrom:], field)
		if relative < 0 {
			return false
		}
		start := searchFrom + relative
		end := start + len(field)
		if (start == 0 || !isAdminWriteIdentifierByte(value[start-1])) &&
			(end == len(value) || !isAdminWriteIdentifierByte(value[end])) {
			for end < len(value) &&
				(value[end] == '"' || value[end] == '\'' ||
					value[end] == ' ' || value[end] == '\t') {
				end++
			}
			if end < len(value) &&
				(value[end] == ':' || value[end] == '=') {
				return true
			}
		}
		searchFrom = start + 1
	}
	return false
}

func containsAdminWriteBearerCarrier(value string) bool {
	searchFrom := 0
	for searchFrom < len(value) {
		relative := strings.Index(value[searchFrom:], "bearer")
		if relative < 0 {
			return false
		}
		start := searchFrom + relative
		end := start + len("bearer")
		if (start == 0 || !isAdminWriteIdentifierByte(value[start-1])) &&
			end < len(value) &&
			(value[end] == ' ' || value[end] == '\t' ||
				value[end] == ':') {
			for end < len(value) &&
				(value[end] == ' ' || value[end] == '\t' ||
					value[end] == ':') {
				end++
			}
			if end < len(value) {
				return true
			}
		}
		searchFrom = start + 1
	}
	return false
}

func containsAdminWriteCompactJWT(value string) bool {
	for start := 0; start+3 <= len(value); start++ {
		if value[start:start+3] != "eyJ" ||
			(start > 0 && isAdminWriteBase64URLByte(value[start-1])) {
			continue
		}
		firstDot := start
		for firstDot < len(value) &&
			isAdminWriteBase64URLByte(value[firstDot]) {
			firstDot++
		}
		if firstDot == start || firstDot >= len(value) ||
			value[firstDot] != '.' {
			continue
		}
		secondDot := firstDot + 1
		for secondDot < len(value) &&
			isAdminWriteBase64URLByte(value[secondDot]) {
			secondDot++
		}
		if secondDot == firstDot+1 || secondDot >= len(value) ||
			value[secondDot] != '.' {
			continue
		}
		signatureEnd := secondDot + 1
		for signatureEnd < len(value) &&
			isAdminWriteBase64URLByte(value[signatureEnd]) {
			signatureEnd++
		}
		if signatureEnd == secondDot+1 {
			continue
		}
		header, err := base64.RawURLEncoding.DecodeString(
			value[start:firstDot],
		)
		if err == nil &&
			len(header) >= 2 &&
			header[0] == '{' &&
			header[len(header)-1] == '}' &&
			json.Valid(header) {
			return true
		}
	}
	return false
}

func isAdminWriteIdentifierByte(value byte) bool {
	return value >= 'a' && value <= 'z' ||
		value >= 'A' && value <= 'Z' ||
		value >= '0' && value <= '9' ||
		value == '_'
}

func isAdminWriteBase64URLByte(value byte) bool {
	return value >= 'a' && value <= 'z' ||
		value >= 'A' && value <= 'Z' ||
		value >= '0' && value <= '9' ||
		value == '_' || value == '-'
}

func validAdminWriteTimezone(value string) bool {
	if !validAdminWriteText(value, 1, 64) ||
		value != strings.TrimSpace(value) ||
		strings.ContainsAny(value, " \t\r\n") {
		return false
	}
	_, err := time.LoadLocation(value)
	return err == nil
}

// Pricing currencies are deliberately not restricted to a fiat catalog.
// FIAT and CRYPTO codes share the same syntax and are resolved as enabled
// currencies by the repository.
func validAdminWriteCurrencyCode(value string) bool {
	if len(value) < 1 || len(value) > 20 {
		return false
	}
	for _, character := range []byte(value) {
		if (character < 'A' || character > 'Z') &&
			(character < '0' || character > '9') {
			return false
		}
	}
	return true
}

func validAdminWriteDomain(value string) bool {
	if len(value) < 3 ||
		len(value) > 253 ||
		value != strings.ToLower(value) ||
		!isAdminWriteASCII(value) ||
		strings.HasPrefix(value, ".") ||
		strings.HasSuffix(value, ".") {
		return false
	}
	labels := strings.Split(value, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) < 1 ||
			len(label) > 63 ||
			!isAdminWriteASCIILetterOrDigit(label[0]) ||
			!isAdminWriteASCIILetterOrDigit(label[len(label)-1]) {
			return false
		}
		for _, character := range []byte(label) {
			if !isAdminWriteASCIILetterOrDigit(character) &&
				character != '-' {
				return false
			}
		}
	}
	return true
}

func validAdminWriteText(value string, minimum int, maximum int) bool {
	if !utf8.ValidString(value) {
		return false
	}
	length := utf8.RuneCountInString(value)
	if length < minimum || length > maximum {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func validOptionalAdminWriteText(value string, maximum int) bool {
	return value == "" || validAdminWriteText(value, 1, maximum)
}

func validAdminWriteRequestID(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for index, character := range []byte(value) {
		switch {
		case character >= 'a' && character <= 'z':
		case character >= 'A' && character <= 'Z':
		case character >= '0' && character <= '9':
		case index > 0 &&
			(character == '-' ||
				character == '_' ||
				character == '.' ||
				character == ':'):
		default:
			return false
		}
	}
	return true
}

func validAdminWriteUUID(value string) bool {
	if len(value) != 36 ||
		value[8] != '-' ||
		value[13] != '-' ||
		value[18] != '-' ||
		value[23] != '-' {
		return false
	}
	var decoded [16]byte
	sourceIndex := 0
	for decodedIndex := range decoded {
		if sourceIndex == 8 ||
			sourceIndex == 13 ||
			sourceIndex == 18 ||
			sourceIndex == 23 {
			sourceIndex++
		}
		high, highValid := adminWriteLowerHex(value[sourceIndex])
		low, lowValid := adminWriteLowerHex(value[sourceIndex+1])
		if !highValid || !lowValid {
			return false
		}
		decoded[decodedIndex] = high<<4 | low
		sourceIndex += 2
	}
	version := decoded[6] >> 4
	return version >= 1 &&
		version <= 8 &&
		decoded[8]&0xc0 == 0x80 &&
		decoded != [16]byte{}
}

func adminWriteLowerHex(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10, true
	default:
		return 0, false
	}
}

func isAdminWriteASCII(value string) bool {
	for _, character := range []byte(value) {
		if character > 0x7f {
			return false
		}
	}
	return true
}

func isAdminWriteASCIILetterOrDigit(character byte) bool {
	return character >= 'a' && character <= 'z' ||
		character >= '0' && character <= '9'
}

func normalizeAdminWriteRepositoryError(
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
	case errors.Is(err, ErrAdminWriteIdempotencyConflict):
		return ErrAdminWriteIdempotencyConflict
	case errors.Is(err, ErrAdminWriteVersionConflict):
		return ErrAdminWriteVersionConflict
	case errors.Is(err, ErrAdminWriteInvalidStateTransition):
		return ErrAdminWriteInvalidStateTransition
	case errors.Is(err, ErrAdminWriteActivationNotReady):
		return ErrAdminWriteActivationNotReady
	case errors.Is(err, ErrAdminWritePricingCurrencyUnavailable):
		return ErrAdminWritePricingCurrencyUnavailable
	case errors.Is(err, ErrAdminWriteConflict):
		return ErrAdminWriteConflict
	case errors.Is(err, ErrAdminWriteStepUpRejected):
		return ErrAdminWriteStepUpRejected
	default:
		return fmt.Errorf("%w: repository write failed", ErrUnavailable)
	}
}
