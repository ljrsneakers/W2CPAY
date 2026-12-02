package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"math"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/pkg/id"
)

const (
	DefaultInitialAdminTOTPEnrollmentDatabaseTimeout = 5 * time.Second
	DefaultInitialAdminTOTPActivationAttempts        = 2

	minInitialAdminTOTPEnrollmentDatabaseTimeout = time.Second
	maxInitialAdminTOTPEnrollmentDatabaseTimeout = 15 * time.Second
	maxInitialAdminTOTPActivationAttempts        = 3
)

var (
	ErrInvalidInitialAdminTOTPEnrollmentServiceConfig = errors.New(
		"invalid initial administrator TOTP enrollment service configuration",
	)
	ErrInitialAdminTOTPEnrollmentUnavailable = errors.New(
		"initial administrator TOTP enrollment unavailable",
	)
	ErrInitialAdminTOTPNotInitialized = errors.New(
		"initial administrator is unavailable",
	)
	ErrInitialAdminTOTPUserNotActive = errors.New(
		"initial administrator is not active",
	)
	ErrInitialAdminTOTPBindingInvalid = errors.New(
		"initial administrator role binding is invalid",
	)
	ErrInitialAdminTOTPAlreadyEnrolled = errors.New(
		"initial administrator MFA is already enrolled",
	)
	ErrInitialAdminTOTPAlreadyActivated = errors.New(
		"initial administrator TOTP is already activated",
	)
	ErrInitialAdminTOTPInvalidCode = errors.New(
		"initial administrator TOTP code is invalid",
	)
	ErrInitialAdminTOTPStaleCredential = errors.New(
		"initial administrator credential changed during enrollment",
	)
	ErrInitialAdminTOTPIdempotencyConflict = errors.New(
		"initial administrator TOTP activation idempotency conflict",
	)
	ErrInitialAdminTOTPActivationConflict = errors.New(
		"initial administrator TOTP activation conflict",
	)
	ErrInitialAdminTOTPActivationRejected = errors.New(
		"initial administrator TOTP activation rejected",
	)
)

type InitialAdminTOTPEnrollmentOptions struct {
	DatabaseTimeout    time.Duration
	ActivationAttempts int
}

func DefaultInitialAdminTOTPEnrollmentOptions() InitialAdminTOTPEnrollmentOptions {
	return InitialAdminTOTPEnrollmentOptions{
		DatabaseTimeout:    DefaultInitialAdminTOTPEnrollmentDatabaseTimeout,
		ActivationAttempts: DefaultInitialAdminTOTPActivationAttempts,
	}
}

// InitialAdminTOTPEnrollmentPreparation is a short-lived, in-memory enrollment
// capability. The caller must defer Close immediately after Prepare succeeds.
// It must not be copied. Close best-effort overwrites the plaintext secret and
// encrypted envelope.
type InitialAdminTOTPEnrollmentPreparation struct {
	UserID            string
	Email             string
	MFAMethodID       string
	CredentialVersion int64
	Secret            []byte

	mu       sync.Mutex
	envelope MFASecretEnvelope
	closed   bool
}

// Close destroys preparation-owned sensitive bytes. It is safe to call more
// than once.
func (preparation *InitialAdminTOTPEnrollmentPreparation) Close() error {
	if preparation == nil {
		return nil
	}
	preparation.mu.Lock()
	defer preparation.mu.Unlock()
	preparation.wipeLocked()
	return nil
}

func (preparation *InitialAdminTOTPEnrollmentPreparation) wipeLocked() {
	if preparation.closed {
		return
	}
	wipeInitialAdminTOTPEnrollmentBytes(preparation.Secret)
	wipeInitialAdminTOTPEnrollmentBytes(preparation.envelope.Ciphertext)
	wipeInitialAdminTOTPEnrollmentBytes(preparation.envelope.Nonce)
	preparation.Secret = nil
	preparation.envelope = MFASecretEnvelope{}
	preparation.closed = true
}

type InitialAdminTOTPActivation struct {
	UserID            string
	MFAMethodID       string
	CredentialVersion int64
	ActivatedAt       time.Time
	IdempotentReplay  bool
}

// InitialAdminTOTPEnrollmentService owns the purpose-derived MFA encryption
// key. The root configuration key is consumed only by its constructor and is
// never retained.
type InitialAdminTOTPEnrollmentService struct {
	mu                 sync.RWMutex
	store              initialAdminTOTPEnrollmentStore
	secretManager      *MFASecretManager
	totp               *TOTP
	verifyEnvelope     initialAdminTOTPEnvelopeVerifier
	databaseTimeout    time.Duration
	activationAttempts int
	closed             bool
}

type initialAdminTOTPEnvelopeVerifier func(
	manager *MFASecretManager,
	envelope MFASecretEnvelope,
	binding MFASecretBinding,
	secret []byte,
) bool

func NewPostgresInitialAdminTOTPEnrollmentService(
	pool *pgxpool.Pool,
	rootKey []byte,
	keyVersion int32,
	options InitialAdminTOTPEnrollmentOptions,
) (*InitialAdminTOTPEnrollmentService, error) {
	if pool == nil {
		return nil, ErrInvalidInitialAdminTOTPEnrollmentServiceConfig
	}
	store, err := NewPostgresInitialAdminTOTPEnrollmentStore(pool)
	if err != nil {
		return nil, ErrInvalidInitialAdminTOTPEnrollmentServiceConfig
	}
	return NewInitialAdminTOTPEnrollmentService(
		store,
		rootKey,
		keyVersion,
		options,
	)
}

func NewInitialAdminTOTPEnrollmentService(
	store initialAdminTOTPEnrollmentStore,
	rootKey []byte,
	keyVersion int32,
	options InitialAdminTOTPEnrollmentOptions,
) (*InitialAdminTOTPEnrollmentService, error) {
	if isNilAuthValue(store) ||
		!validInitialAdminTOTPEnrollmentOptions(options) {
		return nil, ErrInvalidInitialAdminTOTPEnrollmentServiceConfig
	}
	manager, err := NewMFASecretManager(rootKey, keyVersion)
	if err != nil {
		return nil, ErrInvalidInitialAdminTOTPEnrollmentServiceConfig
	}
	totp, err := NewTOTP(TOTPOptions{
		Digits: DefaultTOTPDigits,
		Period: DefaultTOTPPeriod,
		Window: 1,
	})
	if err != nil {
		manager.Wipe()
		return nil, ErrInvalidInitialAdminTOTPEnrollmentServiceConfig
	}
	return newInitialAdminTOTPEnrollmentService(
		store,
		manager,
		totp,
		options,
	)
}

func newInitialAdminTOTPEnrollmentService(
	store initialAdminTOTPEnrollmentStore,
	manager *MFASecretManager,
	totp *TOTP,
	options InitialAdminTOTPEnrollmentOptions,
) (*InitialAdminTOTPEnrollmentService, error) {
	if isNilAuthValue(store) ||
		manager == nil ||
		totp == nil ||
		!managerUsableForInitialAdminTOTPEnrollment(manager) ||
		!fixedInitialAdminTOTPProfile(totp) ||
		!validInitialAdminTOTPEnrollmentOptions(options) {
		return nil, ErrInvalidInitialAdminTOTPEnrollmentServiceConfig
	}
	return &InitialAdminTOTPEnrollmentService{
		store:              store,
		secretManager:      manager,
		totp:               totp,
		verifyEnvelope:     verifyInitialAdminTOTPEnvelope,
		databaseTimeout:    options.DatabaseTimeout,
		activationAttempts: options.ActivationAttempts,
	}, nil
}

// Prepare loads the immutable bootstrap identity, creates a UUIDv7 MFA method,
// generates a fresh TOTP secret, and binds its encrypted envelope to both IDs.
func (service *InitialAdminTOTPEnrollmentService) Prepare(
	ctx context.Context,
) (*InitialAdminTOTPEnrollmentPreparation, error) {
	if service == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrInitialAdminTOTPEnrollmentUnavailable
	}
	service.mu.RLock()
	defer service.mu.RUnlock()
	if !service.usableLocked() {
		return nil, ErrInitialAdminTOTPEnrollmentUnavailable
	}

	loadContext, cancel := context.WithTimeout(ctx, service.databaseTimeout)
	result, err := service.store.loadInitialAdminTOTPEnrollment(loadContext)
	loadContextErr := loadContext.Err()
	cancel()
	if err != nil || loadContextErr != nil {
		return nil, ErrInitialAdminTOTPEnrollmentUnavailable
	}
	if result.Status != initialAdminTOTPEnrollmentLoadStatusReady {
		return nil, mapInitialAdminTOTPEnrollmentLoadStatus(result.Status)
	}

	methodID, err := id.NewUUIDv7()
	if err != nil || !isCanonicalUUIDv7(methodID) {
		return nil, ErrInitialAdminTOTPEnrollmentUnavailable
	}
	secret, err := GenerateTOTPSecret()
	if err != nil {
		return nil, ErrInitialAdminTOTPEnrollmentUnavailable
	}
	preparation := &InitialAdminTOTPEnrollmentPreparation{
		UserID:            result.UserID,
		Email:             result.Email,
		MFAMethodID:       methodID,
		CredentialVersion: result.CredentialVersion,
		Secret:            secret,
	}
	envelope, err := service.secretManager.Encrypt(secret, MFASecretBinding{
		UserID:      preparation.UserID,
		MFAMethodID: preparation.MFAMethodID,
	})
	if err != nil {
		preparation.wipeLocked()
		return nil, ErrInitialAdminTOTPEnrollmentUnavailable
	}
	binding := MFASecretBinding{
		UserID:      preparation.UserID,
		MFAMethodID: preparation.MFAMethodID,
	}
	if !service.verifyEnvelope(
		service.secretManager,
		envelope,
		binding,
		secret,
	) {
		wipeInitialAdminTOTPEnrollmentBytes(envelope.Ciphertext)
		wipeInitialAdminTOTPEnrollmentBytes(envelope.Nonce)
		preparation.wipeLocked()
		return nil, ErrInitialAdminTOTPEnrollmentUnavailable
	}
	preparation.envelope = envelope
	return preparation, nil
}

// Activate validates the operator-provided six-digit TOTP under the fixed
// 30-second, +/- one-step profile. Once a code is valid, the preparation is
// consumed and wiped on every database outcome. Uncertain database errors are
// retried a finite number of times with the exact same method ID and envelope.
func (service *InitialAdminTOTPEnrollmentService) Activate(
	ctx context.Context,
	preparation *InitialAdminTOTPEnrollmentPreparation,
	code string,
) (InitialAdminTOTPActivation, error) {
	if service == nil || ctx == nil || ctx.Err() != nil || preparation == nil {
		return InitialAdminTOTPActivation{},
			ErrInitialAdminTOTPEnrollmentUnavailable
	}
	service.mu.RLock()
	defer service.mu.RUnlock()
	if !service.usableLocked() {
		return InitialAdminTOTPActivation{},
			ErrInitialAdminTOTPEnrollmentUnavailable
	}

	preparation.mu.Lock()
	defer preparation.mu.Unlock()
	if preparation.closed ||
		!validInitialAdminTOTPEnrollmentPreparation(preparation) ||
		!service.envelopeMatchesPreparationLocked(preparation) {
		preparation.wipeLocked()
		return InitialAdminTOTPActivation{},
			ErrInitialAdminTOTPEnrollmentUnavailable
	}

	verifiedTimestep, err := service.totp.Verify(preparation.Secret, code)
	if err != nil {
		if errors.Is(err, ErrInvalidTOTPCode) {
			return InitialAdminTOTPActivation{}, ErrInitialAdminTOTPInvalidCode
		}
		preparation.wipeLocked()
		return InitialAdminTOTPActivation{},
			ErrInitialAdminTOTPEnrollmentUnavailable
	}

	command := initialAdminTOTPEnrollmentActivationCommand{
		ExpectedUserID:            preparation.UserID,
		MethodID:                  preparation.MFAMethodID,
		ExpectedCredentialVersion: preparation.CredentialVersion,
		Envelope: MFASecretEnvelope{
			Ciphertext: append([]byte(nil), preparation.envelope.Ciphertext...),
			Nonce:      append([]byte(nil), preparation.envelope.Nonce...),
			KeyVersion: preparation.envelope.KeyVersion,
		},
		VerifiedTimestep: verifiedTimestep,
	}
	defer func() {
		wipeInitialAdminTOTPEnrollmentBytes(command.Envelope.Ciphertext)
		wipeInitialAdminTOTPEnrollmentBytes(command.Envelope.Nonce)
		preparation.wipeLocked()
	}()

	for attempt := 0; attempt < service.activationAttempts; attempt++ {
		if ctx.Err() != nil {
			return InitialAdminTOTPActivation{},
				ErrInitialAdminTOTPEnrollmentUnavailable
		}
		attemptCommand := cloneInitialAdminTOTPEnrollmentActivationCommand(command)
		attemptContext, cancel := context.WithTimeout(
			ctx,
			service.databaseTimeout,
		)
		result, activationErr := service.store.activateInitialAdminTOTP(
			attemptContext,
			attemptCommand,
		)
		attemptContextErr := attemptContext.Err()
		cancel()
		wipeInitialAdminTOTPEnrollmentBytes(
			attemptCommand.Envelope.Ciphertext,
		)
		wipeInitialAdminTOTPEnrollmentBytes(attemptCommand.Envelope.Nonce)
		if attemptContextErr != nil {
			continue
		}
		if activationErr != nil {
			if errors.Is(
				activationErr,
				ErrInitialAdminTOTPEnrollmentStoreUnavailable,
			) {
				continue
			}
			return InitialAdminTOTPActivation{},
				ErrInitialAdminTOTPEnrollmentUnavailable
		}
		return service.mapActivationResult(command, result)
	}
	return InitialAdminTOTPActivation{},
		ErrInitialAdminTOTPEnrollmentUnavailable
}

func (service *InitialAdminTOTPEnrollmentService) Close() error {
	if service == nil {
		return nil
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	if service.closed {
		return nil
	}
	service.secretManager.Wipe()
	service.secretManager = nil
	service.closed = true
	return nil
}

func (service *InitialAdminTOTPEnrollmentService) envelopeMatchesPreparationLocked(
	preparation *InitialAdminTOTPEnrollmentPreparation,
) bool {
	decrypted, err := service.secretManager.Decrypt(
		preparation.envelope,
		MFASecretBinding{
			UserID:      preparation.UserID,
			MFAMethodID: preparation.MFAMethodID,
		},
	)
	if err != nil {
		wipeInitialAdminTOTPEnrollmentBytes(decrypted)
		return false
	}
	defer wipeInitialAdminTOTPEnrollmentBytes(decrypted)
	if len(decrypted) != len(preparation.Secret) {
		return false
	}
	return subtle.ConstantTimeCompare(decrypted, preparation.Secret) == 1
}

func (service *InitialAdminTOTPEnrollmentService) mapActivationResult(
	command initialAdminTOTPEnrollmentActivationCommand,
	result initialAdminTOTPEnrollmentActivationResult,
) (InitialAdminTOTPActivation, error) {
	switch result.Status {
	case initialAdminTOTPEnrollmentActivationStatusActivated:
		if !activationResultMatchesCommand(command, result) ||
			result.CredentialVersion != command.ExpectedCredentialVersion+1 {
			return InitialAdminTOTPActivation{},
				ErrInitialAdminTOTPEnrollmentUnavailable
		}
		return InitialAdminTOTPActivation{
			UserID:            result.UserID,
			MFAMethodID:       result.MethodID,
			CredentialVersion: result.CredentialVersion,
			ActivatedAt:       result.ActivatedAt.UTC(),
		}, nil
	case initialAdminTOTPEnrollmentLoadStatusAlreadyActivated:
		if !activationResultMatchesCommand(command, result) ||
			result.CredentialVersion <= command.ExpectedCredentialVersion {
			return InitialAdminTOTPActivation{},
				ErrInitialAdminTOTPEnrollmentUnavailable
		}
		return InitialAdminTOTPActivation{
			UserID:            result.UserID,
			MFAMethodID:       result.MethodID,
			CredentialVersion: result.CredentialVersion,
			ActivatedAt:       result.ActivatedAt.UTC(),
			IdempotentReplay:  true,
		}, nil
	case initialAdminTOTPEnrollmentActivationStatusIdempotency:
		return InitialAdminTOTPActivation{},
			ErrInitialAdminTOTPIdempotencyConflict
	case initialAdminTOTPEnrollmentLoadStatusAlreadyEnrolled:
		return InitialAdminTOTPActivation{}, ErrInitialAdminTOTPAlreadyEnrolled
	case initialAdminTOTPEnrollmentActivationStatusStale:
		return InitialAdminTOTPActivation{}, ErrInitialAdminTOTPStaleCredential
	case initialAdminTOTPEnrollmentLoadStatusUserNotActive:
		return InitialAdminTOTPActivation{}, ErrInitialAdminTOTPUserNotActive
	case initialAdminTOTPEnrollmentLoadStatusBindingInvalid:
		return InitialAdminTOTPActivation{}, ErrInitialAdminTOTPBindingInvalid
	case initialAdminTOTPEnrollmentActivationStatusConflict:
		return InitialAdminTOTPActivation{}, ErrInitialAdminTOTPActivationConflict
	case initialAdminTOTPEnrollmentLoadStatusUnavailable:
		return InitialAdminTOTPActivation{}, ErrInitialAdminTOTPNotInitialized
	case initialAdminTOTPEnrollmentActivationStatusInvalid:
		return InitialAdminTOTPActivation{}, ErrInitialAdminTOTPActivationRejected
	default:
		return InitialAdminTOTPActivation{},
			ErrInitialAdminTOTPEnrollmentUnavailable
	}
}

func (service *InitialAdminTOTPEnrollmentService) usableLocked() bool {
	return service != nil &&
		!service.closed &&
		!isNilAuthValue(service.store) &&
		service.secretManager != nil &&
		service.totp != nil &&
		service.verifyEnvelope != nil
}

func validInitialAdminTOTPEnrollmentOptions(
	options InitialAdminTOTPEnrollmentOptions,
) bool {
	return options.DatabaseTimeout >=
		minInitialAdminTOTPEnrollmentDatabaseTimeout &&
		options.DatabaseTimeout <=
			maxInitialAdminTOTPEnrollmentDatabaseTimeout &&
		options.DatabaseTimeout%time.Millisecond == 0 &&
		options.ActivationAttempts >= 1 &&
		options.ActivationAttempts <= maxInitialAdminTOTPActivationAttempts
}

func managerUsableForInitialAdminTOTPEnrollment(
	manager *MFASecretManager,
) bool {
	if manager == nil {
		return false
	}
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	return !manager.closed &&
		len(manager.key) == MFASecretEncryptionKeySize &&
		manager.keyVersion >= 1
}

func fixedInitialAdminTOTPProfile(totp *TOTP) bool {
	return totp != nil &&
		totp.digits == DefaultTOTPDigits &&
		totp.periodSeconds == int64(DefaultTOTPPeriod/time.Second) &&
		totp.window == 1 &&
		totp.clock != nil
}

func verifyInitialAdminTOTPEnvelope(
	manager *MFASecretManager,
	envelope MFASecretEnvelope,
	binding MFASecretBinding,
	secret []byte,
) bool {
	if manager == nil || !validTOTPSecret(secret) {
		return false
	}
	plaintext, err := manager.Decrypt(envelope, binding)
	if err != nil {
		wipeInitialAdminTOTPEnrollmentBytes(plaintext)
		return false
	}
	defer wipeInitialAdminTOTPEnrollmentBytes(plaintext)
	return len(plaintext) == len(secret) &&
		subtle.ConstantTimeCompare(plaintext, secret) == 1
}

func validInitialAdminTOTPEnrollmentPreparation(
	preparation *InitialAdminTOTPEnrollmentPreparation,
) bool {
	return preparation != nil &&
		!preparation.closed &&
		isCanonicalUUIDv7(preparation.UserID) &&
		validInitialAdminTOTPEnrollmentEmail(preparation.Email) &&
		isCanonicalUUIDv7(preparation.MFAMethodID) &&
		preparation.CredentialVersion >= 1 &&
		preparation.CredentialVersion < math.MaxInt64 &&
		validTOTPSecret(preparation.Secret) &&
		len(preparation.envelope.Ciphertext) >=
			MinTOTPSecretSize+mfaSecretTagSize &&
		len(preparation.envelope.Ciphertext) <=
			MaxTOTPSecretSize+mfaSecretTagSize &&
		len(preparation.envelope.Nonce) == MFASecretNonceSize &&
		preparation.envelope.KeyVersion >= 1
}

func activationResultMatchesCommand(
	command initialAdminTOTPEnrollmentActivationCommand,
	result initialAdminTOTPEnrollmentActivationResult,
) bool {
	return result.UserID != "" &&
		result.UserID == command.ExpectedUserID &&
		result.MethodID == command.MethodID &&
		result.CredentialVersion >= 1 &&
		!result.ActivatedAt.IsZero()
}

func mapInitialAdminTOTPEnrollmentLoadStatus(status string) error {
	switch status {
	case initialAdminTOTPEnrollmentLoadStatusUnavailable:
		return ErrInitialAdminTOTPNotInitialized
	case initialAdminTOTPEnrollmentLoadStatusUserNotActive:
		return ErrInitialAdminTOTPUserNotActive
	case initialAdminTOTPEnrollmentLoadStatusBindingInvalid:
		return ErrInitialAdminTOTPBindingInvalid
	case initialAdminTOTPEnrollmentLoadStatusAlreadyEnrolled:
		return ErrInitialAdminTOTPAlreadyEnrolled
	case initialAdminTOTPEnrollmentLoadStatusAlreadyActivated:
		return ErrInitialAdminTOTPAlreadyActivated
	default:
		return ErrInitialAdminTOTPEnrollmentUnavailable
	}
}

func cloneInitialAdminTOTPEnrollmentActivationCommand(
	command initialAdminTOTPEnrollmentActivationCommand,
) initialAdminTOTPEnrollmentActivationCommand {
	return initialAdminTOTPEnrollmentActivationCommand{
		ExpectedUserID:            command.ExpectedUserID,
		MethodID:                  command.MethodID,
		ExpectedCredentialVersion: command.ExpectedCredentialVersion,
		Envelope: MFASecretEnvelope{
			Ciphertext: append([]byte(nil), command.Envelope.Ciphertext...),
			Nonce:      append([]byte(nil), command.Envelope.Nonce...),
			KeyVersion: command.Envelope.KeyVersion,
		},
		VerifiedTimestep: command.VerifiedTimestep,
	}
}

func wipeInitialAdminTOTPEnrollmentBytes(buffer []byte) {
	for index := range buffer {
		buffer[index] = 0
	}
}
