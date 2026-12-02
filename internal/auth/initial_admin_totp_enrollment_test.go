package auth

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	testInitialAdminTOTPUserID      = "019fa901-1234-7123-8123-1234567890ab"
	testInitialAdminTOTPOtherUserID = "019fa902-1234-7123-8123-1234567890ab"
	testInitialAdminTOTPEmail       = "initial-admin@example.com"
)

func TestInitialAdminTOTPEnrollmentPrepareAndActivate(t *testing.T) {
	fixture := newInitialAdminTOTPEnrollmentFixture(t)
	preparation, err := fixture.service.Prepare(context.Background())
	if err != nil {
		t.Fatalf("Prepare() error = %v", err)
	}
	if preparation.UserID != testInitialAdminTOTPUserID ||
		preparation.Email != testInitialAdminTOTPEmail ||
		!isCanonicalUUIDv7(preparation.MFAMethodID) ||
		preparation.CredentialVersion != 3 ||
		len(preparation.Secret) != DefaultTOTPSecretSize ||
		preparation.closed {
		t.Fatalf("preparation = %#v", preparation)
	}

	plaintext, err := fixture.manager.Decrypt(
		preparation.envelope,
		MFASecretBinding{
			UserID:      preparation.UserID,
			MFAMethodID: preparation.MFAMethodID,
		},
	)
	if err != nil {
		t.Fatalf("decrypt preparation: %v", err)
	}
	if !bytes.Equal(plaintext, preparation.Secret) {
		t.Fatal("encrypted envelope did not bind the prepared secret")
	}
	wipeInitialAdminTOTPEnrollmentBytes(plaintext)

	code, timestep, err := fixture.totp.Code(preparation.Secret)
	if err != nil {
		t.Fatalf("Code() error = %v", err)
	}
	secretAlias := preparation.Secret
	ciphertextAlias := preparation.envelope.Ciphertext
	nonceAlias := preparation.envelope.Nonce
	methodID := preparation.MFAMethodID

	activation, err := fixture.service.Activate(
		context.Background(),
		preparation,
		code,
	)
	if err != nil {
		t.Fatalf("Activate() error = %v", err)
	}
	if activation.UserID != testInitialAdminTOTPUserID ||
		activation.MFAMethodID != methodID ||
		activation.CredentialVersion != 4 ||
		!activation.ActivatedAt.Equal(fixture.now) ||
		activation.IdempotentReplay {
		t.Fatalf("activation = %#v", activation)
	}
	if len(fixture.store.commands) != 1 ||
		fixture.store.commands[0].VerifiedTimestep != timestep ||
		fixture.store.commands[0].ExpectedUserID !=
			testInitialAdminTOTPUserID ||
		fixture.store.commands[0].MethodID != methodID {
		t.Fatalf("commands = %#v", fixture.store.commands)
	}
	assertInitialAdminTOTPPreparationWiped(
		t,
		preparation,
		secretAlias,
		ciphertextAlias,
		nonceAlias,
	)
}

func TestInitialAdminTOTPEnrollmentPrepareRoundTripFailureWipesEverything(
	t *testing.T,
) {
	fixture := newInitialAdminTOTPEnrollmentFixture(t)
	var (
		capturedCiphertext []byte
		capturedNonce      []byte
		capturedSecret     []byte
	)
	fixture.service.verifyEnvelope = func(
		_ *MFASecretManager,
		envelope MFASecretEnvelope,
		_ MFASecretBinding,
		secret []byte,
	) bool {
		capturedCiphertext = envelope.Ciphertext
		capturedNonce = envelope.Nonce
		capturedSecret = secret
		return false
	}
	preparation, err := fixture.service.Prepare(context.Background())
	if preparation != nil ||
		!errors.Is(err, ErrInitialAdminTOTPEnrollmentUnavailable) ||
		!allInitialAdminTOTPBytesZero(capturedCiphertext) ||
		!allInitialAdminTOTPBytesZero(capturedNonce) ||
		!allInitialAdminTOTPBytesZero(capturedSecret) {
		t.Fatalf(
			"preparation=%#v ciphertext=%x nonce=%x secret=%x error=%v",
			preparation,
			capturedCiphertext,
			capturedNonce,
			capturedSecret,
			err,
		)
	}
}

func TestInitialAdminTOTPEnvelopeRoundTripRejectsBindingKeyAndVersionChanges(
	t *testing.T,
) {
	fixture := newInitialAdminTOTPEnrollmentFixture(t)
	preparation, err := fixture.service.Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = preparation.Close() })
	binding := MFASecretBinding{
		UserID:      preparation.UserID,
		MFAMethodID: preparation.MFAMethodID,
	}
	if !verifyInitialAdminTOTPEnvelope(
		fixture.manager,
		preparation.envelope,
		binding,
		preparation.Secret,
	) {
		t.Fatal("valid round trip was rejected")
	}

	wrongBinding := binding
	wrongBinding.UserID = testInitialAdminTOTPOtherUserID
	if verifyInitialAdminTOTPEnvelope(
		fixture.manager,
		preparation.envelope,
		wrongBinding,
		preparation.Secret,
	) {
		t.Fatal("wrong user binding passed the round trip")
	}

	wrongVersion := cloneMFASecretEnvelope(preparation.envelope)
	wrongVersion.KeyVersion++
	if verifyInitialAdminTOTPEnvelope(
		fixture.manager,
		wrongVersion,
		binding,
		preparation.Secret,
	) {
		t.Fatal("wrong envelope version passed the round trip")
	}
	wipeInitialAdminTOTPEnrollmentBytes(wrongVersion.Ciphertext)
	wipeInitialAdminTOTPEnrollmentBytes(wrongVersion.Nonce)

	otherManager, err := NewMFASecretManager(
		bytes.Repeat([]byte{0x42}, MFASecretEncryptionKeySize),
		preparation.envelope.KeyVersion,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer otherManager.Wipe()
	if verifyInitialAdminTOTPEnvelope(
		otherManager,
		preparation.envelope,
		binding,
		preparation.Secret,
	) {
		t.Fatal("wrong encryption key passed the round trip")
	}
}

func TestInitialAdminTOTPEnrollmentWrongCodeDoesNotReachDatabase(
	t *testing.T,
) {
	fixture := newInitialAdminTOTPEnrollmentFixture(t)
	preparation, err := fixture.service.Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = preparation.Close() })
	correctCode, _, err := fixture.totp.Code(preparation.Secret)
	if err != nil {
		t.Fatal(err)
	}
	wrongCode := "000000"
	if wrongCode == correctCode {
		wrongCode = "000001"
	}

	activation, err := fixture.service.Activate(
		context.Background(),
		preparation,
		wrongCode,
	)
	if activation != (InitialAdminTOTPActivation{}) ||
		!errors.Is(err, ErrInitialAdminTOTPInvalidCode) ||
		len(fixture.store.commands) != 0 ||
		preparation.closed ||
		allInitialAdminTOTPBytesZero(preparation.Secret) {
		t.Fatalf(
			"activation=%#v calls=%d closed=%v error=%v",
			activation,
			len(fixture.store.commands),
			preparation.closed,
			err,
		)
	}

	if _, err := fixture.service.Activate(
		context.Background(),
		preparation,
		correctCode,
	); err != nil {
		t.Fatalf("retry with correct code: %v", err)
	}
	if len(fixture.store.commands) != 1 || !preparation.closed {
		t.Fatalf(
			"calls=%d closed=%v",
			len(fixture.store.commands),
			preparation.closed,
		)
	}
}

func TestInitialAdminTOTPEnrollmentUsesExactWindowTimestep(t *testing.T) {
	for _, offset := range []int{-1, 0, 1} {
		t.Run(strconv.Itoa(offset), func(t *testing.T) {
			fixture := newInitialAdminTOTPEnrollmentFixture(t)
			preparation, err := fixture.service.Prepare(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			code, expectedTimestep, err := fixture.totp.CodeAt(
				preparation.Secret,
				fixture.now.Add(time.Duration(offset)*DefaultTOTPPeriod),
			)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fixture.service.Activate(
				context.Background(),
				preparation,
				code,
			); err != nil {
				t.Fatalf("Activate(offset %d) error = %v", offset, err)
			}
			if len(fixture.store.commands) != 1 ||
				fixture.store.commands[0].VerifiedTimestep !=
					expectedTimestep {
				t.Fatalf(
					"command = %#v; want timestep %d",
					fixture.store.commands,
					expectedTimestep,
				)
			}
		})
	}
}

func TestInitialAdminTOTPEnrollmentRetriesOnlyUncertainDatabaseErrors(
	t *testing.T,
) {
	fixture := newInitialAdminTOTPEnrollmentFixture(t)
	fixture.store.activationErrors = []error{
		errors.Join(
			ErrInitialAdminTOTPEnrollmentStoreUnavailable,
			errors.New("SENSITIVE_DATABASE_DETAIL"),
		),
		nil,
	}
	fixture.store.activationResults = []initialAdminTOTPEnrollmentActivationResult{
		{},
		fullInitialAdminTOTPActivationResult(
			initialAdminTOTPEnrollmentLoadStatusAlreadyActivated,
			fixture.now,
		),
	}
	preparation, err := fixture.service.Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := fixture.totp.Code(preparation.Secret)
	if err != nil {
		t.Fatal(err)
	}

	activation, err := fixture.service.Activate(
		context.Background(),
		preparation,
		code,
	)
	if err != nil ||
		!activation.IdempotentReplay ||
		len(fixture.store.commands) != 2 {
		t.Fatalf(
			"activation=%#v calls=%d error=%v",
			activation,
			len(fixture.store.commands),
			err,
		)
	}
	first := fixture.store.commands[0]
	second := fixture.store.commands[1]
	if first.ExpectedUserID != second.ExpectedUserID ||
		first.MethodID != second.MethodID ||
		first.ExpectedCredentialVersion != second.ExpectedCredentialVersion ||
		first.VerifiedTimestep != second.VerifiedTimestep ||
		first.Envelope.KeyVersion != second.Envelope.KeyVersion ||
		!bytes.Equal(first.Envelope.Ciphertext, second.Envelope.Ciphertext) ||
		!bytes.Equal(first.Envelope.Nonce, second.Envelope.Nonce) {
		t.Fatal("uncertain retry changed the method, timestep, or envelope")
	}
}

func TestInitialAdminTOTPEnrollmentBoundsUncertainRetriesAndHidesErrors(
	t *testing.T,
) {
	fixture := newInitialAdminTOTPEnrollmentFixture(t)
	fixture.store.activationErrors = []error{
		errors.Join(
			ErrInitialAdminTOTPEnrollmentStoreUnavailable,
			errors.New("SENSITIVE_DATABASE_DETAIL"),
		),
		errors.Join(
			ErrInitialAdminTOTPEnrollmentStoreUnavailable,
			errors.New("SENSITIVE_DATABASE_DETAIL"),
		),
	}
	preparation, err := fixture.service.Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := fixture.totp.Code(preparation.Secret)
	if err != nil {
		t.Fatal(err)
	}
	secretAlias := preparation.Secret
	ciphertextAlias := preparation.envelope.Ciphertext
	nonceAlias := preparation.envelope.Nonce

	activation, err := fixture.service.Activate(
		context.Background(),
		preparation,
		code,
	)
	if activation != (InitialAdminTOTPActivation{}) ||
		!errors.Is(err, ErrInitialAdminTOTPEnrollmentUnavailable) ||
		strings.Contains(err.Error(), "SENSITIVE_DATABASE_DETAIL") ||
		len(fixture.store.commands) !=
			DefaultInitialAdminTOTPActivationAttempts {
		t.Fatalf(
			"activation=%#v calls=%d error=%v",
			activation,
			len(fixture.store.commands),
			err,
		)
	}
	assertInitialAdminTOTPPreparationWiped(
		t,
		preparation,
		secretAlias,
		ciphertextAlias,
		nonceAlias,
	)
}

func TestInitialAdminTOTPEnrollmentDoesNotRetryDeterministicStoreErrors(
	t *testing.T,
) {
	fixture := newInitialAdminTOTPEnrollmentFixture(t)
	fixture.store.activationErrors = []error{
		ErrInvalidInitialAdminTOTPEnrollmentCommand,
	}
	preparation, err := fixture.service.Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := fixture.totp.Code(preparation.Secret)
	if err != nil {
		t.Fatal(err)
	}
	_, err = fixture.service.Activate(
		context.Background(),
		preparation,
		code,
	)
	if !errors.Is(err, ErrInitialAdminTOTPEnrollmentUnavailable) ||
		len(fixture.store.commands) != 1 ||
		!preparation.closed {
		t.Fatalf(
			"calls=%d closed=%v error=%v",
			len(fixture.store.commands),
			preparation.closed,
			err,
		)
	}
}

func TestInitialAdminTOTPEnrollmentExplicitOutcomesDoNotRetry(t *testing.T) {
	tests := []struct {
		status string
		err    error
	}{
		{
			status: initialAdminTOTPEnrollmentActivationStatusIdempotency,
			err:    ErrInitialAdminTOTPIdempotencyConflict,
		},
		{
			status: initialAdminTOTPEnrollmentLoadStatusAlreadyEnrolled,
			err:    ErrInitialAdminTOTPAlreadyEnrolled,
		},
		{
			status: initialAdminTOTPEnrollmentActivationStatusStale,
			err:    ErrInitialAdminTOTPStaleCredential,
		},
		{
			status: initialAdminTOTPEnrollmentLoadStatusUserNotActive,
			err:    ErrInitialAdminTOTPUserNotActive,
		},
		{
			status: initialAdminTOTPEnrollmentLoadStatusBindingInvalid,
			err:    ErrInitialAdminTOTPBindingInvalid,
		},
		{
			status: initialAdminTOTPEnrollmentActivationStatusConflict,
			err:    ErrInitialAdminTOTPActivationConflict,
		},
		{
			status: initialAdminTOTPEnrollmentLoadStatusUnavailable,
			err:    ErrInitialAdminTOTPNotInitialized,
		},
		{
			status: initialAdminTOTPEnrollmentActivationStatusInvalid,
			err:    ErrInitialAdminTOTPActivationRejected,
		},
	}

	for _, test := range tests {
		t.Run(test.status, func(t *testing.T) {
			fixture := newInitialAdminTOTPEnrollmentFixture(t)
			fixture.store.activationResults = []initialAdminTOTPEnrollmentActivationResult{
				activationResultForInitialAdminTOTPStatus(test.status, fixture.now),
			}
			preparation, err := fixture.service.Prepare(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			code, _, err := fixture.totp.Code(preparation.Secret)
			if err != nil {
				t.Fatal(err)
			}
			activation, err := fixture.service.Activate(
				context.Background(),
				preparation,
				code,
			)
			if activation != (InitialAdminTOTPActivation{}) ||
				!errors.Is(err, test.err) ||
				len(fixture.store.commands) != 1 ||
				!preparation.closed {
				t.Fatalf(
					"activation=%#v calls=%d error=%v",
					activation,
					len(fixture.store.commands),
					err,
				)
			}
		})
	}
}

func TestInitialAdminTOTPEnrollmentFailsClosedOnActivationIdentityConfusion(
	t *testing.T,
) {
	fixture := newInitialAdminTOTPEnrollmentFixture(t)
	result := fullInitialAdminTOTPActivationResult(
		initialAdminTOTPEnrollmentActivationStatusActivated,
		fixture.now,
	)
	result.UserID = testInitialAdminTOTPOtherUserID
	fixture.store.activationResults =
		[]initialAdminTOTPEnrollmentActivationResult{result}
	preparation, err := fixture.service.Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	code, _, err := fixture.totp.Code(preparation.Secret)
	if err != nil {
		t.Fatal(err)
	}
	_, err = fixture.service.Activate(
		context.Background(),
		preparation,
		code,
	)
	if !errors.Is(err, ErrInitialAdminTOTPEnrollmentUnavailable) ||
		len(fixture.store.commands) != 1 ||
		!preparation.closed {
		t.Fatalf(
			"calls=%d closed=%v error=%v",
			len(fixture.store.commands),
			preparation.closed,
			err,
		)
	}
}

func TestInitialAdminTOTPEnrollmentPrepareMapsStatusMatrix(t *testing.T) {
	tests := []struct {
		status string
		err    error
	}{
		{
			status: initialAdminTOTPEnrollmentLoadStatusUnavailable,
			err:    ErrInitialAdminTOTPNotInitialized,
		},
		{
			status: initialAdminTOTPEnrollmentLoadStatusUserNotActive,
			err:    ErrInitialAdminTOTPUserNotActive,
		},
		{
			status: initialAdminTOTPEnrollmentLoadStatusBindingInvalid,
			err:    ErrInitialAdminTOTPBindingInvalid,
		},
		{
			status: initialAdminTOTPEnrollmentLoadStatusAlreadyEnrolled,
			err:    ErrInitialAdminTOTPAlreadyEnrolled,
		},
		{
			status: initialAdminTOTPEnrollmentLoadStatusAlreadyActivated,
			err:    ErrInitialAdminTOTPAlreadyActivated,
		},
	}
	for _, test := range tests {
		t.Run(test.status, func(t *testing.T) {
			fixture := newInitialAdminTOTPEnrollmentFixture(t)
			if test.status == initialAdminTOTPEnrollmentLoadStatusUnavailable {
				fixture.store.loadResult =
					initialAdminTOTPEnrollmentLoadResult{
						Status: test.status,
					}
			} else {
				fixture.store.loadResult.Status = test.status
			}
			preparation, err := fixture.service.Prepare(context.Background())
			if preparation != nil || !errors.Is(err, test.err) {
				t.Fatalf("preparation=%#v error=%v", preparation, err)
			}
		})
	}
}

func TestInitialAdminTOTPEnrollmentRejectsTamperedPreparationAndWipes(
	t *testing.T,
) {
	tests := []struct {
		name   string
		tamper func(*InitialAdminTOTPEnrollmentPreparation)
	}{
		{
			name: "secret",
			tamper: func(preparation *InitialAdminTOTPEnrollmentPreparation) {
				preparation.Secret[0] ^= 0xff
			},
		},
		{
			name: "ciphertext",
			tamper: func(preparation *InitialAdminTOTPEnrollmentPreparation) {
				preparation.envelope.Ciphertext[0] ^= 0xff
			},
		},
		{
			name: "method binding",
			tamper: func(preparation *InitialAdminTOTPEnrollmentPreparation) {
				preparation.MFAMethodID =
					"019fa903-1234-7123-8123-1234567890ab"
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := newInitialAdminTOTPEnrollmentFixture(t)
			preparation, err := fixture.service.Prepare(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			code, _, err := fixture.totp.Code(preparation.Secret)
			if err != nil {
				t.Fatal(err)
			}
			test.tamper(preparation)
			secretAlias := preparation.Secret
			ciphertextAlias := preparation.envelope.Ciphertext
			nonceAlias := preparation.envelope.Nonce

			_, err = fixture.service.Activate(
				context.Background(),
				preparation,
				code,
			)
			if !errors.Is(err, ErrInitialAdminTOTPEnrollmentUnavailable) ||
				len(fixture.store.commands) != 0 {
				t.Fatalf(
					"calls=%d error=%v",
					len(fixture.store.commands),
					err,
				)
			}
			assertInitialAdminTOTPPreparationWiped(
				t,
				preparation,
				secretAlias,
				ciphertextAlias,
				nonceAlias,
			)
		})
	}
}

func TestInitialAdminTOTPEnrollmentCloseWipesSecretsAndServiceKey(
	t *testing.T,
) {
	fixture := newInitialAdminTOTPEnrollmentFixture(t)
	preparation, err := fixture.service.Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	secretAlias := preparation.Secret
	ciphertextAlias := preparation.envelope.Ciphertext
	nonceAlias := preparation.envelope.Nonce
	if err := preparation.Close(); err != nil {
		t.Fatal(err)
	}
	if err := preparation.Close(); err != nil {
		t.Fatal(err)
	}
	assertInitialAdminTOTPPreparationWiped(
		t,
		preparation,
		secretAlias,
		ciphertextAlias,
		nonceAlias,
	)

	manager := fixture.manager
	if err := fixture.service.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fixture.service.Close(); err != nil {
		t.Fatal(err)
	}
	if !manager.closed ||
		manager.key != nil ||
		!fixture.service.closed ||
		fixture.service.secretManager != nil {
		t.Fatalf("manager=%#v service=%#v", manager, fixture.service)
	}
	if preparation, err := fixture.service.Prepare(context.Background()); preparation != nil ||
		!errors.Is(err, ErrInitialAdminTOTPEnrollmentUnavailable) {
		t.Fatalf("Prepare after Close = %#v, %v", preparation, err)
	}
}

func TestInitialAdminTOTPEnrollmentContextAndConfigurationValidation(
	t *testing.T,
) {
	fixture := newInitialAdminTOTPEnrollmentFixture(t)
	cancelledContext, cancel := context.WithCancel(context.Background())
	cancel()
	if preparation, err := fixture.service.Prepare(cancelledContext); preparation != nil ||
		!errors.Is(err, ErrInitialAdminTOTPEnrollmentUnavailable) ||
		fixture.store.loadCalls != 0 {
		t.Fatalf("Prepare(cancelled) = %#v, %v", preparation, err)
	}
	if preparation, err := (*InitialAdminTOTPEnrollmentService)(nil).
		Prepare(context.Background()); preparation != nil ||
		!errors.Is(err, ErrInitialAdminTOTPEnrollmentUnavailable) {
		t.Fatalf("nil Prepare = %#v, %v", preparation, err)
	}

	key := bytes.Repeat([]byte{0x51}, MFASecretEncryptionKeySize)
	defer wipeInitialAdminTOTPEnrollmentBytes(key)
	service, err := NewInitialAdminTOTPEnrollmentService(
		fixture.store,
		key,
		8,
		DefaultInitialAdminTOTPEnrollmentOptions(),
	)
	if err != nil || service == nil ||
		service.secretManager == nil ||
		service.secretManager.keyVersion != 8 ||
		!fixedInitialAdminTOTPProfile(service.totp) {
		t.Fatalf("production service=%#v error=%v", service, err)
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}

	if service, err := NewPostgresInitialAdminTOTPEnrollmentService(
		nil,
		key,
		1,
		DefaultInitialAdminTOTPEnrollmentOptions(),
	); service != nil ||
		!errors.Is(err, ErrInvalidInitialAdminTOTPEnrollmentServiceConfig) {
		t.Fatalf("nil-pool service=%#v error=%v", service, err)
	}

	for _, options := range []InitialAdminTOTPEnrollmentOptions{
		{},
		{
			DatabaseTimeout:    time.Second - time.Millisecond,
			ActivationAttempts: 1,
		},
		{
			DatabaseTimeout:    time.Second + time.Microsecond,
			ActivationAttempts: 1,
		},
		{
			DatabaseTimeout:    16 * time.Second,
			ActivationAttempts: 1,
		},
		{
			DatabaseTimeout:    time.Second,
			ActivationAttempts: 0,
		},
		{
			DatabaseTimeout:    time.Second,
			ActivationAttempts: 4,
		},
	} {
		service, err := NewInitialAdminTOTPEnrollmentService(
			fixture.store,
			key,
			1,
			options,
		)
		if service != nil ||
			!errors.Is(
				err,
				ErrInvalidInitialAdminTOTPEnrollmentServiceConfig,
			) {
			t.Fatalf("service=%#v options=%#v error=%v", service, options, err)
		}
	}

	var typedNilStore *initialAdminTOTPEnrollmentStoreStub
	service, err = NewInitialAdminTOTPEnrollmentService(
		typedNilStore,
		key,
		1,
		DefaultInitialAdminTOTPEnrollmentOptions(),
	)
	if service != nil ||
		!errors.Is(err, ErrInvalidInitialAdminTOTPEnrollmentServiceConfig) {
		t.Fatalf("typed-nil service=%#v error=%v", service, err)
	}
	service, err = NewInitialAdminTOTPEnrollmentService(
		fixture.store,
		key[:MFASecretEncryptionKeySize-1],
		1,
		DefaultInitialAdminTOTPEnrollmentOptions(),
	)
	if service != nil ||
		!errors.Is(err, ErrInvalidInitialAdminTOTPEnrollmentServiceConfig) {
		t.Fatalf("short-key service=%#v error=%v", service, err)
	}
}

func TestInitialAdminTOTPEnrollmentAppliesDatabaseTimeout(t *testing.T) {
	fixture := newInitialAdminTOTPEnrollmentFixture(t)
	fixture.store.inspectLoadContext = func(ctx context.Context) {
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Error("load context had no deadline")
			return
		}
		remaining := time.Until(deadline)
		if remaining <= 0 || remaining > 2*time.Second {
			t.Errorf("load deadline remaining = %v", remaining)
		}
	}
	fixture.service.databaseTimeout = 2 * time.Second
	preparation, err := fixture.service.Prepare(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_ = preparation.Close()
}

type initialAdminTOTPEnrollmentFixture struct {
	now     time.Time
	store   *initialAdminTOTPEnrollmentStoreStub
	manager *MFASecretManager
	totp    *TOTP
	service *InitialAdminTOTPEnrollmentService
}

func newInitialAdminTOTPEnrollmentFixture(
	t *testing.T,
) initialAdminTOTPEnrollmentFixture {
	t.Helper()
	now := time.Unix(1_800_000_000, 0).UTC()
	store := &initialAdminTOTPEnrollmentStoreStub{
		loadResult: initialAdminTOTPEnrollmentLoadResult{
			Status:               initialAdminTOTPEnrollmentLoadStatusReady,
			UserID:               testInitialAdminTOTPUserID,
			Email:                testInitialAdminTOTPEmail,
			CredentialVersion:    3,
			HasUserID:            true,
			HasEmail:             true,
			HasCredentialVersion: true,
		},
	}
	manager, err := NewMFASecretManager(
		bytes.Repeat([]byte{0x41}, MFASecretEncryptionKeySize),
		7,
	)
	if err != nil {
		t.Fatalf("manager: %v", err)
	}
	t.Cleanup(manager.Wipe)
	totp, err := NewTOTP(TOTPOptions{
		Digits: DefaultTOTPDigits,
		Period: DefaultTOTPPeriod,
		Window: 1,
		Clock:  TOTPClockFunc(func() time.Time { return now }),
	})
	if err != nil {
		t.Fatalf("TOTP: %v", err)
	}
	service, err := newInitialAdminTOTPEnrollmentService(
		store,
		manager,
		totp,
		DefaultInitialAdminTOTPEnrollmentOptions(),
	)
	if err != nil {
		t.Fatalf("service: %v", err)
	}
	t.Cleanup(func() { _ = service.Close() })
	return initialAdminTOTPEnrollmentFixture{
		now:     now,
		store:   store,
		manager: manager,
		totp:    totp,
		service: service,
	}
}

type initialAdminTOTPEnrollmentStoreStub struct {
	loadResult               initialAdminTOTPEnrollmentLoadResult
	loadErr                  error
	loadCalls                int
	inspectLoadContext       func(context.Context)
	activationResults        []initialAdminTOTPEnrollmentActivationResult
	activationErrors         []error
	commands                 []initialAdminTOTPEnrollmentActivationCommand
	inspectActivationContext func(context.Context)
}

func (store *initialAdminTOTPEnrollmentStoreStub) loadInitialAdminTOTPEnrollment(
	ctx context.Context,
) (initialAdminTOTPEnrollmentLoadResult, error) {
	store.loadCalls++
	if store.inspectLoadContext != nil {
		store.inspectLoadContext(ctx)
	}
	return store.loadResult, store.loadErr
}

func (store *initialAdminTOTPEnrollmentStoreStub) activateInitialAdminTOTP(
	ctx context.Context,
	command initialAdminTOTPEnrollmentActivationCommand,
) (initialAdminTOTPEnrollmentActivationResult, error) {
	if store.inspectActivationContext != nil {
		store.inspectActivationContext(ctx)
	}
	store.commands = append(
		store.commands,
		cloneInitialAdminTOTPEnrollmentActivationCommand(command),
	)
	index := len(store.commands) - 1
	var err error
	if index < len(store.activationErrors) {
		err = store.activationErrors[index]
	}
	if index < len(store.activationResults) {
		return bindInitialAdminTOTPActivationResult(
			store.activationResults[index],
			command,
		), err
	}
	return bindInitialAdminTOTPActivationResult(
		fullInitialAdminTOTPActivationResult(
			initialAdminTOTPEnrollmentActivationStatusActivated,
			time.Unix(1_800_000_000, 0).UTC(),
		),
		command,
	), err
}

func bindInitialAdminTOTPActivationResult(
	result initialAdminTOTPEnrollmentActivationResult,
	command initialAdminTOTPEnrollmentActivationCommand,
) initialAdminTOTPEnrollmentActivationResult {
	if result.HasUserID && result.UserID == testInitialAdminTOTPUserID {
		result.UserID = command.ExpectedUserID
	}
	if result.HasMethodID {
		result.MethodID = command.MethodID
	}
	if result.HasCredentialVersion &&
		result.Status == initialAdminTOTPEnrollmentActivationStatusActivated {
		result.CredentialVersion =
			command.ExpectedCredentialVersion + 1
	}
	if result.HasCredentialVersion &&
		result.Status == initialAdminTOTPEnrollmentLoadStatusAlreadyActivated {
		result.CredentialVersion =
			command.ExpectedCredentialVersion + 1
	}
	return result
}

func fullInitialAdminTOTPActivationResult(
	status string,
	at time.Time,
) initialAdminTOTPEnrollmentActivationResult {
	return initialAdminTOTPEnrollmentActivationResult{
		Status:               status,
		UserID:               testInitialAdminTOTPUserID,
		MethodID:             "019fa904-1234-7123-8123-1234567890ab",
		CredentialVersion:    4,
		ActivatedAt:          at,
		HasUserID:            true,
		HasMethodID:          true,
		HasCredentialVersion: true,
		HasActivatedAt:       true,
	}
}

func activationResultForInitialAdminTOTPStatus(
	status string,
	at time.Time,
) initialAdminTOTPEnrollmentActivationResult {
	switch status {
	case initialAdminTOTPEnrollmentActivationStatusIdempotency:
		return fullInitialAdminTOTPActivationResult(status, at)
	case initialAdminTOTPEnrollmentLoadStatusAlreadyEnrolled:
		return initialAdminTOTPEnrollmentActivationResult{
			Status:               status,
			UserID:               testInitialAdminTOTPUserID,
			CredentialVersion:    3,
			HasUserID:            true,
			HasCredentialVersion: true,
		}
	case initialAdminTOTPEnrollmentActivationStatusStale,
		initialAdminTOTPEnrollmentLoadStatusUserNotActive,
		initialAdminTOTPEnrollmentLoadStatusBindingInvalid,
		initialAdminTOTPEnrollmentActivationStatusConflict:
		return initialAdminTOTPEnrollmentActivationResult{
			Status:               status,
			UserID:               testInitialAdminTOTPUserID,
			CredentialVersion:    3,
			HasUserID:            true,
			HasCredentialVersion: true,
		}
	case initialAdminTOTPEnrollmentActivationStatusInvalid:
		return initialAdminTOTPEnrollmentActivationResult{Status: status}
	default:
		return initialAdminTOTPEnrollmentActivationResult{Status: status}
	}
}

func assertInitialAdminTOTPPreparationWiped(
	t *testing.T,
	preparation *InitialAdminTOTPEnrollmentPreparation,
	secretAlias []byte,
	ciphertextAlias []byte,
	nonceAlias []byte,
) {
	t.Helper()
	if !preparation.closed ||
		preparation.Secret != nil ||
		preparation.envelope.Ciphertext != nil ||
		preparation.envelope.Nonce != nil ||
		preparation.envelope.KeyVersion != 0 ||
		!allInitialAdminTOTPBytesZero(secretAlias) ||
		!allInitialAdminTOTPBytesZero(ciphertextAlias) ||
		!allInitialAdminTOTPBytesZero(nonceAlias) {
		t.Fatalf(
			"preparation not wiped: closed=%v secret=%x ciphertext=%x nonce=%x",
			preparation.closed,
			secretAlias,
			ciphertextAlias,
			nonceAlias,
		)
	}
}

func allInitialAdminTOTPBytesZero(buffer []byte) bool {
	for _, value := range buffer {
		if value != 0 {
			return false
		}
	}
	return true
}
