package auth

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestPostgresInitialAdminTOTPEnrollmentStoreLoadsStrictProtocol(
	t *testing.T,
) {
	queryer := &initialAdminTOTPEnrollmentQueryerStub{
		row: initialAdminTOTPEnrollmentRowFunc(func(destinations ...any) error {
			if len(destinations) != 7 {
				return errors.New("wrong load destination count")
			}
			*destinations[0].(*string) =
				initialAdminTOTPEnrollmentLoadStatusReady
			*destinations[1].(*string) = testInitialAdminTOTPUserID
			*destinations[2].(*string) = testInitialAdminTOTPEmail
			*destinations[3].(*int64) = 9
			*destinations[4].(*bool) = true
			*destinations[5].(*bool) = true
			*destinations[6].(*bool) = true
			return nil
		}),
	}
	store, err := newPostgresInitialAdminTOTPEnrollmentStore(queryer)
	if err != nil {
		t.Fatal(err)
	}
	result, err := store.loadInitialAdminTOTPEnrollment(context.Background())
	if err != nil ||
		result.Status != initialAdminTOTPEnrollmentLoadStatusReady ||
		result.UserID != testInitialAdminTOTPUserID ||
		result.Email != testInitialAdminTOTPEmail ||
		result.CredentialVersion != 9 {
		t.Fatalf("result=%#v error=%v", result, err)
	}
	if queryer.calls != 1 ||
		!strings.Contains(
			queryer.query,
			"auth.load_initial_super_admin_totp_enrollment()",
		) ||
		len(queryer.args) != 0 {
		t.Fatalf(
			"calls=%d query=%q args=%#v",
			queryer.calls,
			queryer.query,
			queryer.args,
		)
	}
}

func TestPostgresInitialAdminTOTPEnrollmentLoadStatusMatrix(t *testing.T) {
	full := initialAdminTOTPEnrollmentLoadResult{
		UserID:               testInitialAdminTOTPUserID,
		Email:                testInitialAdminTOTPEmail,
		CredentialVersion:    1,
		HasUserID:            true,
		HasEmail:             true,
		HasCredentialVersion: true,
	}
	for _, status := range []string{
		initialAdminTOTPEnrollmentLoadStatusReady,
		initialAdminTOTPEnrollmentLoadStatusUserNotActive,
		initialAdminTOTPEnrollmentLoadStatusBindingInvalid,
		initialAdminTOTPEnrollmentLoadStatusAlreadyEnrolled,
		initialAdminTOTPEnrollmentLoadStatusAlreadyActivated,
	} {
		result := full
		result.Status = status
		if !validInitialAdminTOTPEnrollmentLoadResult(result) {
			t.Errorf("valid status %q was rejected", status)
		}
	}
	if !validInitialAdminTOTPEnrollmentLoadResult(
		initialAdminTOTPEnrollmentLoadResult{
			Status: initialAdminTOTPEnrollmentLoadStatusUnavailable,
		},
	) {
		t.Fatal("zero unavailable result was rejected")
	}
}

func TestPostgresInitialAdminTOTPEnrollmentRejectsMalformedLoadProtocol(
	t *testing.T,
) {
	valid := initialAdminTOTPEnrollmentLoadResult{
		Status:               initialAdminTOTPEnrollmentLoadStatusReady,
		UserID:               testInitialAdminTOTPUserID,
		Email:                testInitialAdminTOTPEmail,
		CredentialVersion:    3,
		HasUserID:            true,
		HasEmail:             true,
		HasCredentialVersion: true,
	}
	tests := []struct {
		name   string
		mutate func(*initialAdminTOTPEnrollmentLoadResult)
	}{
		{
			name: "unknown status",
			mutate: func(result *initialAdminTOTPEnrollmentLoadResult) {
				result.Status = "READY_FUTURE"
			},
		},
		{
			name: "missing user presence",
			mutate: func(result *initialAdminTOTPEnrollmentLoadResult) {
				result.HasUserID = false
			},
		},
		{
			name: "non-v7 user",
			mutate: func(result *initialAdminTOTPEnrollmentLoadResult) {
				result.UserID =
					"019fa901-1234-6123-8123-1234567890ab"
			},
		},
		{
			name: "display-name email",
			mutate: func(result *initialAdminTOTPEnrollmentLoadResult) {
				result.Email =
					"Admin <initial-admin@example.com>"
			},
		},
		{
			name: "zero credential",
			mutate: func(result *initialAdminTOTPEnrollmentLoadResult) {
				result.CredentialVersion = 0
			},
		},
		{
			name: "unavailable with identity",
			mutate: func(result *initialAdminTOTPEnrollmentLoadResult) {
				result.Status =
					initialAdminTOTPEnrollmentLoadStatusUnavailable
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := valid
			test.mutate(&result)
			if validInitialAdminTOTPEnrollmentLoadResult(result) {
				t.Fatalf("malformed result accepted: %#v", result)
			}
		})
	}
}

func TestPostgresInitialAdminTOTPEnrollmentActivatesWithExactArguments(
	t *testing.T,
) {
	activatedAt := time.Date(
		2026,
		time.July,
		29,
		1,
		2,
		3,
		0,
		time.FixedZone("test", 8*60*60),
	)
	queryer := &initialAdminTOTPEnrollmentQueryerStub{
		row: initialAdminTOTPEnrollmentRowFunc(func(destinations ...any) error {
			if len(destinations) != 9 {
				return errors.New("wrong activation destination count")
			}
			*destinations[0].(*string) =
				initialAdminTOTPEnrollmentActivationStatusActivated
			*destinations[1].(*string) = testInitialAdminTOTPUserID
			*destinations[2].(*string) =
				"019fa905-1234-7123-8123-1234567890ab"
			*destinations[3].(*int64) = 8
			*destinations[4].(*time.Time) = activatedAt
			*destinations[5].(*bool) = true
			*destinations[6].(*bool) = true
			*destinations[7].(*bool) = true
			*destinations[8].(*bool) = true
			return nil
		}),
	}
	store, err := newPostgresInitialAdminTOTPEnrollmentStore(queryer)
	if err != nil {
		t.Fatal(err)
	}
	command := validInitialAdminTOTPEnrollmentStoreCommand()
	result, err := store.activateInitialAdminTOTP(
		context.Background(),
		command,
	)
	if err != nil ||
		result.Status !=
			initialAdminTOTPEnrollmentActivationStatusActivated ||
		result.UserID != testInitialAdminTOTPUserID ||
		result.MethodID != command.MethodID ||
		result.CredentialVersion != 8 ||
		!result.ActivatedAt.Equal(activatedAt.UTC()) ||
		result.ActivatedAt.Location() != time.UTC {
		t.Fatalf("result=%#v error=%v", result, err)
	}
	if queryer.calls != 1 ||
		!strings.Contains(
			queryer.query,
			"auth.activate_initial_super_admin_totp(",
		) ||
		len(queryer.args) != 6 ||
		queryer.args[0] != command.MethodID ||
		queryer.args[1] != command.ExpectedCredentialVersion ||
		!bytes.Equal(
			queryer.args[2].([]byte),
			command.Envelope.Ciphertext,
		) ||
		!bytes.Equal(queryer.args[3].([]byte), command.Envelope.Nonce) ||
		queryer.args[4] != command.Envelope.KeyVersion ||
		queryer.args[5] != command.VerifiedTimestep {
		t.Fatalf(
			"calls=%d query=%q args=%#v",
			queryer.calls,
			queryer.query,
			queryer.args,
		)
	}
}

func TestPostgresInitialAdminTOTPEnrollmentActivationStatusMatrix(
	t *testing.T,
) {
	now := time.Now().UTC()
	fullStatuses := []string{
		initialAdminTOTPEnrollmentActivationStatusActivated,
		initialAdminTOTPEnrollmentLoadStatusAlreadyActivated,
		initialAdminTOTPEnrollmentActivationStatusIdempotency,
	}
	for _, status := range fullStatuses {
		if !validInitialAdminTOTPEnrollmentActivationResult(
			fullInitialAdminTOTPActivationResult(status, now),
		) {
			t.Errorf("full status %q was rejected", status)
		}
	}

	for _, status := range []string{
		initialAdminTOTPEnrollmentLoadStatusUserNotActive,
		initialAdminTOTPEnrollmentLoadStatusBindingInvalid,
		initialAdminTOTPEnrollmentActivationStatusStale,
		initialAdminTOTPEnrollmentActivationStatusConflict,
	} {
		if !validInitialAdminTOTPEnrollmentActivationResult(
			userCredentialInitialAdminTOTPActivationResult(status),
		) {
			t.Errorf("user/credential status %q was rejected", status)
		}
	}

	if !validInitialAdminTOTPEnrollmentActivationResult(
		initialAdminTOTPEnrollmentActivationResult{
			Status: initialAdminTOTPEnrollmentLoadStatusUnavailable,
		},
	) {
		t.Fatal("zero unavailable activation result was rejected")
	}
	if !validInitialAdminTOTPEnrollmentActivationResult(
		initialAdminTOTPEnrollmentActivationResult{
			Status: initialAdminTOTPEnrollmentActivationStatusInvalid,
		},
	) {
		t.Fatal("zero invalid-input result was rejected")
	}
	if !validInitialAdminTOTPEnrollmentActivationResult(
		initialAdminTOTPEnrollmentActivationResult{
			Status:    initialAdminTOTPEnrollmentActivationStatusInvalid,
			UserID:    testInitialAdminTOTPUserID,
			HasUserID: true,
		},
	) {
		t.Fatal("user-only invalid-input result was rejected")
	}
	if !validInitialAdminTOTPEnrollmentActivationResult(
		userCredentialInitialAdminTOTPActivationResult(
			initialAdminTOTPEnrollmentLoadStatusAlreadyEnrolled,
		),
	) ||
		!validInitialAdminTOTPEnrollmentActivationResult(
			fullInitialAdminTOTPActivationResult(
				initialAdminTOTPEnrollmentLoadStatusAlreadyEnrolled,
				now,
			),
		) {
		t.Fatal("documented already-enrolled result shapes were rejected")
	}
}

func TestPostgresInitialAdminTOTPEnrollmentRejectsMalformedActivationProtocol(
	t *testing.T,
) {
	now := time.Now().UTC()
	valid := fullInitialAdminTOTPActivationResult(
		initialAdminTOTPEnrollmentActivationStatusActivated,
		now,
	)
	tests := []struct {
		name   string
		mutate func(*initialAdminTOTPEnrollmentActivationResult)
	}{
		{
			name: "unknown status",
			mutate: func(result *initialAdminTOTPEnrollmentActivationResult) {
				result.Status = "ACTIVATED_FUTURE"
			},
		},
		{
			name: "missing method flag",
			mutate: func(result *initialAdminTOTPEnrollmentActivationResult) {
				result.HasMethodID = false
			},
		},
		{
			name: "zero activation time",
			mutate: func(result *initialAdminTOTPEnrollmentActivationResult) {
				result.ActivatedAt = time.Time{}
			},
		},
		{
			name: "non-v7 method",
			mutate: func(result *initialAdminTOTPEnrollmentActivationResult) {
				result.MethodID =
					"019fa905-1234-6123-8123-1234567890ab"
			},
		},
		{
			name: "unavailable with payload",
			mutate: func(result *initialAdminTOTPEnrollmentActivationResult) {
				result.Status =
					initialAdminTOTPEnrollmentLoadStatusUnavailable
			},
		},
		{
			name: "conflict with method",
			mutate: func(result *initialAdminTOTPEnrollmentActivationResult) {
				result.Status =
					initialAdminTOTPEnrollmentActivationStatusConflict
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := valid
			test.mutate(&result)
			if validInitialAdminTOTPEnrollmentActivationResult(result) {
				t.Fatalf("malformed result accepted: %#v", result)
			}
		})
	}
}

func TestPostgresInitialAdminTOTPEnrollmentRejectsInvalidCommandsBeforeQuery(
	t *testing.T,
) {
	tests := []struct {
		name   string
		mutate func(*initialAdminTOTPEnrollmentActivationCommand)
	}{
		{
			name: "missing expected user",
			mutate: func(command *initialAdminTOTPEnrollmentActivationCommand) {
				command.ExpectedUserID = ""
			},
		},
		{
			name: "non-v7 method",
			mutate: func(command *initialAdminTOTPEnrollmentActivationCommand) {
				command.MethodID =
					"019fa905-1234-6123-8123-1234567890ab"
			},
		},
		{
			name: "zero credential",
			mutate: func(command *initialAdminTOTPEnrollmentActivationCommand) {
				command.ExpectedCredentialVersion = 0
			},
		},
		{
			name: "short ciphertext",
			mutate: func(command *initialAdminTOTPEnrollmentActivationCommand) {
				command.Envelope.Ciphertext = make(
					[]byte,
					MinTOTPSecretSize+mfaSecretTagSize-1,
				)
			},
		},
		{
			name: "long ciphertext",
			mutate: func(command *initialAdminTOTPEnrollmentActivationCommand) {
				command.Envelope.Ciphertext = make(
					[]byte,
					MaxTOTPSecretSize+mfaSecretTagSize+1,
				)
			},
		},
		{
			name: "wrong nonce",
			mutate: func(command *initialAdminTOTPEnrollmentActivationCommand) {
				command.Envelope.Nonce = make(
					[]byte,
					MFASecretNonceSize-1,
				)
			},
		},
		{
			name: "zero key version",
			mutate: func(command *initialAdminTOTPEnrollmentActivationCommand) {
				command.Envelope.KeyVersion = 0
			},
		},
		{
			name: "negative timestep",
			mutate: func(command *initialAdminTOTPEnrollmentActivationCommand) {
				command.VerifiedTimestep = -1
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			queryer := &initialAdminTOTPEnrollmentQueryerStub{}
			store, err := newPostgresInitialAdminTOTPEnrollmentStore(queryer)
			if err != nil {
				t.Fatal(err)
			}
			command := validInitialAdminTOTPEnrollmentStoreCommand()
			test.mutate(&command)
			result, err := store.activateInitialAdminTOTP(
				context.Background(),
				command,
			)
			if result !=
				(initialAdminTOTPEnrollmentActivationResult{}) ||
				!errors.Is(
					err,
					ErrInvalidInitialAdminTOTPEnrollmentCommand,
				) ||
				queryer.calls != 0 {
				t.Fatalf(
					"result=%#v calls=%d error=%v",
					result,
					queryer.calls,
					err,
				)
			}
		})
	}
}

func TestPostgresInitialAdminTOTPEnrollmentFailsClosedAndSanitizesErrors(
	t *testing.T,
) {
	for _, operation := range []string{"load", "activate"} {
		t.Run(operation, func(t *testing.T) {
			queryer := &initialAdminTOTPEnrollmentQueryerStub{
				row: initialAdminTOTPEnrollmentRowFunc(
					func(...any) error {
						return errors.New(
							"SENSITIVE_DATABASE_PROTOCOL_DETAIL",
						)
					},
				),
			}
			store, err := newPostgresInitialAdminTOTPEnrollmentStore(queryer)
			if err != nil {
				t.Fatal(err)
			}
			if operation == "load" {
				_, err = store.loadInitialAdminTOTPEnrollment(
					context.Background(),
				)
			} else {
				_, err = store.activateInitialAdminTOTP(
					context.Background(),
					validInitialAdminTOTPEnrollmentStoreCommand(),
				)
			}
			if !errors.Is(
				err,
				ErrInitialAdminTOTPEnrollmentStoreUnavailable,
			) ||
				strings.Contains(
					err.Error(),
					"SENSITIVE_DATABASE_PROTOCOL_DETAIL",
				) {
				t.Fatalf("error = %v", err)
			}
		})
	}

	queryer := &initialAdminTOTPEnrollmentQueryerStub{
		row: initialAdminTOTPEnrollmentRowFunc(
			func(destinations ...any) error {
				*destinations[0].(*string) = "UNKNOWN"
				for index := 1; index < len(destinations); index++ {
					switch destination := destinations[index].(type) {
					case *string:
						*destination = ""
					case *int64:
						*destination = 0
					case *bool:
						*destination = false
					}
				}
				return nil
			},
		),
	}
	store, err := newPostgresInitialAdminTOTPEnrollmentStore(queryer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.loadInitialAdminTOTPEnrollment(
		context.Background(),
	); !errors.Is(err, ErrInitialAdminTOTPEnrollmentStoreUnavailable) {
		t.Fatalf("unknown protocol error = %v", err)
	}
}

func TestPostgresInitialAdminTOTPEnrollmentStoreBoundaryValidation(
	t *testing.T,
) {
	if store, err := NewPostgresInitialAdminTOTPEnrollmentStore(nil); store != nil ||
		!errors.Is(err, ErrInvalidInitialAdminTOTPEnrollmentStoreConfig) {
		t.Fatalf("nil pool store=%#v error=%v", store, err)
	}
	var typedNilQueryer *initialAdminTOTPEnrollmentQueryerStub
	if store, err := newPostgresInitialAdminTOTPEnrollmentStore(
		typedNilQueryer,
	); store != nil ||
		!errors.Is(err, ErrInvalidInitialAdminTOTPEnrollmentStoreConfig) {
		t.Fatalf("typed-nil store=%#v error=%v", store, err)
	}

	queryer := &initialAdminTOTPEnrollmentQueryerStub{}
	store, err := newPostgresInitialAdminTOTPEnrollmentStore(queryer)
	if err != nil {
		t.Fatal(err)
	}
	cancelledContext, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := store.loadInitialAdminTOTPEnrollment(
		cancelledContext,
	); !errors.Is(err, ErrInitialAdminTOTPEnrollmentStoreUnavailable) ||
		queryer.calls != 0 {
		t.Fatalf("cancelled load calls=%d error=%v", queryer.calls, err)
	}
	if _, err := (*PostgresInitialAdminTOTPEnrollmentStore)(nil).
		loadInitialAdminTOTPEnrollment(
			context.Background(),
		); !errors.Is(
		err,
		ErrInitialAdminTOTPEnrollmentStoreUnavailable,
	) {
		t.Fatalf("nil store load error=%v", err)
	}
}

func validInitialAdminTOTPEnrollmentStoreCommand() initialAdminTOTPEnrollmentActivationCommand {
	return initialAdminTOTPEnrollmentActivationCommand{
		ExpectedUserID:            testInitialAdminTOTPUserID,
		MethodID:                  "019fa905-1234-7123-8123-1234567890ab",
		ExpectedCredentialVersion: 7,
		Envelope: MFASecretEnvelope{
			Ciphertext: bytes.Repeat(
				[]byte{0x31},
				DefaultTOTPSecretSize+mfaSecretTagSize,
			),
			Nonce:      bytes.Repeat([]byte{0x32}, MFASecretNonceSize),
			KeyVersion: 2,
		},
		VerifiedTimestep: 12345,
	}
}

func userCredentialInitialAdminTOTPActivationResult(
	status string,
) initialAdminTOTPEnrollmentActivationResult {
	return initialAdminTOTPEnrollmentActivationResult{
		Status:               status,
		UserID:               testInitialAdminTOTPUserID,
		CredentialVersion:    3,
		HasUserID:            true,
		HasCredentialVersion: true,
	}
}

type initialAdminTOTPEnrollmentRowFunc func(destinations ...any) error

func (row initialAdminTOTPEnrollmentRowFunc) Scan(
	destinations ...any,
) error {
	return row(destinations...)
}

type initialAdminTOTPEnrollmentQueryerStub struct {
	row   pgx.Row
	calls int
	query string
	args  []any
}

func (queryer *initialAdminTOTPEnrollmentQueryerStub) QueryRow(
	_ context.Context,
	query string,
	args ...any,
) pgx.Row {
	queryer.calls++
	queryer.query = query
	queryer.args = append([]any(nil), args...)
	if queryer.row != nil {
		return queryer.row
	}
	return initialAdminTOTPEnrollmentRowFunc(func(...any) error {
		return errors.New("unexpected query")
	})
}
