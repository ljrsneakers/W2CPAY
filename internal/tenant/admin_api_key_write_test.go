package tenant

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/apikey"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	adminAPIKeyTestMerchantID = "018f3f5d-7c7e-7a00-8000-000000000011"
	adminAPIKeyTestStoreID    = "018f3f5d-7c7e-7a00-8000-000000000012"
	adminAPIKeyTestKeyUUID    = "018f3f5d-7c7e-7a00-8000-000000000013"
	adminAPIKeyTestIssuanceID = "018f3f5d-7c7e-7a00-8000-000000000014"
	adminAPIKeyTestOtherID    = "018f3f5d-7c7e-7a00-8000-000000000015"
	adminAPIKeyTestKeyID      = "w2c_pk_live_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

var adminAPIKeyTestNow = time.Date(
	2026,
	7,
	30,
	12,
	0,
	0,
	0,
	time.UTC,
)

type adminAPIKeyWriteRepositoryStub struct {
	resolve func(
		context.Context,
		AuthorizationScope,
		string,
		string,
	) (AdminAPIKeyParent, error)
	create func(
		context.Context,
		CreateAdminAPIKeyRepositoryCommand,
	) (CreateAdminAPIKeyRepositoryResult, error)
	revoke func(
		context.Context,
		RevokeAdminAPIKeyCommand,
	) (RevokeAdminAPIKeyResult, error)
	resolveCalls int
	createCalls  int
	revokeCalls  int
	createInput  CreateAdminAPIKeyRepositoryCommand
	revokeInput  RevokeAdminAPIKeyCommand
}

func (stub *adminAPIKeyWriteRepositoryStub) ResolveAPIKeyParent(
	ctx context.Context,
	scope AuthorizationScope,
	merchantNo string,
	storeNo string,
) (AdminAPIKeyParent, error) {
	stub.resolveCalls++
	if stub.resolve != nil {
		return stub.resolve(ctx, scope, merchantNo, storeNo)
	}
	return validAdminAPIKeyTestParent("ACTIVE", "ACTIVE"), nil
}

func (stub *adminAPIKeyWriteRepositoryStub) CreateAPIKey(
	ctx context.Context,
	command CreateAdminAPIKeyRepositoryCommand,
) (CreateAdminAPIKeyRepositoryResult, error) {
	stub.createCalls++
	stub.createInput = cloneAdminAPIKeyRepositoryCommand(command)
	if stub.create != nil {
		return stub.create(ctx, command)
	}
	return CreateAdminAPIKeyRepositoryResult{}, errors.New("unexpected create")
}

func (stub *adminAPIKeyWriteRepositoryStub) RevokeAPIKey(
	ctx context.Context,
	command RevokeAdminAPIKeyCommand,
) (RevokeAdminAPIKeyResult, error) {
	stub.revokeCalls++
	stub.revokeInput = command
	if stub.revoke != nil {
		return stub.revoke(ctx, command)
	}
	return RevokeAdminAPIKeyResult{}, errors.New("unexpected revoke")
}

type adminAPIKeySecretIssuerStub struct {
	issue         func(apikey.SecretBinding) (apikey.IssuedSecret, error)
	calls         int
	binding       apikey.SecretBinding
	secretStorage []byte
	hashStorage   []byte
}

func (stub *adminAPIKeySecretIssuerStub) Issue(
	binding apikey.SecretBinding,
) (apikey.IssuedSecret, error) {
	stub.calls++
	stub.binding = binding
	if stub.issue != nil {
		return stub.issue(binding)
	}
	issued := validAdminAPIKeyIssuedSecret()
	stub.secretStorage = issued.Secret
	stub.hashStorage = issued.SecretHash
	return issued, nil
}

func TestAdminAPIKeyWriteServiceCreateDisclosesOnlyMatchingFirstAttempt(
	t *testing.T,
) {
	repository := &adminAPIKeyWriteRepositoryStub{}
	repository.create = func(
		_ context.Context,
		command CreateAdminAPIKeyRepositoryCommand,
	) (CreateAdminAPIKeyRepositoryResult, error) {
		return CreateAdminAPIKeyRepositoryResult{
			Status:     "CREATED",
			APIKey:     validAdminAPIKeyCreatedMetadata(command, command.KeyID),
			IssuanceID: command.IssuanceID,
		}, nil
	}
	issuer := &adminAPIKeySecretIssuerStub{}
	service := newAdminAPIKeyTestService(t, repository, issuer)
	command := validCreateAdminAPIKeyTestCommand()

	result, err := service.CreateAPIKey(
		context.Background(),
		adminAPIKeyTestAuthorization(t, permissionAPIKeyCreate),
		command,
	)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	defer result.Wipe()
	if !result.SecretDisclosed || result.Replayed ||
		result.RecoveryAction != "" ||
		!bytes.HasPrefix(result.Secret, []byte(apikey.SecretPrefix)) {
		t.Fatalf("unexpected first result: %#v", result)
	}
	if repository.resolveCalls != 1 ||
		repository.createCalls != 1 ||
		issuer.calls != 1 {
		t.Fatalf(
			"calls resolve=%d create=%d issue=%d",
			repository.resolveCalls,
			repository.createCalls,
			issuer.calls,
		)
	}
	if repository.createInput.APIKeyID != adminAPIKeyTestKeyUUID ||
		repository.createInput.IssuanceID != adminAPIKeyTestIssuanceID ||
		repository.createInput.KeyID != adminAPIKeyTestKeyID {
		t.Fatalf("generated identifiers = %+v", repository.createInput)
	}
	if !reflect.DeepEqual(
		repository.createInput.AllowedIPs,
		[]string{"192.0.2.0/24", "2001:db8::/48"},
	) {
		t.Fatalf(
			"normalized allowed IPs = %#v",
			repository.createInput.AllowedIPs,
		)
	}
	if issuer.binding != (apikey.SecretBinding{
		MerchantID: adminAPIKeyTestMerchantID,
		StoreID:    adminAPIKeyTestStoreID,
		APIKeyID:   adminAPIKeyTestKeyUUID,
		KeyID:      adminAPIKeyTestKeyID,
	}) {
		t.Fatalf("secret binding = %+v", issuer.binding)
	}
	commandDump := string(repository.createInput.SecretCiphertext)
	if strings.Contains(commandDump, string(result.Secret)) {
		t.Fatal("plaintext Secret entered repository command")
	}
}

func TestAdminAPIKeyWriteServiceReplayNeverDisclosesOrRetainsAttemptSecret(
	t *testing.T,
) {
	repository := &adminAPIKeyWriteRepositoryStub{}
	repository.create = func(
		_ context.Context,
		command CreateAdminAPIKeyRepositoryCommand,
	) (CreateAdminAPIKeyRepositoryResult, error) {
		return CreateAdminAPIKeyRepositoryResult{
			Status: "REPLAYED",
			APIKey: validAdminAPIKeyCreatedMetadata(
				command,
				"w2c_pk_live_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			),
			IssuanceID: adminAPIKeyTestOtherID,
			Replayed:   true,
		}, nil
	}
	issuer := &adminAPIKeySecretIssuerStub{}
	service := newAdminAPIKeyTestService(t, repository, issuer)

	result, err := service.CreateAPIKey(
		context.Background(),
		adminAPIKeyTestAuthorization(t, permissionAPIKeyCreate),
		validCreateAdminAPIKeyTestCommand(),
	)
	if err != nil {
		t.Fatalf("CreateAPIKey replay: %v", err)
	}
	if result.SecretDisclosed || len(result.Secret) != 0 ||
		!result.Replayed ||
		result.RecoveryAction != adminAPIKeyRecoveryAction {
		t.Fatalf("unsafe replay result: %#v", result)
	}
	assertAdminAPIKeyZeroed(t, "replay attempt Secret", issuer.secretStorage)
	assertAdminAPIKeyZeroed(t, "replay attempt hash", issuer.hashStorage)
}

func TestAdminAPIKeyWriteServiceNeverDisclosesOnMismatchErrorOrCancellation(
	t *testing.T,
) {
	tests := []struct {
		name   string
		create func(
			context.Context,
			CreateAdminAPIKeyRepositoryCommand,
		) (CreateAdminAPIKeyRepositoryResult, error)
	}{
		{
			name: "issuance mismatch",
			create: func(
				_ context.Context,
				command CreateAdminAPIKeyRepositoryCommand,
			) (CreateAdminAPIKeyRepositoryResult, error) {
				return CreateAdminAPIKeyRepositoryResult{
					Status:     "CREATED",
					APIKey:     validAdminAPIKeyCreatedMetadata(command, command.KeyID),
					IssuanceID: adminAPIKeyTestOtherID,
				}, nil
			},
		},
		{
			name: "repository error",
			create: func(
				context.Context,
				CreateAdminAPIKeyRepositoryCommand,
			) (CreateAdminAPIKeyRepositoryResult, error) {
				return CreateAdminAPIKeyRepositoryResult{},
					errors.New("database detail")
			},
		},
		{
			name: "context cancelled after uncertain commit",
			create: func(
				ctx context.Context,
				command CreateAdminAPIKeyRepositoryCommand,
			) (CreateAdminAPIKeyRepositoryResult, error) {
				if cancel, ok := ctx.Value(adminAPIKeyCancelKey{}).(context.CancelFunc); ok {
					cancel()
				}
				return CreateAdminAPIKeyRepositoryResult{
					Status:     "CREATED",
					APIKey:     validAdminAPIKeyCreatedMetadata(command, command.KeyID),
					IssuanceID: command.IssuanceID,
				}, nil
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := &adminAPIKeyWriteRepositoryStub{create: test.create}
			issuer := &adminAPIKeySecretIssuerStub{}
			service := newAdminAPIKeyTestService(t, repository, issuer)
			ctx := context.Background()
			if test.name == "context cancelled after uncertain commit" {
				cancelContext, cancel := context.WithCancel(ctx)
				ctx = context.WithValue(
					cancelContext,
					adminAPIKeyCancelKey{},
					context.CancelFunc(cancel),
				)
			}
			result, err := service.CreateAPIKey(
				ctx,
				adminAPIKeyTestAuthorization(t, permissionAPIKeyCreate),
				validCreateAdminAPIKeyTestCommand(),
			)
			if err == nil || result.SecretDisclosed || len(result.Secret) != 0 {
				t.Fatalf("result=%#v error=%v", result, err)
			}
			assertAdminAPIKeyZeroed(t, "failed attempt Secret", issuer.secretStorage)
			assertAdminAPIKeyZeroed(t, "failed attempt hash", issuer.hashStorage)
			if strings.Contains(err.Error(), "database detail") {
				t.Fatalf("repository error detail escaped: %v", err)
			}
		})
	}
}

type adminAPIKeyCancelKey struct{}

func TestAdminAPIKeyWriteServiceRejectsCreatedAndReplaySnapshotMismatches(
	t *testing.T,
) {
	tests := []struct {
		name     string
		replayed bool
		mutate   func(*APIKeyMetadata)
	}{
		{
			name: "created key ID",
			mutate: func(item *APIKeyMetadata) {
				item.KeyID = "w2c_pk_live_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
			},
		},
		{
			name: "created fingerprint",
			mutate: func(item *APIKeyMetadata) {
				item.SecretFingerprint = "fedcba9876543210"
			},
		},
		{
			name: "created permissions",
			mutate: func(item *APIKeyMetadata) {
				item.Permissions = []string{"invoice.read"}
			},
		},
		{
			name: "created allowed IPs",
			mutate: func(item *APIKeyMetadata) {
				item.AllowedIPs = []string{"198.51.100.0/24"}
			},
		},
		{
			name: "created expiry",
			mutate: func(item *APIKeyMetadata) {
				expiresAt := adminAPIKeyTestNow.Add(2 * time.Hour)
				item.ExpiresAt = &expiresAt
			},
		},
		{
			name:     "replay permissions snapshot",
			replayed: true,
			mutate: func(item *APIKeyMetadata) {
				item.KeyID = "w2c_pk_live_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
				item.Permissions = []string{"invoice.read"}
			},
		},
		{
			name:     "replay allowed IP snapshot",
			replayed: true,
			mutate: func(item *APIKeyMetadata) {
				item.KeyID = "w2c_pk_live_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
				item.AllowedIPs = []string{}
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := &adminAPIKeyWriteRepositoryStub{}
			repository.create = func(
				_ context.Context,
				command CreateAdminAPIKeyRepositoryCommand,
			) (CreateAdminAPIKeyRepositoryResult, error) {
				item := validAdminAPIKeyCreatedMetadata(
					command,
					command.KeyID,
				)
				test.mutate(&item)
				result := CreateAdminAPIKeyRepositoryResult{
					Status:     "CREATED",
					APIKey:     item,
					IssuanceID: command.IssuanceID,
				}
				if test.replayed {
					result.Status = "REPLAYED"
					result.Replayed = true
					result.IssuanceID = adminAPIKeyTestOtherID
				}
				return result, nil
			}
			issuer := &adminAPIKeySecretIssuerStub{}
			service := newAdminAPIKeyTestService(t, repository, issuer)
			result, err := service.CreateAPIKey(
				context.Background(),
				adminAPIKeyTestAuthorization(t, permissionAPIKeyCreate),
				validCreateAdminAPIKeyTestCommand(),
			)
			if !errors.Is(err, ErrUnavailable) ||
				result.SecretDisclosed ||
				len(result.Secret) != 0 {
				t.Fatalf("result=%#v error=%v", result, err)
			}
			assertAdminAPIKeyZeroed(t, "snapshot mismatch Secret", issuer.secretStorage)
			assertAdminAPIKeyZeroed(t, "snapshot mismatch hash", issuer.hashStorage)
		})
	}
}

func TestAdminAPIKeyWriteServiceAuthorizationActiveGateAndInputValidation(
	t *testing.T,
) {
	t.Run("permission", func(t *testing.T) {
		repository := &adminAPIKeyWriteRepositoryStub{}
		issuer := &adminAPIKeySecretIssuerStub{}
		service := newAdminAPIKeyTestService(t, repository, issuer)
		_, err := service.CreateAPIKey(
			context.Background(),
			adminAPIKeyTestAuthorization(t, permissionAPIKeyRevoke),
			validCreateAdminAPIKeyTestCommand(),
		)
		if !errors.Is(err, ErrForbidden) ||
			repository.resolveCalls != 0 ||
			issuer.calls != 0 {
			t.Fatalf("error=%v resolve=%d issue=%d", err, repository.resolveCalls, issuer.calls)
		}
	})

	for _, status := range []struct {
		merchant string
		store    string
	}{
		{merchant: "DISABLED", store: "ACTIVE"},
		{merchant: "ACTIVE", store: "SUSPENDED"},
	} {
		t.Run(status.merchant+"-"+status.store, func(t *testing.T) {
			repository := &adminAPIKeyWriteRepositoryStub{
				resolve: func(
					context.Context,
					AuthorizationScope,
					string,
					string,
				) (AdminAPIKeyParent, error) {
					return validAdminAPIKeyTestParent(
						status.merchant,
						status.store,
					), nil
				},
			}
			issuer := &adminAPIKeySecretIssuerStub{}
			service := newAdminAPIKeyTestService(t, repository, issuer)
			_, err := service.CreateAPIKey(
				context.Background(),
				adminAPIKeyTestAuthorization(t, permissionAPIKeyCreate),
				validCreateAdminAPIKeyTestCommand(),
			)
			if !errors.Is(err, ErrAdminAPIKeyParentInactive) ||
				issuer.calls != 0 ||
				repository.createCalls != 0 {
				t.Fatalf(
					"error=%v issue=%d create=%d",
					err,
					issuer.calls,
					repository.createCalls,
				)
			}
		})
	}

	invalidCases := []func(*CreateAdminAPIKeyCommand){
		func(command *CreateAdminAPIKeyCommand) {
			command.Permissions = []string{"invoice.read"}
		},
		func(command *CreateAdminAPIKeyCommand) {
			command.AllowedIPs = []string{"192.0.2.1/24", "192.0.2.2/24"}
		},
		func(command *CreateAdminAPIKeyCommand) {
			command.AllowedIPs = []string{"::192.0.2.1/128"}
		},
		func(command *CreateAdminAPIKeyCommand) {
			command.AllowedIPs = []string{"::c000:201/128"}
		},
		func(command *CreateAdminAPIKeyCommand) {
			expired := adminAPIKeyTestNow.Add(-time.Second)
			command.ExpiresAt = &expired
		},
		func(command *CreateAdminAPIKeyCommand) {
			nanosecondExpiry := adminAPIKeyTestNow.Add(
				time.Hour + 123456001*time.Nanosecond,
			)
			command.ExpiresAt = &nanosecondExpiry
		},
		func(command *CreateAdminAPIKeyCommand) { command.Reason = "" },
	}
	for index, mutate := range invalidCases {
		command := validCreateAdminAPIKeyTestCommand()
		mutate(&command)
		repository := &adminAPIKeyWriteRepositoryStub{}
		issuer := &adminAPIKeySecretIssuerStub{}
		service := newAdminAPIKeyTestService(t, repository, issuer)
		_, err := service.CreateAPIKey(
			context.Background(),
			adminAPIKeyTestAuthorization(t, permissionAPIKeyCreate),
			command,
		)
		if !errors.Is(err, ErrInvalidRequest) ||
			repository.resolveCalls != 0 ||
			issuer.calls != 0 {
			t.Fatalf(
				"case %d error=%v resolve=%d issue=%d",
				index,
				err,
				repository.resolveCalls,
				issuer.calls,
			)
		}
	}
}

func TestAdminAPIKeyWriteServiceAcceptsCanonicalMicrosecondExpiry(t *testing.T) {
	repository := &adminAPIKeyWriteRepositoryStub{}
	repository.create = func(
		_ context.Context,
		command CreateAdminAPIKeyRepositoryCommand,
	) (CreateAdminAPIKeyRepositoryResult, error) {
		return CreateAdminAPIKeyRepositoryResult{
			Status:     "CREATED",
			APIKey:     validAdminAPIKeyCreatedMetadata(command, command.KeyID),
			IssuanceID: command.IssuanceID,
		}, nil
	}
	service := newAdminAPIKeyTestService(
		t,
		repository,
		&adminAPIKeySecretIssuerStub{},
	)
	command := validCreateAdminAPIKeyTestCommand()
	expiresAt := adminAPIKeyTestNow.Add(
		time.Hour + 123456*time.Microsecond,
	)
	command.ExpiresAt = &expiresAt

	result, err := service.CreateAPIKey(
		context.Background(),
		adminAPIKeyTestAuthorization(t, permissionAPIKeyCreate),
		command,
	)
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	defer result.Wipe()
	if repository.createCalls != 1 ||
		repository.createInput.ExpiresAt == nil ||
		repository.createInput.ExpiresAt.Nanosecond() != 123456000 ||
		repository.createInput.ExpiresAt.Location() != time.UTC {
		t.Fatalf(
			"non-canonical repository expiry: %#v",
			repository.createInput.ExpiresAt,
		)
	}
}

func TestNormalizeAdminAPIKeyAllowedIPsRejectsAmbiguousIPv6Text(
	t *testing.T,
) {
	t.Parallel()

	normalized, err := normalizeAdminAPIKeyAllowedIPs([]string{
		"2001:0db8:0:0::1/32",
		"2.0.0.1/8",
		"10.0.0.1/8",
		"::1/95",
	})
	if err != nil {
		t.Fatalf("normalize ordinary CIDRs: %v", err)
	}
	want := []string{
		"10.0.0.0/8",
		"2.0.0.0/8",
		"2001:db8::/32",
		"::/95",
	}
	if !reflect.DeepEqual(normalized, want) {
		t.Fatalf("normalized CIDRs=%#v want=%#v", normalized, want)
	}

	for _, value := range []string{
		"::/96",
		"::1/128",
		"::192.0.2.1/128",
		"::c000:201/128",
		"::ffff:192.0.2.1/128",
	} {
		value := value
		t.Run(value, func(t *testing.T) {
			t.Parallel()
			if normalized, err := normalizeAdminAPIKeyAllowedIPs(
				[]string{value},
			); !errors.Is(err, ErrInvalidRequest) || normalized != nil {
				t.Fatalf(
					"ambiguous CIDR %q normalized=%#v error=%v",
					value,
					normalized,
					err,
				)
			}
		})
	}
}

func TestAdminAPIKeyWriteServiceRevokeUsesCASWithoutActiveGate(t *testing.T) {
	repository := &adminAPIKeyWriteRepositoryStub{
		resolve: func(
			context.Context,
			AuthorizationScope,
			string,
			string,
		) (AdminAPIKeyParent, error) {
			return validAdminAPIKeyTestParent("DISABLED", "SUSPENDED"), nil
		},
	}
	repository.revoke = func(
		_ context.Context,
		command RevokeAdminAPIKeyCommand,
	) (RevokeAdminAPIKeyResult, error) {
		return RevokeAdminAPIKeyResult{
			APIKey: validAdminAPIKeyTestMetadata(
				command.KeyID,
				"REVOKED",
				command.ExpectedVersion+1,
			),
			Replayed: true,
		}, nil
	}
	service := newAdminAPIKeyTestService(
		t,
		repository,
		&adminAPIKeySecretIssuerStub{},
	)
	command := validRevokeAdminAPIKeyTestCommand()
	result, err := service.RevokeAPIKey(
		context.Background(),
		adminAPIKeyTestAuthorization(t, permissionAPIKeyRevoke),
		command,
	)
	if err != nil ||
		!result.Replayed ||
		result.APIKey.Status != "REVOKED" ||
		repository.revokeInput.ExpectedVersion != command.ExpectedVersion {
		t.Fatalf("result=%#v error=%v command=%+v", result, err, repository.revokeInput)
	}
}

func newAdminAPIKeyTestService(
	t *testing.T,
	repository AdminAPIKeyWriteRepository,
	issuer AdminAPIKeySecretIssuer,
) *AdminAPIKeyWriteService {
	t.Helper()
	identifiers := []string{
		adminAPIKeyTestKeyUUID,
		adminAPIKeyTestIssuanceID,
	}
	index := 0
	service, err := NewAdminAPIKeyWriteService(
		repository,
		issuer,
		AdminAPIKeyWriteServiceOptions{
			GenerateUUID: func() (string, error) {
				if index >= len(identifiers) {
					return "", errors.New("UUID exhaustion")
				}
				value := identifiers[index]
				index++
				return value, nil
			},
			KeyIDEntropy: bytes.NewReader(
				make([]byte, adminAPIKeyIDRandomSize),
			),
			Now: func() time.Time { return adminAPIKeyTestNow },
		},
	)
	if err != nil {
		t.Fatalf("NewAdminAPIKeyWriteService: %v", err)
	}
	return service
}

func adminAPIKeyTestAuthorization(
	t *testing.T,
	permission string,
) *auth.Authorization {
	t.Helper()
	authorization, err := auth.NewAuthorization(
		[]string{permissionAPIKeyCreate, permissionAPIKeyRevoke},
		[]auth.PermissionGrant{{
			Permission: permission,
			Scope:      auth.PermissionGrantScopePlatform,
		}},
	)
	if err != nil {
		t.Fatalf("NewAuthorization: %v", err)
	}
	return authorization
}

func validAdminAPIKeyTestParent(
	merchantStatus string,
	storeStatus string,
) AdminAPIKeyParent {
	return AdminAPIKeyParent{
		MerchantID:     adminAPIKeyTestMerchantID,
		StoreID:        adminAPIKeyTestStoreID,
		MerchantNo:     "m_test",
		StoreNo:        "s_test",
		MerchantStatus: merchantStatus,
		StoreStatus:    storeStatus,
	}
}

func validCreateAdminAPIKeyTestCommand() CreateAdminAPIKeyCommand {
	expiresAt := adminAPIKeyTestNow.Add(time.Hour)
	return CreateAdminAPIKeyCommand{
		UserID:             adminWriteTestUserID,
		SessionID:          adminWriteTestSessionID,
		StepUpProofHash:    sha256.Sum256([]byte("proof")),
		StepUpBindingHash:  sha256.Sum256([]byte("binding")),
		RawBodyHash:        sha256.Sum256([]byte("body")),
		IdempotencyKeyHash: sha256.Sum256([]byte("idempotency")),
		MerchantNo:         "m_test",
		StoreNo:            "s_test",
		Permissions:        []string{adminAPIKeyPermission},
		AllowedIPs:         []string{"2001:db8:0:0::/48", "192.0.2.10/24"},
		ExpiresAt:          &expiresAt,
		Reason:             "Create checkout API key",
		ClientIP:           netip.MustParseAddr("203.0.113.10"),
		UserAgent:          "api-key-write-test",
		RequestID:          "request-api-key-create",
	}
}

func validRevokeAdminAPIKeyTestCommand() RevokeAdminAPIKeyCommand {
	return RevokeAdminAPIKeyCommand{
		UserID:             adminWriteTestUserID,
		SessionID:          adminWriteTestSessionID,
		StepUpProofHash:    sha256.Sum256([]byte("proof")),
		StepUpBindingHash:  sha256.Sum256([]byte("binding")),
		RawBodyHash:        sha256.Sum256([]byte("body")),
		IdempotencyKeyHash: sha256.Sum256([]byte("idempotency")),
		MerchantNo:         "m_test",
		StoreNo:            "s_test",
		KeyID:              adminAPIKeyTestKeyID,
		ExpectedVersion:    1,
		Reason:             "Rotate compromised API key",
		ClientIP:           netip.MustParseAddr("203.0.113.10"),
		UserAgent:          "api-key-write-test",
		RequestID:          "request-api-key-revoke",
	}
}

func validAdminAPIKeyIssuedSecret() apikey.IssuedSecret {
	randomMaterial := bytes.Repeat([]byte{0x71}, apikey.SecretRandomSize)
	secret := make([]byte, len(apikey.SecretPrefix)+43)
	copy(secret, apikey.SecretPrefix)
	base64.RawURLEncoding.Encode(
		secret[len(apikey.SecretPrefix):],
		randomMaterial,
	)
	hash := sha256.Sum256(secret)
	return apikey.IssuedSecret{
		Secret:            secret,
		SecretHash:        bytes.Clone(hash[:]),
		SecretFingerprint: hex.EncodeToString(hash[:8]),
		Envelope: apikey.SecretEnvelope{
			Ciphertext:      bytes.Repeat([]byte{0x81}, adminAPIKeyCiphertextSizeV1),
			Nonce:           bytes.Repeat([]byte{0x82}, apikey.SecretNonceSize),
			EnvelopeVersion: apikey.SecretEnvelopeVersion,
			KeyVersion:      1,
		},
	}
}

func validAdminAPIKeyTestMetadata(
	keyID string,
	status string,
	version int64,
) APIKeyMetadata {
	item := APIKeyMetadata{
		MerchantNo:        "m_test",
		StoreNo:           "s_test",
		KeyID:             keyID,
		SecretFingerprint: "0123456789abcdef",
		Permissions:       []string{adminAPIKeyPermission},
		AllowedIPs:        []string{"192.0.2.0/24"},
		Status:            status,
		Version:           version,
		CreatedAt:         adminAPIKeyTestNow,
		UpdatedAt:         adminAPIKeyTestNow,
	}
	if status == "REVOKED" {
		revokedAt := adminAPIKeyTestNow.Add(time.Minute)
		item.RevokedAt = &revokedAt
		item.UpdatedAt = revokedAt
	}
	return item
}

func validAdminAPIKeyCreatedMetadata(
	command CreateAdminAPIKeyRepositoryCommand,
	keyID string,
) APIKeyMetadata {
	item := validAdminAPIKeyTestMetadata(keyID, "ACTIVE", 1)
	item.SecretFingerprint = command.SecretFingerprint
	item.Permissions = append([]string(nil), command.Permissions...)
	item.AllowedIPs = append([]string(nil), command.AllowedIPs...)
	item.ExpiresAt = cloneAdminAPIKeyTime(command.ExpiresAt)
	return item
}

func cloneAdminAPIKeyRepositoryCommand(
	command CreateAdminAPIKeyRepositoryCommand,
) CreateAdminAPIKeyRepositoryCommand {
	command.Permissions = append([]string(nil), command.Permissions...)
	command.AllowedIPs = append([]string(nil), command.AllowedIPs...)
	command.ExpiresAt = cloneAdminAPIKeyTime(command.ExpiresAt)
	command.SecretCiphertext = bytes.Clone(command.SecretCiphertext)
	command.SecretNonce = bytes.Clone(command.SecretNonce)
	command.SecretHash = bytes.Clone(command.SecretHash)
	return command
}

func assertAdminAPIKeyZeroed(t *testing.T, name string, value []byte) {
	t.Helper()
	for index, item := range value {
		if item != 0 {
			t.Fatalf("%s byte %d was not wiped", name, index)
		}
	}
}
