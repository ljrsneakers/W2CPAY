package tenant

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	adminWriteTestUserID     = "018f3f5d-7c7e-7a00-8000-000000000001"
	adminWriteTestSessionID  = "018f3f5d-7c7e-7a00-8000-000000000002"
	adminWriteTestMerchantID = "018f3f5d-7c7e-7a00-8000-000000000003"
)

type adminWriteRepositoryStub struct {
	merchantResult         CreateMerchantResult
	merchantErr            error
	storeResult            CreateStoreResult
	storeErr               error
	merchantCalls          int
	storeCalls             int
	merchantInput          CreateMerchantCommand
	storeInput             CreateStoreCommand
	updateMerchantResult   MerchantMutationResult
	updateMerchantErr      error
	activateMerchantResult MerchantMutationResult
	activateMerchantErr    error
	updateStoreResult      StoreMutationResult
	updateStoreErr         error
	activateStoreResult    StoreMutationResult
	activateStoreErr       error
	updateMerchantCalls    int
	activateMerchantCalls  int
	updateStoreCalls       int
	activateStoreCalls     int
	updateMerchantInput    UpdateMerchantCommand
	activateMerchantInput  ActivateMerchantCommand
	updateStoreInput       UpdateStoreCommand
	activateStoreInput     ActivateStoreCommand
}

func (stub *adminWriteRepositoryStub) CreateMerchant(
	_ context.Context,
	command CreateMerchantCommand,
) (CreateMerchantResult, error) {
	stub.merchantCalls++
	stub.merchantInput = command
	return stub.merchantResult, stub.merchantErr
}

func (stub *adminWriteRepositoryStub) CreateStore(
	_ context.Context,
	command CreateStoreCommand,
) (CreateStoreResult, error) {
	stub.storeCalls++
	stub.storeInput = command
	return stub.storeResult, stub.storeErr
}

func (stub *adminWriteRepositoryStub) UpdateMerchant(
	_ context.Context,
	command UpdateMerchantCommand,
) (MerchantMutationResult, error) {
	stub.updateMerchantCalls++
	stub.updateMerchantInput = command
	return stub.updateMerchantResult, stub.updateMerchantErr
}

func (stub *adminWriteRepositoryStub) ActivateMerchant(
	_ context.Context,
	command ActivateMerchantCommand,
) (MerchantMutationResult, error) {
	stub.activateMerchantCalls++
	stub.activateMerchantInput = command
	return stub.activateMerchantResult, stub.activateMerchantErr
}

func (stub *adminWriteRepositoryStub) UpdateStore(
	_ context.Context,
	command UpdateStoreCommand,
) (StoreMutationResult, error) {
	stub.updateStoreCalls++
	stub.updateStoreInput = command
	return stub.updateStoreResult, stub.updateStoreErr
}

func (stub *adminWriteRepositoryStub) ActivateStore(
	_ context.Context,
	command ActivateStoreCommand,
) (StoreMutationResult, error) {
	stub.activateStoreCalls++
	stub.activateStoreInput = command
	return stub.activateStoreResult, stub.activateStoreErr
}

func adminWriteTestAuthorization(
	t *testing.T,
	grants ...auth.PermissionGrant,
) *auth.Authorization {
	t.Helper()
	authorization, err := auth.NewAuthorization(
		[]string{permissionMerchantWrite, permissionStoreWrite},
		grants,
	)
	if err != nil {
		t.Fatalf("NewAuthorization: %v", err)
	}
	return authorization
}

func validAdminWriteTestMerchantCommand() CreateMerchantCommand {
	return CreateMerchantCommand{
		UserID:             adminWriteTestUserID,
		SessionID:          adminWriteTestSessionID,
		StepUpProofHash:    sha256.Sum256([]byte("proof")),
		StepUpBindingHash:  sha256.Sum256([]byte("binding")),
		RawBodyHash:        sha256.Sum256([]byte("body")),
		IdempotencyKeyHash: sha256.Sum256([]byte("idempotency")),
		Name:               "Merchant One",
		Timezone:           "UTC",
		PricingCurrency:    "USDT",
		DefaultMarkupBPS:   125,
		Reason:             "Create first merchant",
		ClientIP:           netip.MustParseAddr("203.0.113.10"),
		UserAgent:          "tenant-write-test",
		RequestID:          "request-1",
	}
}

func validAdminWriteTestStoreCommand() CreateStoreCommand {
	return CreateStoreCommand{
		UserID:                adminWriteTestUserID,
		SessionID:             adminWriteTestSessionID,
		StepUpProofHash:       sha256.Sum256([]byte("proof")),
		StepUpBindingHash:     sha256.Sum256([]byte("binding")),
		RawBodyHash:           sha256.Sum256([]byte("body")),
		IdempotencyKeyHash:    sha256.Sum256([]byte("idempotency")),
		MerchantNo:            "m_test",
		Name:                  "Store One",
		Domain:                "shop.example.com",
		PricingCurrency:       "BTC",
		MatchingMode:          "SHARED_EXACT",
		InvoiceTTLSeconds:     900,
		LatePaymentWindowSecs: 86400,
		MarkupBPS:             50,
		Reason:                "Create crypto-priced store",
		ClientIP:              netip.MustParseAddr("2001:db8::10"),
		UserAgent:             "",
		RequestID:             "request-2",
	}
}

func validAdminWriteTestMerchant() Merchant {
	now := time.Date(2026, 7, 30, 0, 0, 0, 0, time.UTC)
	return Merchant{
		MerchantNo: "m_test",
		Name:       "Merchant One",
		Status:     "DISABLED",
		Version:    1,
		Timezone:   "UTC",
		DefaultPricingCurrency: Currency{
			Code: "USDT",
			Kind: "CRYPTO",
		},
		DefaultMarkupBPS: 125,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
}

func validAdminWriteTestStore() Store {
	now := time.Date(2026, 7, 30, 0, 0, 0, 0, time.UTC)
	return Store{
		MerchantNo: "m_test",
		StoreNo:    "s_test",
		Name:       "Store One",
		Domain:     "shop.example.com",
		Status:     "DISABLED",
		Version:    1,
		DefaultPricingCurrency: Currency{
			Code: "BTC",
			Kind: "CRYPTO",
		},
		MatchingMode:          "SHARED_EXACT",
		InvoiceTTLSeconds:     900,
		LatePaymentWindowSecs: 86400,
		MarkupBPS:             50,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
}

func TestAdminWriteServiceCreateMerchantRequiresPlatformPermission(t *testing.T) {
	repository := &adminWriteRepositoryStub{
		merchantResult: CreateMerchantResult{
			Merchant: validAdminWriteTestMerchant(),
		},
	}
	service, err := NewAdminWriteService(repository)
	if err != nil {
		t.Fatalf("NewAdminWriteService: %v", err)
	}
	merchantScoped := adminWriteTestAuthorization(t, auth.PermissionGrant{
		Permission: permissionMerchantWrite,
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminWriteTestMerchantID,
	})
	_, err = service.CreateMerchant(
		context.Background(),
		merchantScoped,
		validAdminWriteTestMerchantCommand(),
	)
	if !errors.Is(err, ErrForbidden) || repository.merchantCalls != 0 {
		t.Fatalf("error=%v calls=%d", err, repository.merchantCalls)
	}

	platform := adminWriteTestAuthorization(t, auth.PermissionGrant{
		Permission: permissionMerchantWrite,
		Scope:      auth.PermissionGrantScopePlatform,
	})
	result, err := service.CreateMerchant(
		context.Background(),
		platform,
		validAdminWriteTestMerchantCommand(),
	)
	if err != nil || result.Merchant.DefaultPricingCurrency.Kind != "CRYPTO" {
		t.Fatalf("result=%+v error=%v", result, err)
	}
}

func TestAdminWriteServiceCreateStoreDefersExactScopeToRepository(t *testing.T) {
	repository := &adminWriteRepositoryStub{
		storeResult: CreateStoreResult{
			Store: validAdminWriteTestStore(),
		},
	}
	service, err := NewAdminWriteService(repository)
	if err != nil {
		t.Fatalf("NewAdminWriteService: %v", err)
	}
	authorization := adminWriteTestAuthorization(t, auth.PermissionGrant{
		Permission: permissionStoreWrite,
		Scope:      auth.PermissionGrantScopeMerchant,
		MerchantID: adminWriteTestMerchantID,
	})
	result, err := service.CreateStore(
		context.Background(),
		authorization,
		validAdminWriteTestStoreCommand(),
	)
	if err != nil ||
		repository.storeCalls != 1 ||
		result.Store.DefaultPricingCurrency.Code != "BTC" {
		t.Fatalf(
			"result=%+v error=%v calls=%d",
			result,
			err,
			repository.storeCalls,
		)
	}
}

func TestAdminWriteServiceRejectsInvalidCommandsBeforeRepository(t *testing.T) {
	repository := &adminWriteRepositoryStub{}
	service, err := NewAdminWriteService(repository)
	if err != nil {
		t.Fatalf("NewAdminWriteService: %v", err)
	}
	merchantAuthorization := adminWriteTestAuthorization(t, auth.PermissionGrant{
		Permission: permissionMerchantWrite,
		Scope:      auth.PermissionGrantScopePlatform,
	})
	storeAuthorization := adminWriteTestAuthorization(t, auth.PermissionGrant{
		Permission: permissionStoreWrite,
		Scope:      auth.PermissionGrantScopePlatform,
	})

	merchantCases := []func(*CreateMerchantCommand){
		func(command *CreateMerchantCommand) { command.RawBodyHash = [sha256.Size]byte{} },
		func(command *CreateMerchantCommand) { command.Name = "bad\nname" },
		func(command *CreateMerchantCommand) { command.Timezone = "Not/AZone" },
		func(command *CreateMerchantCommand) { command.PricingCurrency = "usd" },
		func(command *CreateMerchantCommand) { command.DefaultMarkupBPS = 10001 },
		func(command *CreateMerchantCommand) { command.Reason = "" },
		func(command *CreateMerchantCommand) {
			command.Reason = "Leaked w2c_sk_live_0123456789"
		},
		func(command *CreateMerchantCommand) {
			command.UserAgent = "Authorization: Bearer copied-token"
		},
	}
	for index, mutate := range merchantCases {
		command := validAdminWriteTestMerchantCommand()
		mutate(&command)
		_, callErr := service.CreateMerchant(
			context.Background(),
			merchantAuthorization,
			command,
		)
		if !errors.Is(callErr, ErrInvalidRequest) {
			t.Fatalf("merchant case %d error=%v", index, callErr)
		}
	}

	storeCases := []func(*CreateStoreCommand){
		func(command *CreateStoreCommand) { command.Domain = "localhost" },
		func(command *CreateStoreCommand) { command.Domain = "Shop.example.com" },
		func(command *CreateStoreCommand) { command.Domain = "-bad.example" },
		func(command *CreateStoreCommand) { command.MatchingMode = "OTHER" },
		func(command *CreateStoreCommand) { command.InvoiceTTLSeconds = 59 },
		func(command *CreateStoreCommand) { command.LatePaymentWindowSecs = 2592001 },
		func(command *CreateStoreCommand) { command.MarkupBPS = -1 },
	}
	for index, mutate := range storeCases {
		command := validAdminWriteTestStoreCommand()
		mutate(&command)
		_, callErr := service.CreateStore(
			context.Background(),
			storeAuthorization,
			command,
		)
		if !errors.Is(callErr, ErrInvalidRequest) {
			t.Fatalf("store case %d error=%v", index, callErr)
		}
	}
	if repository.merchantCalls != 0 || repository.storeCalls != 0 {
		t.Fatalf(
			"invalid commands reached repository: merchant=%d store=%d",
			repository.merchantCalls,
			repository.storeCalls,
		)
	}
}

func TestAdminWriteRejectsCredentialMaterialFromAuditText(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
		"eyJzdWIiOiJhZG1pbiJ9." +
		"0123456789abcdef"
	for _, test := range []struct {
		name  string
		value string
		want  bool
	}{
		{name: "ordinary reason", value: "Rotate credential after vendor cutover"},
		{name: "ordinary user agent", value: "Mozilla/5.0 W2CPayAdmin/1.0"},
		{name: "authorization prose", value: "Review authorization policy"},
		{name: "API secret", value: "incident W2C_SK_LIVE_abcdef", want: true},
		{name: "authorization header", value: "Authorization : Bearer copied", want: true},
		{name: "bearer carrier", value: "bearer copied-token", want: true},
		{name: "JWT", value: "token=" + jwt, want: true},
		{name: "webhook JSON secret", value: `{"webhook_secret":"copied"}`, want: true},
		{name: "password assignment", value: "password = copied", want: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := containsAdminWriteCredentialMaterial(test.value); got != test.want {
				t.Fatalf("contains credential=%t want=%t", got, test.want)
			}
		})
	}
}

func TestAdminWriteServiceNormalizesRepositoryErrors(t *testing.T) {
	authorization := adminWriteTestAuthorization(t, auth.PermissionGrant{
		Permission: permissionMerchantWrite,
		Scope:      auth.PermissionGrantScopePlatform,
	})
	for _, test := range []struct {
		name string
		err  error
		want error
	}{
		{name: "conflict", err: ErrAdminWriteConflict, want: ErrAdminWriteConflict},
		{name: "step-up", err: ErrAdminWriteStepUpRejected, want: ErrAdminWriteStepUpRejected},
		{name: "forbidden", err: ErrForbidden, want: ErrForbidden},
		{name: "unknown", err: errors.New("database detail"), want: ErrUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			repository := &adminWriteRepositoryStub{merchantErr: test.err}
			service, err := NewAdminWriteService(repository)
			if err != nil {
				t.Fatalf("NewAdminWriteService: %v", err)
			}
			_, err = service.CreateMerchant(
				context.Background(),
				authorization,
				validAdminWriteTestMerchantCommand(),
			)
			if !errors.Is(err, test.want) {
				t.Fatalf("error=%v want=%v", err, test.want)
			}
			if test.name == "unknown" &&
				err != nil &&
				errors.Is(err, errors.New("database detail")) {
				t.Fatalf("repository detail escaped: %v", err)
			}
		})
	}
}

func TestAdminWriteServiceRejectsNonDisabledCreateResults(t *testing.T) {
	merchant := validAdminWriteTestMerchant()
	merchant.Status = "ACTIVE"
	store := validAdminWriteTestStore()
	store.Status = "SUSPENDED"
	repository := &adminWriteRepositoryStub{
		merchantResult: CreateMerchantResult{Merchant: merchant},
		storeResult:    CreateStoreResult{Store: store},
	}
	service, err := NewAdminWriteService(repository)
	if err != nil {
		t.Fatalf("NewAdminWriteService: %v", err)
	}
	authorization := adminWriteTestAuthorization(
		t,
		auth.PermissionGrant{
			Permission: permissionMerchantWrite,
			Scope:      auth.PermissionGrantScopePlatform,
		},
		auth.PermissionGrant{
			Permission: permissionStoreWrite,
			Scope:      auth.PermissionGrantScopePlatform,
		},
	)

	if _, err := service.CreateMerchant(
		context.Background(),
		authorization,
		validAdminWriteTestMerchantCommand(),
	); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("non-disabled merchant result error=%v", err)
	}
	if _, err := service.CreateStore(
		context.Background(),
		authorization,
		validAdminWriteTestStoreCommand(),
	); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("non-disabled store result error=%v", err)
	}
}

func TestAdminWriteServiceRejectsNilRepository(t *testing.T) {
	var repository *adminWriteRepositoryStub
	service, err := NewAdminWriteService(repository)
	if service != nil || !errors.Is(err, ErrInvalidAdminWriteServiceConfig) {
		t.Fatalf("service=%v error=%v", service, err)
	}
}
