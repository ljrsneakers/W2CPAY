package tenant

import (
	"context"
	"errors"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

func validAdminWriteTestUpdateMerchantCommand() UpdateMerchantCommand {
	base := validAdminWriteTestMerchantCommand()
	return UpdateMerchantCommand{
		UserID:             base.UserID,
		SessionID:          base.SessionID,
		StepUpProofHash:    base.StepUpProofHash,
		StepUpBindingHash:  base.StepUpBindingHash,
		RawBodyHash:        base.RawBodyHash,
		IdempotencyKeyHash: base.IdempotencyKeyHash,
		MerchantNo:         "m_test",
		ExpectedVersion:    1,
		Name:               "Merchant Updated",
		Timezone:           "Asia/Shanghai",
		PricingCurrency:    "EUR",
		DefaultMarkupBPS:   250,
		Reason:             "Replace disabled Merchant configuration",
		ClientIP:           base.ClientIP,
		UserAgent:          base.UserAgent,
		RequestID:          base.RequestID,
	}
}

func validAdminWriteTestActivateMerchantCommand() ActivateMerchantCommand {
	base := validAdminWriteTestMerchantCommand()
	return ActivateMerchantCommand{
		UserID:             base.UserID,
		SessionID:          base.SessionID,
		StepUpProofHash:    base.StepUpProofHash,
		StepUpBindingHash:  base.StepUpBindingHash,
		RawBodyHash:        base.RawBodyHash,
		IdempotencyKeyHash: base.IdempotencyKeyHash,
		MerchantNo:         "m_test",
		ExpectedVersion:    1,
		Reason:             "Activate reviewed Merchant",
		ClientIP:           base.ClientIP,
		UserAgent:          base.UserAgent,
		RequestID:          base.RequestID,
	}
}

func validAdminWriteTestUpdateStoreCommand() UpdateStoreCommand {
	base := validAdminWriteTestStoreCommand()
	return UpdateStoreCommand{
		UserID:                base.UserID,
		SessionID:             base.SessionID,
		StepUpProofHash:       base.StepUpProofHash,
		StepUpBindingHash:     base.StepUpBindingHash,
		RawBodyHash:           base.RawBodyHash,
		IdempotencyKeyHash:    base.IdempotencyKeyHash,
		MerchantNo:            base.MerchantNo,
		StoreNo:               "s_test",
		ExpectedVersion:       1,
		Name:                  "Store Updated",
		Domain:                "updated.example.com",
		PricingCurrency:       "USDT",
		MatchingMode:          "EXCLUSIVE_ADDRESS",
		InvoiceTTLSeconds:     1200,
		LatePaymentWindowSecs: 172800,
		MarkupBPS:             75,
		Reason:                "Replace disabled Store configuration",
		ClientIP:              base.ClientIP,
		UserAgent:             base.UserAgent,
		RequestID:             base.RequestID,
	}
}

func validAdminWriteTestActivateStoreCommand() ActivateStoreCommand {
	base := validAdminWriteTestStoreCommand()
	return ActivateStoreCommand{
		UserID:             base.UserID,
		SessionID:          base.SessionID,
		StepUpProofHash:    base.StepUpProofHash,
		StepUpBindingHash:  base.StepUpBindingHash,
		RawBodyHash:        base.RawBodyHash,
		IdempotencyKeyHash: base.IdempotencyKeyHash,
		MerchantNo:         base.MerchantNo,
		StoreNo:            "s_test",
		ExpectedVersion:    1,
		Reason:             "Activate reviewed Store",
		ClientIP:           base.ClientIP,
		UserAgent:          base.UserAgent,
		RequestID:          base.RequestID,
	}
}

func adminWriteMutationMerchant(status string) Merchant {
	item := validAdminWriteTestMerchant()
	item.Name = "Merchant Updated"
	item.Status = status
	item.Version = 2
	item.Timezone = "Asia/Shanghai"
	item.DefaultPricingCurrency = Currency{Code: "EUR", Kind: "FIAT"}
	item.DefaultMarkupBPS = 250
	return item
}

func adminWriteMutationStore(status string) Store {
	item := validAdminWriteTestStore()
	item.Name = "Store Updated"
	item.Domain = "updated.example.com"
	item.Status = status
	item.Version = 2
	item.DefaultPricingCurrency = Currency{Code: "USDT", Kind: "CRYPTO"}
	item.MatchingMode = "EXCLUSIVE_ADDRESS"
	item.InvoiceTTLSeconds = 1200
	item.LatePaymentWindowSecs = 172800
	item.MarkupBPS = 75
	return item
}

func TestAdminWriteServiceUsesExactScopesForControlledMutations(t *testing.T) {
	repository := &adminWriteRepositoryStub{
		updateMerchantResult: MerchantMutationResult{
			Merchant: adminWriteMutationMerchant("DISABLED"),
		},
		activateMerchantResult: MerchantMutationResult{
			Merchant: adminWriteMutationMerchant("ACTIVE"),
		},
		updateStoreResult: StoreMutationResult{
			Store: adminWriteMutationStore("DISABLED"),
		},
		activateStoreResult: StoreMutationResult{
			Store: adminWriteMutationStore("ACTIVE"),
		},
	}
	service, err := NewAdminWriteService(repository)
	if err != nil {
		t.Fatal(err)
	}
	merchantScoped := adminWriteTestAuthorization(
		t,
		auth.PermissionGrant{
			Permission: permissionMerchantWrite,
			Scope:      auth.PermissionGrantScopeMerchant,
			MerchantID: adminWriteTestMerchantID,
		},
		auth.PermissionGrant{
			Permission: permissionStoreWrite,
			Scope:      auth.PermissionGrantScopeMerchant,
			MerchantID: adminWriteTestMerchantID,
		},
	)
	if _, err := service.UpdateMerchant(
		context.Background(),
		merchantScoped,
		validAdminWriteTestUpdateMerchantCommand(),
	); err != nil {
		t.Fatalf("UpdateMerchant: %v", err)
	}
	if _, err := service.UpdateStore(
		context.Background(),
		merchantScoped,
		validAdminWriteTestUpdateStoreCommand(),
	); err != nil {
		t.Fatalf("UpdateStore: %v", err)
	}
	if _, err := service.ActivateStore(
		context.Background(),
		merchantScoped,
		validAdminWriteTestActivateStoreCommand(),
	); err != nil {
		t.Fatalf("ActivateStore: %v", err)
	}
	if _, err := service.ActivateMerchant(
		context.Background(),
		merchantScoped,
		validAdminWriteTestActivateMerchantCommand(),
	); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Merchant-scoped activation error=%v", err)
	}
	if repository.activateMerchantCalls != 0 {
		t.Fatal("Merchant-scoped activation reached repository")
	}

	platform := adminWriteTestAuthorization(t, auth.PermissionGrant{
		Permission: permissionMerchantWrite,
		Scope:      auth.PermissionGrantScopePlatform,
	})
	if _, err := service.ActivateMerchant(
		context.Background(),
		platform,
		validAdminWriteTestActivateMerchantCommand(),
	); err != nil {
		t.Fatalf("Platform ActivateMerchant: %v", err)
	}
}

func TestAdminWriteServiceRejectsInvalidMutationCommands(t *testing.T) {
	repository := &adminWriteRepositoryStub{}
	service, err := NewAdminWriteService(repository)
	if err != nil {
		t.Fatal(err)
	}
	platform := adminWriteTestAuthorization(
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
	merchant := validAdminWriteTestUpdateMerchantCommand()
	merchant.ExpectedVersion = 0
	if _, err := service.UpdateMerchant(
		context.Background(),
		platform,
		merchant,
	); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("zero version error=%v", err)
	}
	store := validAdminWriteTestUpdateStoreCommand()
	store.PricingCurrency = "usdt"
	if _, err := service.UpdateStore(
		context.Background(),
		platform,
		store,
	); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("lowercase currency error=%v", err)
	}
	activate := validAdminWriteTestActivateStoreCommand()
	activate.StoreNo = "m_wrong_type"
	if _, err := service.ActivateStore(
		context.Background(),
		platform,
		activate,
	); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("invalid Store public ref error=%v", err)
	}
	if repository.updateMerchantCalls != 0 ||
		repository.updateStoreCalls != 0 ||
		repository.activateStoreCalls != 0 {
		t.Fatalf("invalid command reached repository: %#v", repository)
	}
}

func TestAdminWriteServiceRejectsRepositoryStateOrVersionDrift(t *testing.T) {
	platform := adminWriteTestAuthorization(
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
	for _, test := range []struct {
		name       string
		repository *adminWriteRepositoryStub
		run        func(*AdminWriteService) error
	}{
		{
			name: "update Merchant returned ACTIVE",
			repository: &adminWriteRepositoryStub{
				updateMerchantResult: MerchantMutationResult{
					Merchant: adminWriteMutationMerchant("ACTIVE"),
				},
			},
			run: func(service *AdminWriteService) error {
				_, err := service.UpdateMerchant(
					context.Background(),
					platform,
					validAdminWriteTestUpdateMerchantCommand(),
				)
				return err
			},
		},
		{
			name: "activate Store wrong version",
			repository: func() *adminWriteRepositoryStub {
				item := adminWriteMutationStore("ACTIVE")
				item.Version = 3
				return &adminWriteRepositoryStub{
					activateStoreResult: StoreMutationResult{Store: item},
				}
			}(),
			run: func(service *AdminWriteService) error {
				_, err := service.ActivateStore(
					context.Background(),
					platform,
					validAdminWriteTestActivateStoreCommand(),
				)
				return err
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			service, err := NewAdminWriteService(test.repository)
			if err != nil {
				t.Fatal(err)
			}
			if err := test.run(service); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("error=%v", err)
			}
		})
	}
}

func TestAdminWriteServicePreservesGranularMutationConflicts(t *testing.T) {
	platform := adminWriteTestAuthorization(t, auth.PermissionGrant{
		Permission: permissionMerchantWrite,
		Scope:      auth.PermissionGrantScopePlatform,
	})
	for _, want := range []error{
		ErrAdminWriteIdempotencyConflict,
		ErrAdminWriteVersionConflict,
		ErrAdminWriteInvalidStateTransition,
		ErrAdminWriteActivationNotReady,
		ErrAdminWritePricingCurrencyUnavailable,
	} {
		repository := &adminWriteRepositoryStub{updateMerchantErr: want}
		service, err := NewAdminWriteService(repository)
		if err != nil {
			t.Fatal(err)
		}
		_, err = service.UpdateMerchant(
			context.Background(),
			platform,
			validAdminWriteTestUpdateMerchantCommand(),
		)
		if !errors.Is(err, want) {
			t.Fatalf("repository error %v normalized to %v", want, err)
		}
	}
}
