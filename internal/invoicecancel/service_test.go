package invoicecancel

import (
	"context"
	"errors"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	testUserID     = "018f3f5d-7c7e-7a00-8000-000000000001"
	testMerchantID = "018f3f5d-7c7e-7a00-8000-000000000003"
	testInvoiceNo  = "inv_01ARZ3NDEKTSV4RRFFQ69G5FAV"
	testReason     = "Watcher and finality evidence prove the invoice was never funded"
)

type repositoryStub struct {
	result  RepositoryResult
	err     error
	calls   int
	command Command
	fn      func(Command) RepositoryResult
}

func (stub *repositoryStub) CancelUnfundedInvoice(
	_ context.Context,
	command Command,
) (RepositoryResult, error) {
	stub.calls++
	stub.command = command
	if stub.fn != nil {
		return stub.fn(command), stub.err
	}
	return stub.result, stub.err
}

func testAuthorization(
	t *testing.T,
	scope auth.PermissionGrantScope,
	merchantID string,
) *auth.Authorization {
	t.Helper()
	authorization, err := auth.NewAuthorization(
		[]string{Permission},
		[]auth.PermissionGrant{{
			Permission: Permission,
			Scope:      scope,
			MerchantID: merchantID,
		}},
	)
	if err != nil {
		t.Fatalf("NewAuthorization: %v", err)
	}
	return authorization
}

func validTestInput() Input {
	return Input{
		UserID:          testUserID,
		InvoiceNo:       testInvoiceNo,
		ExpectedVersion: 7,
		Reason:          testReason,
		RequestID:       "request-0001",
	}
}

func validTestRepositoryResult(command Command) RepositoryResult {
	return RepositoryResult{
		MerchantID:     testMerchantID,
		InvoiceNo:      command.InvoiceNo,
		Status:         cancelledStatus,
		InvoiceVersion: command.ExpectedVersion + 1,
	}
}

func TestServiceCancelsWithDerivedMerchantScope(t *testing.T) {
	repository := &repositoryStub{fn: validTestRepositoryResult}
	service, err := NewService(repository)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	input := validTestInput()
	result, err := service.CancelInvoice(
		context.Background(),
		testAuthorization(t, auth.PermissionGrantScopeMerchant, testMerchantID),
		input,
	)
	if err != nil {
		t.Fatalf("CancelInvoice: %v", err)
	}
	if result.InvoiceNo != testInvoiceNo || result.PreviousStatus != "PENDING" ||
		result.Status != "CANCELLED" || result.InvoiceVersion != 8 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if repository.calls != 1 || repository.command.ActionCode != ActionCode {
		t.Fatalf("repository received an invalid derived command: %+v", repository.command)
	}
	if repository.command.ScopePlatformAllowed ||
		len(repository.command.ScopeMerchantIDs) != 1 ||
		repository.command.ScopeMerchantIDs[0] != testMerchantID {
		t.Fatalf("merchant scope did not reach repository: %+v", repository.command)
	}
	if repository.command.InvoiceNo != input.InvoiceNo ||
		repository.command.ExpectedVersion != input.ExpectedVersion ||
		repository.command.Reason != input.Reason {
		t.Fatalf("command identity drifted: %+v", repository.command)
	}
}

func TestServiceDerivesPlatformScope(t *testing.T) {
	repository := &repositoryStub{fn: validTestRepositoryResult}
	service, _ := NewService(repository)
	_, err := service.CancelInvoice(
		context.Background(),
		testAuthorization(t, auth.PermissionGrantScopePlatform, ""),
		validTestInput(),
	)
	if err != nil {
		t.Fatalf("CancelInvoice: %v", err)
	}
	if !repository.command.ScopePlatformAllowed ||
		len(repository.command.ScopeMerchantIDs) != 0 {
		t.Fatalf("platform scope not derived: %+v", repository.command)
	}
}

func TestServiceRejectsUnauthorizedBeforeRepository(t *testing.T) {
	repository := &repositoryStub{fn: validTestRepositoryResult}
	service, _ := NewService(repository)
	knownOnly, err := auth.NewAuthorization([]string{Permission}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, authorization := range map[string]*auth.Authorization{
		"nil":        nil,
		"known-only": knownOnly,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := service.CancelInvoice(
				context.Background(), authorization, validTestInput(),
			)
			if !errors.Is(err, ErrForbidden) {
				t.Fatalf("got %v, want ErrForbidden", err)
			}
		})
	}
	if repository.calls != 0 {
		t.Fatalf("unauthorized request reached repository %d times", repository.calls)
	}
}

func TestServiceRejectsInvalidInputsBeforeRepository(t *testing.T) {
	tests := map[string]func(*Input){
		"invoice":    func(value *Input) { value.InvoiceNo = "inv_short" },
		"version":    func(value *Input) { value.ExpectedVersion = 0 },
		"reason":     func(value *Input) { value.Reason = "short" },
		"user":       func(value *Input) { value.UserID = "invalid" },
		"request-id": func(value *Input) { value.RequestID = "" },
		"reason-secret": func(value *Input) {
			value.Reason = "Investigated password=super-secret carrier detail"
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			repository := &repositoryStub{fn: validTestRepositoryResult}
			service, _ := NewService(repository)
			input := validTestInput()
			mutate(&input)
			_, err := service.CancelInvoice(
				context.Background(),
				testAuthorization(t, auth.PermissionGrantScopePlatform, ""),
				input,
			)
			if !errors.Is(err, ErrInvalidRequest) || repository.calls != 0 {
				t.Fatalf("err=%v calls=%d", err, repository.calls)
			}
		})
	}
}

func TestServiceRejectsRepositoryResultMismatches(t *testing.T) {
	tests := map[string]func(*RepositoryResult){
		"invoice":        func(value *RepositoryResult) { value.InvoiceNo = "inv_01ARZ3NDEKTSV4RRFFQ69G5FAW" },
		"bad-merchant":   func(value *RepositoryResult) { value.MerchantID = "invalid" },
		"merchant-scope": func(value *RepositoryResult) { value.MerchantID = "018f3f5d-7c7e-7a00-8000-000000000099" },
		"target":         func(value *RepositoryResult) { value.Status = "PAID" },
		"new-version":    func(value *RepositoryResult) { value.InvoiceVersion++ },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			repository := &repositoryStub{fn: func(command Command) RepositoryResult {
				result := validTestRepositoryResult(command)
				mutate(&result)
				return result
			}}
			service, _ := NewService(repository)
			_, err := service.CancelInvoice(
				context.Background(),
				testAuthorization(t, auth.PermissionGrantScopeMerchant, testMerchantID),
				validTestInput(),
			)
			if !errors.Is(err, ErrInvalidResult) {
				t.Fatalf("got %v, want ErrInvalidResult", err)
			}
		})
	}
}

func TestServiceNormalizesConflictErrorsWithoutDatabaseDetail(t *testing.T) {
	tests := []error{
		ErrVersionConflict,
		ErrInvalidState,
		ErrNotFound,
		ErrConflict,
	}
	for _, want := range tests {
		repository := &repositoryStub{err: want}
		service, _ := NewService(repository)
		_, got := service.CancelInvoice(
			context.Background(),
			testAuthorization(t, auth.PermissionGrantScopePlatform, ""),
			validTestInput(),
		)
		if !errors.Is(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	repository := &repositoryStub{err: errors.New("pq: secret internal row detail")}
	service, _ := NewService(repository)
	_, got := service.CancelInvoice(
		context.Background(),
		testAuthorization(t, auth.PermissionGrantScopePlatform, ""),
		validTestInput(),
	)
	if got != ErrUnavailable {
		t.Fatalf("unknown dependency detail escaped: %v", got)
	}
}
