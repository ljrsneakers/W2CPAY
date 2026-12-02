package manualreviewresolution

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
	testUserID     = "018f3f5d-7c7e-7a00-8000-000000000001"
	testSessionID  = "018f3f5d-7c7e-7a00-8000-000000000002"
	testMerchantID = "018f3f5d-7c7e-7a00-8000-000000000003"
	testStoreID    = "018f3f5d-7c7e-7a00-8000-000000000004"
	testGrantID    = "018f3f5d-7c7e-7a00-8000-000000000005"
	testInvoiceNo  = "inv_01ARZ3NDEKTSV4RRFFQ69G5FAV"
)

type repositoryStub struct {
	result  RepositoryResult
	err     error
	calls   int
	command Command
	fn      func(Command) RepositoryResult
}

func (stub *repositoryStub) ResolveNoValidPayment(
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
		UserID:             testUserID,
		SessionID:          testSessionID,
		StepUpProofHash:    sha256.Sum256([]byte("proof")),
		StepUpBindingHash:  sha256.Sum256([]byte("binding")),
		RawBodyHash:        sha256.Sum256([]byte("body")),
		IdempotencyKeyHash: sha256.Sum256([]byte("idempotency")),
		InvoiceNo:          testInvoiceNo,
		ExpectedVersion:    7,
		Reason:             "Watcher and finality evidence prove no valid payment",
		ClientIP:           netip.MustParseAddr("203.0.113.20"),
		UserAgent:          "W2CPay admin test",
		RequestID:          "request-0001",
	}
}

func validTestRepositoryResult(command Command) RepositoryResult {
	return RepositoryResult{
		Disposition:        DispositionResolved,
		ActorUserID:        command.UserID,
		ActorSessionID:     command.SessionID,
		StepUpGrantID:      testGrantID,
		StepUpProofHash:    command.StepUpProofHash,
		StepUpBindingHash:  command.StepUpBindingHash,
		StepUpConsumedAt:   time.Date(2026, 8, 4, 1, 2, 2, 0, time.UTC),
		MerchantID:         testMerchantID,
		StoreID:            testStoreID,
		InvoiceNo:          command.InvoiceNo,
		ExpectedVersion:    command.ExpectedVersion,
		PreviousStatus:     PreviousStatusManualReview,
		Status:             "PENDING",
		InvoiceVersion:     command.ExpectedVersion + 1,
		ActionCode:         command.ActionCode,
		ResolutionCode:     command.ResolutionCode,
		RawBodyHash:        command.RawBodyHash,
		IdempotencyKeyHash: command.IdempotencyKeyHash,
		RequestFingerprint: command.RequestFingerprint,
		ResolvedAt:         time.Date(2026, 8, 4, 1, 2, 3, 0, time.UTC),
	}
}

func TestServiceResolvesWithDerivedCommandAndValidatesScope(t *testing.T) {
	repository := &repositoryStub{fn: validTestRepositoryResult}
	service, err := NewService(repository)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	input := validTestInput()
	result, err := service.ResolveNoValidPayment(
		context.Background(),
		testAuthorization(t, auth.PermissionGrantScopeMerchant, testMerchantID),
		input,
	)
	if err != nil {
		t.Fatalf("ResolveNoValidPayment: %v", err)
	}
	if result.InvoiceNo != testInvoiceNo || result.Status != "PENDING" ||
		result.InvoiceVersion != 8 || result.Disposition != DispositionResolved {
		t.Fatalf("unexpected result: %+v", result)
	}
	if repository.calls != 1 || repository.command.ActionCode != ActionCode ||
		repository.command.ResolutionCode != ResolutionCode ||
		repository.command.RequestFingerprint == [sha256.Size]byte{} {
		t.Fatalf("repository received an invalid derived command: %+v", repository.command)
	}
	if repository.command.InvoiceNo != input.InvoiceNo ||
		repository.command.ExpectedVersion != input.ExpectedVersion ||
		repository.command.Reason != input.Reason {
		t.Fatalf("command identity drifted: %+v", repository.command)
	}
}

func TestServiceReturnsHistoricalIdempotentReplay(t *testing.T) {
	repository := &repositoryStub{fn: func(command Command) RepositoryResult {
		result := validTestRepositoryResult(command)
		result.Disposition = DispositionReplayed
		result.Status = "EXPIRED"
		return result
	}}
	service, _ := NewService(repository)
	result, err := service.ResolveNoValidPayment(
		context.Background(),
		testAuthorization(t, auth.PermissionGrantScopePlatform, ""),
		validTestInput(),
	)
	if err != nil || result.Disposition != DispositionReplayed ||
		result.Status != "EXPIRED" {
		t.Fatalf("unexpected replay result=%+v err=%v", result, err)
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
			_, err := service.ResolveNoValidPayment(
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
		"invoice":   func(value *Input) { value.InvoiceNo = "inv_short" },
		"version":   func(value *Input) { value.ExpectedVersion = 0 },
		"reason":    func(value *Input) { value.Reason = "short" },
		"proof":     func(value *Input) { value.StepUpProofHash = [sha256.Size]byte{} },
		"binding":   func(value *Input) { value.StepUpBindingHash = [sha256.Size]byte{} },
		"body-hash": func(value *Input) { value.RawBodyHash = [sha256.Size]byte{} },
		"zoned-ip": func(value *Input) {
			value.ClientIP = netip.MustParseAddr("fe80::1%w2cpay-test")
		},
		"idempotency": func(value *Input) {
			value.IdempotencyKeyHash = [sha256.Size]byte{}
		},
		"ip": func(value *Input) { value.ClientIP = netip.Addr{} },
		"reason-secret": func(value *Input) {
			value.Reason = "Investigated password=super-secret carrier"
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			repository := &repositoryStub{fn: validTestRepositoryResult}
			service, _ := NewService(repository)
			input := validTestInput()
			mutate(&input)
			_, err := service.ResolveNoValidPayment(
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

func TestServiceRejectsRepositoryIdentityAndVersionMismatches(t *testing.T) {
	tests := map[string]func(*RepositoryResult){
		"invoice":          func(value *RepositoryResult) { value.InvoiceNo = "inv_01ARZ3NDEKTSV4RRFFQ69G5FAW" },
		"actor":            func(value *RepositoryResult) { value.ActorUserID = testSessionID },
		"step-up-grant":    func(value *RepositoryResult) { value.StepUpGrantID = "invalid" },
		"step-up-proof":    func(value *RepositoryResult) { value.StepUpProofHash[0] ^= 1 },
		"step-up-binding":  func(value *RepositoryResult) { value.StepUpBindingHash[0] ^= 1 },
		"step-up-consumed": func(value *RepositoryResult) { value.StepUpConsumedAt = time.Time{} },
		"step-up-after-result": func(value *RepositoryResult) {
			value.StepUpConsumedAt = value.ResolvedAt.Add(time.Second)
		},
		"store":            func(value *RepositoryResult) { value.StoreID = "invalid" },
		"merchant-scope":   func(value *RepositoryResult) { value.MerchantID = "018f3f5d-7c7e-7a00-8000-000000000099" },
		"expected-version": func(value *RepositoryResult) { value.ExpectedVersion++ },
		"new-version":      func(value *RepositoryResult) { value.InvoiceVersion++ },
		"previous-status":  func(value *RepositoryResult) { value.PreviousStatus = "PAID" },
		"target":           func(value *RepositoryResult) { value.Status = "PAID" },
		"action":           func(value *RepositoryResult) { value.ActionCode = "invoice.force_paid" },
		"resolution":       func(value *RepositoryResult) { value.ResolutionCode = "FORCED" },
		"body-hash":        func(value *RepositoryResult) { value.RawBodyHash[0] ^= 1 },
		"idempotency":      func(value *RepositoryResult) { value.IdempotencyKeyHash[0] ^= 1 },
		"fingerprint":      func(value *RepositoryResult) { value.RequestFingerprint[0] ^= 1 },
		"disposition":      func(value *RepositoryResult) { value.Disposition = "CREATED" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			repository := &repositoryStub{fn: func(command Command) RepositoryResult {
				result := validTestRepositoryResult(command)
				mutate(&result)
				return result
			}}
			service, _ := NewService(repository)
			_, err := service.ResolveNoValidPayment(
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
		ErrIdempotencyConflict,
		ErrVersionConflict,
		ErrInvalidState,
		ErrConflict,
	}
	for _, want := range tests {
		repository := &repositoryStub{err: want}
		service, _ := NewService(repository)
		_, got := service.ResolveNoValidPayment(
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
	_, got := service.ResolveNoValidPayment(
		context.Background(),
		testAuthorization(t, auth.PermissionGrantScopePlatform, ""),
		validTestInput(),
	)
	if got != ErrUnavailable {
		t.Fatalf("unknown dependency detail escaped: %v", got)
	}
}

func TestRequestFingerprintBindsVersionReasonAndInvoice(t *testing.T) {
	base := validTestInput()
	want := requestFingerprint(base)
	for name, mutate := range map[string]func(*Input){
		"invoice": func(value *Input) { value.InvoiceNo = "inv_01ARZ3NDEKTSV4RRFFQ69G5FAW" },
		"version": func(value *Input) { value.ExpectedVersion++ },
		"reason":  func(value *Input) { value.Reason += "." },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := base
			mutate(&candidate)
			if requestFingerprint(candidate) == want {
				t.Fatal("fingerprint did not bind field")
			}
		})
	}
}
