package finalityanchorwitnesscredentialrotationwriterv2

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
)

const (
	testUserV2    = "019fa811-1234-7123-8123-1234567890ab"
	testSessionV2 = "019fa812-1234-7123-8123-1234567890ab"
)

type storeFixtureV2 struct {
	mu     sync.Mutex
	writer *WriterV2
	calls  int
	view   AuthorizedFieldsV2
	err    error
}

type storeFactoryFixtureV2 struct {
	store        *storeFixtureV2
	err          error
	wrongBinding bool
	panicValue   bool
}

func (factory *storeFactoryFixtureV2) NewStoreForWriterV2(writer *WriterV2) (StoreV2, error) {
	if factory.panicValue {
		panic("factory panic")
	}
	if factory.err != nil {
		return nil, factory.err
	}
	if factory.store == nil {
		return nil, nil
	}
	if !factory.wrongBinding {
		factory.store.writer = writer
	}
	return factory.store, nil
}

func (store *storeFixtureV2) BoundWriterV2() *WriterV2 { return store.writer }

type panicStoreFixtureV2 struct {
	writer       *WriterV2
	panicBound   bool
	panicExecute bool
}

func (store *panicStoreFixtureV2) BoundWriterV2() *WriterV2 {
	if store.panicBound {
		panic("bound panic")
	}
	return store.writer
}

func (store *panicStoreFixtureV2) ExecuteAuthorizedV2(context.Context, AuthorizedCommandV2) (OutcomeV2, error) {
	if store.panicExecute {
		panic("execute panic")
	}
	return OutcomeV2{}, nil
}

type panicStoreFactoryFixtureV2 struct{ store *panicStoreFixtureV2 }

func (factory *panicStoreFactoryFixtureV2) NewStoreForWriterV2(writer *WriterV2) (StoreV2, error) {
	factory.store.writer = writer
	return factory.store, nil
}

func (store *storeFixtureV2) ExecuteAuthorizedV2(_ context.Context, command AuthorizedCommandV2) (OutcomeV2, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.calls++
	view, err := store.writer.ViewAuthorizedV2(command)
	if err != nil {
		return OutcomeV2{}, err
	}
	store.view = view
	if store.err != nil {
		return OutcomeV2{}, store.err
	}
	return OutcomeV2{CommandSHA256: view.CommandSHA256, PrincipalID: "principal.candidate", PolicyRevision: 20}, nil
}

func TestWriterRequiresAuthenticatedPlatformAuthorityV2(t *testing.T) {
	store := &storeFixtureV2{}
	writer, err := New(&storeFactoryFixtureV2{store: store})
	if err != nil {
		t.Fatal(err)
	}
	principal := principalFixtureV2(t, true)
	fields := commandFixtureV2()
	outcome, err := writer.AuthorizeAndExecuteV2(context.Background(), principal, fields)
	if err != nil || outcome.CommandSHA256 != fields.CommandSHA256 || store.calls != 1 ||
		store.view.ActorUserID != principal.UserID || store.view.SessionID != principal.SessionID ||
		store.view.ClientIP != fields.ClientIP {
		t.Fatalf("authorized command mismatch: outcome=%+v calls=%d view=%+v err=%v", outcome, store.calls, store.view, err)
	}

	for name, mutate := range map[string]func(*auth.AdminRequestPrincipal, *CommandFieldsV2){
		"no permission":     func(p *auth.AdminRequestPrincipal, _ *CommandFieldsV2) { *p = principalFixtureV2(t, false) },
		"bad user":          func(p *auth.AdminRequestPrincipal, _ *CommandFieldsV2) { p.UserID = "not-uuid" },
		"zero proof":        func(_ *auth.AdminRequestPrincipal, f *CommandFieldsV2) { f.StepUpProofSHA256 = [32]byte{} },
		"bad command":       func(_ *auth.AdminRequestPrincipal, f *CommandFieldsV2) { f.CommandSHA256 = "bad" },
		"unspecified ip":    func(_ *auth.AdminRequestPrincipal, f *CommandFieldsV2) { f.ClientIP = netip.IPv4Unspecified() },
		"secret user agent": func(_ *auth.AdminRequestPrincipal, f *CommandFieldsV2) { f.UserAgent = "Authorization: Bearer leaked" },
	} {
		t.Run(name, func(t *testing.T) {
			p, f := principalFixtureV2(t, true), commandFixtureV2()
			mutate(&p, &f)
			before := store.calls
			_, callErr := writer.AuthorizeAndExecuteV2(context.Background(), p, f)
			if callErr == nil || store.calls != before {
				t.Fatalf("invalid input reached Store: %v", callErr)
			}
		})
	}
}

func TestAuthorizedCommandIsIssuerBoundTamperProofAndRedactedV2(t *testing.T) {
	storeA, storeB := &storeFixtureV2{}, &storeFixtureV2{}
	writerA, _ := New(&storeFactoryFixtureV2{store: storeA})
	writerB, _ := New(&storeFactoryFixtureV2{store: storeB})
	binding := &authorizedBindingV2{issuer: writerA, fields: AuthorizedFieldsV2{
		CommandID: "rotation.command.001", CommandSHA256: strings.Repeat("a", 64),
		ActorUserID: testUserV2, SessionID: testSessionV2, RawBodySHA256: digestFixtureV2(1),
		StepUpProofSHA256: digestFixtureV2(2), StepUpBindingSHA256: digestFixtureV2(3),
		IdempotencySHA256: digestFixtureV2(4), ClientIP: netip.MustParseAddr("203.0.113.10"),
		Reason: "scheduled credential rotation", RequestID: "request-001", UserAgent: "w2cpay-admin/1",
	}}
	binding.seal = writerA.sealV2(binding.fields)
	command := AuthorizedCommandV2{binding: binding}
	if _, err := writerA.ViewAuthorizedV2(command); err != nil {
		t.Fatal(err)
	}
	if _, err := writerB.ViewAuthorizedV2(command); !errors.Is(err, ErrWriterInvariantV2) {
		t.Fatalf("foreign issuer accepted: %v", err)
	}
	binding.fields.CommandID = "rotation.command.tampered"
	if _, err := writerA.ViewAuthorizedV2(command); !errors.Is(err, ErrWriterInvariantV2) {
		t.Fatalf("tamper accepted: %v", err)
	}
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if rendered := fmt.Sprintf(format, command); rendered != "<redacted-authorized-credential-rotation>" {
			t.Fatalf("format leaked: %q", rendered)
		}
	}
	if _, err := command.MarshalJSON(); !errors.Is(err, ErrWriterInvariantV2) {
		t.Fatalf("serialization accepted: %v", err)
	}
}

func TestWriterConstructionContextAndStoreErrorsV2(t *testing.T) {
	if _, err := New(nil); !errors.Is(err, ErrWriterInvariantV2) {
		t.Fatalf("nil factory accepted: %v", err)
	}
	var typedNil *storeFactoryFixtureV2
	if _, err := New(typedNil); !errors.Is(err, ErrWriterInvariantV2) {
		t.Fatalf("typed nil factory accepted: %v", err)
	}
	if _, err := New(&storeFactoryFixtureV2{}); !errors.Is(err, ErrWriterInvariantV2) {
		t.Fatalf("nil Store result accepted: %v", err)
	}
	if _, err := New(&storeFactoryFixtureV2{store: &storeFixtureV2{}, wrongBinding: true}); !errors.Is(err, ErrWriterInvariantV2) {
		t.Fatalf("wrong Store binding accepted: %v", err)
	}
	if _, err := New(&storeFactoryFixtureV2{err: errors.New("factory failure")}); !errors.Is(err, ErrWriterInvariantV2) {
		t.Fatalf("factory error accepted: %v", err)
	}
	if _, err := New(&storeFactoryFixtureV2{panicValue: true}); !errors.Is(err, ErrWriterInvariantV2) {
		t.Fatalf("factory panic escaped: %v", err)
	}
	if _, err := New(&panicStoreFactoryFixtureV2{store: &panicStoreFixtureV2{panicBound: true}}); !errors.Is(err, ErrWriterInvariantV2) {
		t.Fatalf("binding panic escaped: %v", err)
	}
	store := &storeFixtureV2{err: errors.New("store failure")}
	writer, _ := New(&storeFactoryFixtureV2{store: store})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := writer.AuthorizeAndExecuteV2(ctx, principalFixtureV2(t, true), commandFixtureV2()); !errors.Is(err, ErrWriterUnavailableV2) {
		t.Fatalf("canceled context accepted: %v", err)
	}
	if _, err := writer.AuthorizeAndExecuteV2(context.Background(), principalFixtureV2(t, true), commandFixtureV2()); err == nil || err.Error() != "store failure" {
		t.Fatalf("Store error changed: %v", err)
	}
	panicStore := &panicStoreFixtureV2{panicExecute: true}
	panicWriter, err := New(&panicStoreFactoryFixtureV2{store: panicStore})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = panicWriter.AuthorizeAndExecuteV2(context.Background(), principalFixtureV2(t, true), commandFixtureV2()); !errors.Is(err, ErrWriterUnavailableV2) {
		t.Fatalf("Store panic escaped: %v", err)
	}
}

func principalFixtureV2(t *testing.T, allowed bool) auth.AdminRequestPrincipal {
	t.Helper()
	grants := []auth.PermissionGrant(nil)
	if allowed {
		grants = []auth.PermissionGrant{{Permission: PermissionV2, Scope: auth.PermissionGrantScopePlatform}}
	}
	authorization, err := auth.NewAuthorization([]string{PermissionV2}, grants)
	if err != nil {
		t.Fatal(err)
	}
	return auth.AdminRequestPrincipal{UserID: testUserV2, SessionID: testSessionV2, Username: "admin", Email: "admin@example.invalid", Authorization: authorization}
}

func commandFixtureV2() CommandFieldsV2 {
	return CommandFieldsV2{CommandID: "rotation.command.001", CommandSHA256: strings.Repeat("a", 64),
		RawBodySHA256: digestFixtureV2(1), StepUpProofSHA256: digestFixtureV2(2),
		StepUpBindingSHA256: digestFixtureV2(3), IdempotencySHA256: digestFixtureV2(4),
		ClientIP: netip.MustParseAddr("203.0.113.10"), Reason: "scheduled credential rotation",
		RequestID: "request-001", UserAgent: "w2cpay-admin/1"}
}

func digestFixtureV2(value byte) [32]byte { var result [32]byte; result[0] = value; return result }
