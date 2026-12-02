package finalityanchorwitnessdispatchfencepgv2

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchv2"
)

func TestOnlyExportedStoreComposesTrustedArmAndDelegateV2(t *testing.T) {
	starter := &noBeginStarterV2{}
	provider := &inertProviderV2{}
	store, err := newStoreV2(starter, provider, ConfigV2{
		PrincipalID: "principal.candidate", Mode: ModeFencedDispatcherV2,
	})
	if err != nil || store == nil || store.fenced == nil {
		t.Fatalf("store=%v err=%v", store, err)
	}
	for _, bad := range []ConfigV2{
		{}, {PrincipalID: "principal.candidate"},
		{PrincipalID: "BAD", Mode: ModeFencedDispatcherV2},
	} {
		if value, err := newStoreV2(starter, provider, bad); err == nil || value != nil {
			t.Fatalf("bad config accepted: %+v", bad)
		}
	}
	if value, err := newStoreV2(nil, provider, ConfigV2{
		PrincipalID: "principal.candidate", Mode: ModeFencedDispatcherV2,
	}); err == nil || value != nil {
		t.Fatal("nil starter accepted")
	}
}

func TestNarrowConsumptionResolverRequiresNoCredentialCapabilityV2(t *testing.T) {
	resolver, err := newConsumptionResolverV2(&noBeginStarterV2{}, "principal.candidate")
	if err != nil || resolver == nil {
		t.Fatalf("resolver=%v err=%v", resolver, err)
	}
	for _, test := range []struct {
		starter   transactionStarterV2
		principal string
	}{
		{nil, "principal.candidate"},
		{&noBeginStarterV2{}, ""},
		{&noBeginStarterV2{}, "BAD"},
	} {
		if value, constructionErr := newConsumptionResolverV2(test.starter, test.principal); constructionErr == nil || value != nil {
			t.Fatalf("invalid narrow resolver accepted: starter=%v principal=%q", test.starter, test.principal)
		}
	}
}

func TestArmedDelegateConsumesTrustedPermitBeforeEveryEarlyReturnV2(t *testing.T) {
	engine, fence, permit := armedFixtureV2(t)
	starter := &noBeginStarterV2{}
	provider := &inertProviderV2{}
	delegate := &armedEndpointStoreV2{
		starter: starter, credentials: mustCredentialBrokerV2(t, provider), principalID: "principal.candidate",
		mode: ModeFencedDispatcherV2, engine: engine,
	}
	if err := delegate.WithArmedCurrentEndpointForDispatch(
		nil, fence, permit, func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error { return nil },
	); !errors.Is(err, ErrStoreInvariantV2) {
		t.Fatalf("first err=%v", err)
	}
	if err := delegate.WithArmedCurrentEndpointForDispatch(
		context.Background(), fence, permit,
		func(finalityanchorwitnessdispatchv2.ProtectedCurrentEndpointV2) error { return nil },
	); !errors.Is(err, finalityanchorwitnessdispatchfencev2.ErrPermitSpentV2) {
		t.Fatalf("second err=%v", err)
	}
	if starter.begins.Load() != 0 || provider.calls.Load() != 0 {
		t.Fatalf("begin=%d provider=%d", starter.begins.Load(), provider.calls.Load())
	}
}

func TestCommitClassificationUnknownDominatesEveryTreeV2(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want error
	}{
		{"safe", safeBeforeSendErrorV2{}, finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2},
		{"explicit rollback", pgx.ErrTxCommitRollback, finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2},
		{"eof", io.EOF, finalityanchorwitnessdispatchfencev2.ErrCommitUnknownV2},
		{"deadline", context.DeadlineExceeded, finalityanchorwitnessdispatchfencev2.ErrCommitUnknownV2},
		{"joined", errors.Join(safeBeforeSendErrorV2{}, io.EOF), finalityanchorwitnessdispatchfencev2.ErrCommitUnknownV2},
		{"wrapped joined", fmt.Errorf("commit: %w", errors.Join(safeBeforeSendErrorV2{}, io.EOF)), finalityanchorwitnessdispatchfencev2.ErrCommitUnknownV2},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := classifyCommitErrorV2(test.err); !errors.Is(got, test.want) {
				t.Fatalf("got=%v want=%v", got, test.want)
			}
		})
	}
}

func TestCredentialLocatorAlwaysRedactsAndRejectsSerializationV2(t *testing.T) {
	locator := LockedCredentialLocatorV2{
		credentialLocator: "opaque-secret-marker", principalID: "principal.candidate",
		mappingGeneration: 7, clientCertificateSPKISHA256: digestAFixtureV2,
	}
	for _, formatted := range []string{
		fmt.Sprintf("%v", locator), fmt.Sprintf("%+v", locator), fmt.Sprintf("%#v", locator),
		fmt.Sprintf("%s", locator), fmt.Sprintf("%q", locator),
	} {
		if strings.Contains(formatted, "opaque-secret-marker") {
			t.Fatalf("locator leaked: %q", formatted)
		}
	}
	if _, err := locator.MarshalJSON(); err == nil {
		t.Fatal("JSON serialization accepted")
	}
	if _, err := locator.MarshalText(); err == nil {
		t.Fatal("text serialization accepted")
	}
	if _, err := locator.MarshalBinary(); err == nil {
		t.Fatal("binary serialization accepted")
	}
}
