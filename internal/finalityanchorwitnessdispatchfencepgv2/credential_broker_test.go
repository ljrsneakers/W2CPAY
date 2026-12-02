package finalityanchorwitnessdispatchfencepgv2

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
)

type brokerProviderFixtureV2 struct {
	calls atomic.Uint32
	lease CredentialLeaseV2
}

func (provider *brokerProviderFixtureV2) AcquireSignerForLockedCredentialV2(
	context.Context,
	LockedCredentialLocatorV2,
) (CredentialLeaseV2, error) {
	provider.calls.Add(1)
	return provider.lease, nil
}

func TestCredentialBrokerTicketIsBoundAndOneShotV2(t *testing.T) {
	provider := &brokerProviderFixtureV2{lease: &flowLeaseV2{}}
	broker, err := newCredentialBrokerV2(provider)
	if err != nil {
		t.Fatal(err)
	}
	locator := LockedCredentialLocatorV2{
		credentialLocator:           "credential.fixture",
		principalID:                 "principal.candidate",
		mappingGeneration:           8,
		clientCertificateSPKISHA256: digestAFixtureV2,
	}
	fenceSHA := digestBFixtureV2
	ticket, err := broker.issueV2(locator, fenceSHA)
	if err != nil {
		t.Fatal(err)
	}

	const contenders = 100
	var successes atomic.Uint32
	var wait sync.WaitGroup
	for range contenders {
		wait.Add(1)
		go func(copyTicket credentialBrokerTicketV2) {
			defer wait.Done()
			if _, acquireErr := broker.acquireV2(context.Background(), copyTicket, locator, fenceSHA); acquireErr == nil {
				successes.Add(1)
			}
		}(ticket)
	}
	wait.Wait()
	if successes.Load() != 1 || provider.calls.Load() != 1 {
		t.Fatalf("one-shot broker mismatch: successes=%d provider_calls=%d", successes.Load(), provider.calls.Load())
	}
}

func TestCredentialBrokerRejectsWrongIssuerAndBindingV2(t *testing.T) {
	provider := &brokerProviderFixtureV2{lease: &flowLeaseV2{}}
	broker, err := newCredentialBrokerV2(provider)
	if err != nil {
		t.Fatal(err)
	}
	other, err := newCredentialBrokerV2(provider)
	if err != nil {
		t.Fatal(err)
	}
	locator := LockedCredentialLocatorV2{
		credentialLocator:           "credential.fixture",
		principalID:                 "principal.candidate",
		mappingGeneration:           8,
		clientCertificateSPKISHA256: digestAFixtureV2,
	}
	fenceSHA := digestBFixtureV2
	ticket, err := broker.issueV2(locator, fenceSHA)
	if err != nil {
		t.Fatal(err)
	}
	wrongLocator := locator
	wrongLocator.mappingGeneration++
	for name, attempt := range map[string]func() error{
		"wrong issuer": func() error {
			_, value := other.acquireV2(context.Background(), ticket, locator, fenceSHA)
			return value
		},
		"wrong locator": func() error {
			_, value := broker.acquireV2(context.Background(), ticket, wrongLocator, fenceSHA)
			return value
		},
		"wrong fence": func() error {
			_, value := broker.acquireV2(context.Background(), ticket, locator, digestCFixtureV2)
			return value
		},
		"zero ticket": func() error {
			_, value := broker.acquireV2(context.Background(), credentialBrokerTicketV2{}, locator, fenceSHA)
			return value
		},
	} {
		if attempt() == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if provider.calls.Load() != 0 {
		t.Fatalf("provider touched by invalid ticket: %d", provider.calls.Load())
	}
	if _, err = broker.acquireV2(context.Background(), ticket, locator, fenceSHA); err != nil || provider.calls.Load() != 1 {
		t.Fatalf("legitimate ticket rejected: %v calls=%d", err, provider.calls.Load())
	}
}
