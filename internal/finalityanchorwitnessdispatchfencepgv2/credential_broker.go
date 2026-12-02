package finalityanchorwitnessdispatchfencepgv2

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"sync/atomic"
)

const credentialBrokerSecretBytesV2 = 32

type credentialBrokerV2 struct {
	provider CredentialProviderV2
	secret   [credentialBrokerSecretBytesV2]byte
}

type credentialBrokerTicketStateV2 struct {
	broker      *credentialBrokerV2
	fingerprint [sha256.Size]byte
	consumed    atomic.Uint32
}

type credentialBrokerTicketV2 struct {
	state *credentialBrokerTicketStateV2
}

func newCredentialBrokerV2(provider CredentialProviderV2) (*credentialBrokerV2, error) {
	if provider == nil {
		return nil, ErrInvalidConfigurationV2
	}
	value := &credentialBrokerV2{provider: provider}
	if _, err := rand.Read(value.secret[:]); err != nil {
		return nil, ErrInvalidConfigurationV2
	}
	return value, nil
}

func (broker *credentialBrokerV2) issueV2(
	locator LockedCredentialLocatorV2,
	fenceSHA256 string,
) (credentialBrokerTicketV2, error) {
	if broker == nil || broker.provider == nil || !digestV2.MatchString(fenceSHA256) ||
		!credentialLocatorV2.MatchString(locator.credentialLocator) ||
		!principalIdentifierV2.MatchString(locator.principalID) ||
		!digestV2.MatchString(locator.clientCertificateSPKISHA256) || locator.mappingGeneration == 0 {
		return credentialBrokerTicketV2{}, ErrStoreInvariantV2
	}
	return credentialBrokerTicketV2{state: &credentialBrokerTicketStateV2{
		broker:      broker,
		fingerprint: broker.fingerprintV2(locator, fenceSHA256),
	}}, nil
}

func (broker *credentialBrokerV2) acquireV2(
	ctx context.Context,
	ticket credentialBrokerTicketV2,
	locator LockedCredentialLocatorV2,
	fenceSHA256 string,
) (CredentialLeaseV2, error) {
	if broker == nil || ticket.state == nil || ticket.state.broker != broker {
		return nil, ErrStoreInvariantV2
	}
	expected := broker.fingerprintV2(locator, fenceSHA256)
	if !hmac.Equal(ticket.state.fingerprint[:], expected[:]) {
		return nil, ErrStoreInvariantV2
	}
	if !ticket.state.consumed.CompareAndSwap(0, 1) {
		return nil, ErrStoreInvariantV2
	}
	return broker.provider.AcquireSignerForLockedCredentialV2(ctx, locator)
}

func (broker *credentialBrokerV2) fingerprintV2(
	locator LockedCredentialLocatorV2,
	fenceSHA256 string,
) [sha256.Size]byte {
	mac := hmac.New(sha256.New, broker.secret[:])
	writeBrokerFieldV2(mac.Write, locator.credentialLocator)
	writeBrokerFieldV2(mac.Write, locator.principalID)
	var generation [8]byte
	binary.BigEndian.PutUint64(generation[:], locator.mappingGeneration)
	_, _ = mac.Write(generation[:])
	writeBrokerFieldV2(mac.Write, locator.clientCertificateSPKISHA256)
	writeBrokerFieldV2(mac.Write, fenceSHA256)
	var value [sha256.Size]byte
	copy(value[:], mac.Sum(nil))
	return value
}

func writeBrokerFieldV2(write func([]byte) (int, error), value string) {
	var length [8]byte
	binary.BigEndian.PutUint64(length[:], uint64(len(value)))
	_, _ = write(length[:])
	_, _ = write([]byte(value))
}
