package finalityegressnetwork

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"sync"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitynetwork"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitysecondobserver"
)

type primaryCall struct {
	done  chan struct{}
	value finalitynetwork.Observation
	err   error
}
type CompositeObserver struct {
	primary             finalitynetwork.Observer
	secondary           finalitysecondobserver.Observer
	mu                  sync.Mutex
	calls               map[string]*primaryCall
	ipv4BootstrapSHA256 string
	ipv6BootstrapSHA256 string
}

func NewCompositeObserver(primary finalitynetwork.Observer, secondary finalitysecondobserver.Observer, ipv4BootstrapSHA256, ipv6BootstrapSHA256 string) (*CompositeObserver, error) {
	if primary == nil || secondary == nil || !validDigest(ipv4BootstrapSHA256) || !validDigest(ipv6BootstrapSHA256) {
		return nil, errors.New("invalid egress observers")
	}
	return &CompositeObserver{primary: primary, secondary: secondary, calls: map[string]*primaryCall{}, ipv4BootstrapSHA256: ipv4BootstrapSHA256, ipv6BootstrapSHA256: ipv6BootstrapSHA256}, nil
}
func (o *CompositeObserver) primaryObservation(ctx context.Context, prefix string) (finalitynetwork.Observation, error) {
	if o == nil || ctx == nil {
		return finalitynetwork.Observation{}, errors.New("invalid observer")
	}
	o.mu.Lock()
	call, exists := o.calls[prefix]
	if !exists {
		call = &primaryCall{done: make(chan struct{})}
		o.calls[prefix] = call
		go func() {
			call.value, call.err = o.primary.Observe(ctx, prefix)
			close(call.done)
			o.mu.Lock()
			delete(o.calls, prefix)
			o.mu.Unlock()
		}()
	}
	o.mu.Unlock()
	select {
	case <-ctx.Done():
		return finalitynetwork.Observation{}, ctx.Err()
	case <-call.done:
		return call.value, call.err
	}
}
func (o *CompositeObserver) ObserveRIPEStat(ctx context.Context, prefix string) (RouteObservation, error) {
	value, err := o.primaryObservation(ctx, prefix)
	if err != nil {
		return RouteObservation{}, err
	}
	return RouteObservation{HostPrefix: value.IPPrefix, RoutedPrefix: value.RoutedPrefix, OriginASN: value.OriginASN, EvidenceSHA256: value.BGPEvidenceSHA256, ObservedAt: value.BGPObservedAt}, nil
}
func (o *CompositeObserver) LookupRDAP(ctx context.Context, prefix string) (RDAPObservation, error) {
	value, err := o.primaryObservation(ctx, prefix)
	if err != nil {
		return RDAPObservation{}, err
	}
	parsed, parseErr := netip.ParsePrefix(value.IPPrefix)
	if parseErr != nil {
		return RDAPObservation{}, errors.New("invalid primary prefix")
	}
	bootstrap := o.ipv6BootstrapSHA256
	if parsed.Addr().Is4() {
		bootstrap = o.ipv4BootstrapSHA256
	}
	return RDAPObservation{HostPrefix: value.IPPrefix, ServiceHost: value.RDAPServiceHost, Handle: value.RDAPHandle, NetworkOwnerID: value.NetworkOwnerID, StartAddress: value.RDAPStartAddress, EndAddress: value.RDAPEndAddress, BootstrapSHA256: bootstrap, EvidenceSHA256: value.RDAPEvidenceSHA256, ObservedAt: value.RDAPObservedAt}, nil
}
func (o *CompositeObserver) ObserveRouteViews(ctx context.Context, prefix string) (RouteViewsObservation, error) {
	value, err := o.secondary.ObserveRoute(ctx, prefix)
	if err != nil {
		return RouteViewsObservation{}, err
	}
	peers := make([]PeerObservation, len(value.Peers))
	for index, item := range value.Peers {
		peers[index] = PeerObservation{PeerASN: item.PeerASN, PeerAddress: item.PeerAddress, CollectorID: item.CollectorID, ASPathSHA256: adapterDigest([]byte(item.ASPath)), ObservedAt: item.ObservedAt}
	}
	return RouteViewsObservation{HostPrefix: value.HostPrefix, RoutedPrefix: value.RoutedPrefix, OriginASN: value.OriginASN, Peers: peers, EvidenceSHA256: value.EvidenceSHA256, ObservedAt: value.ObservedAt}, nil
}
func adapterDigest(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
func (o *CompositeObserver) ValidateRPKI(ctx context.Context, prefix string, asn uint32) (RPKIObservation, error) {
	value, err := o.secondary.ValidateOrigin(ctx, prefix, asn)
	if err != nil {
		return RPKIObservation{}, err
	}
	return RPKIObservation{RoutedPrefix: value.Prefix, OriginASN: value.OriginASN, Validity: value.Validity, InstanceID: value.InstanceID, BuildSHA256: value.BuildSHA256, TALSetSHA256: value.TALSetSHA256, SyncEvidenceSHA256: value.SyncEvidenceSHA256, EvidenceSHA256: value.EvidenceSHA256, SynchronizedAt: value.SynchronizedAt, ObservedAt: value.ObservedAt}, nil
}
