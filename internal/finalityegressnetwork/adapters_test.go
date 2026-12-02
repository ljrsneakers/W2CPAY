package finalityegressnetwork

import (
	"context"
	"errors"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitynetwork"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitysecondobserver"
)

type primaryFixture struct {
	calls   atomic.Int32
	started chan struct{}
	release chan struct{}
	value   finalitynetwork.Observation
	err     error
}

func (p *primaryFixture) Observe(ctx context.Context, _ string) (finalitynetwork.Observation, error) {
	if p.calls.Add(1) == 1 && p.started != nil {
		close(p.started)
	}
	if p.release != nil {
		select {
		case <-ctx.Done():
			return finalitynetwork.Observation{}, ctx.Err()
		case <-p.release:
		}
	}
	return p.value, p.err
}

type secondaryFixture struct {
	route finalitysecondobserver.RouteObservation
	rpki  finalitysecondobserver.RPKIObservation
	err   error
}

func (s secondaryFixture) ObserveRoute(context.Context, string) (finalitysecondobserver.RouteObservation, error) {
	return s.route, s.err
}
func (s secondaryFixture) ValidateOrigin(context.Context, string, uint32) (finalitysecondobserver.RPKIObservation, error) {
	return s.rpki, s.err
}

func TestCompositeObserverCoalescesPrimaryLookup(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	primary := &primaryFixture{started: make(chan struct{}), release: make(chan struct{}), value: finalitynetwork.Observation{IPPrefix: "8.8.8.8/32", RoutedPrefix: "8.8.8.0/24", OriginASN: 15169, BGPEvidenceSHA256: digest("bgp"), RDAPServiceHost: "arin.net", RDAPHandle: "net-a", NetworkOwnerID: "rir:arin.net:net-a", RDAPStartAddress: "8.8.8.0", RDAPEndAddress: "8.8.8.255", RDAPEvidenceSHA256: digest("rdap"), BGPObservedAt: now, RDAPObservedAt: now}}
	observer, err := NewCompositeObserver(primary, secondaryFixture{}, digest("v4"), digest("v6"))
	if err != nil {
		t.Fatal(err)
	}
	ripeResult := make(chan RouteObservation, 1)
	rdapResult := make(chan RDAPObservation, 1)
	go func() { value, _ := observer.ObserveRIPEStat(context.Background(), "8.8.8.8/32"); ripeResult <- value }()
	<-primary.started
	secondStarted := make(chan struct{})
	go func() {
		close(secondStarted)
		value, _ := observer.LookupRDAP(context.Background(), "8.8.8.8/32")
		rdapResult <- value
	}()
	<-secondStarted
	for index := 0; index < 16; index++ {
		runtime.Gosched()
	}
	close(primary.release)
	ripe := <-ripeResult
	rdap := <-rdapResult
	if primary.calls.Load() != 1 {
		t.Fatalf("primary calls=%d", primary.calls.Load())
	}
	if ripe.RoutedPrefix != "8.8.8.0/24" || rdap.BootstrapSHA256 != digest("v4") || rdap.NetworkOwnerID != "rir:arin.net:net-a" {
		t.Fatalf("ripe=%#v rdap=%#v", ripe, rdap)
	}
}

func TestCompositeObserverMapsSecondaryAndIPv6(t *testing.T) {
	now := time.Date(2026, 8, 8, 8, 0, 0, 0, time.UTC)
	primary := &primaryFixture{value: finalitynetwork.Observation{IPPrefix: "2606:4700:4700::1111/128", RDAPServiceHost: "arin.net", RDAPHandle: "net-v6", NetworkOwnerID: "rir:arin.net:net-v6", RDAPStartAddress: "2606:4700::", RDAPEndAddress: "2606:4700:ffff:ffff:ffff:ffff:ffff:ffff", RDAPEvidenceSHA256: digest("rdap-v6"), RDAPObservedAt: now}}
	secondary := secondaryFixture{route: finalitysecondobserver.RouteObservation{HostPrefix: "8.8.8.8/32", RoutedPrefix: "8.8.8.0/24", OriginASN: 15169, Peers: []finalitysecondobserver.PeerObservation{{PeerASN: 13335, PeerAddress: "1.0.0.1", CollectorID: "rv-a", ASPath: "64500 15169", ObservedAt: now}}, EvidenceSHA256: digest("route"), ObservedAt: now}, rpki: finalitysecondobserver.RPKIObservation{Prefix: "8.8.8.0/24", OriginASN: 15169, Validity: "valid", InstanceID: "routinator-a", BuildSHA256: digest("build"), TALSetSHA256: digest("tal"), SyncEvidenceSHA256: digest("sync"), EvidenceSHA256: digest("rpki"), SynchronizedAt: now, ObservedAt: now}}
	observer, err := NewCompositeObserver(primary, secondary, digest("v4"), digest("v6"))
	if err != nil {
		t.Fatal(err)
	}
	rdap, err := observer.LookupRDAP(context.Background(), "2606:4700:4700::1111/128")
	if err != nil || rdap.BootstrapSHA256 != digest("v6") {
		t.Fatalf("rdap=%#v err=%v", rdap, err)
	}
	route, err := observer.ObserveRouteViews(context.Background(), "8.8.8.8/32")
	if err != nil || len(route.Peers) != 1 || route.Peers[0].ASPathSHA256 != adapterDigest([]byte("64500 15169")) {
		t.Fatalf("route=%#v err=%v", route, err)
	}
	rpki, err := observer.ValidateRPKI(context.Background(), "8.8.8.0/24", 15169)
	if err != nil || rpki.Validity != "valid" || rpki.InstanceID != "routinator-a" {
		t.Fatalf("rpki=%#v err=%v", rpki, err)
	}
}

func TestCompositeObserverRejectsInvalidAndPropagatesCancellation(t *testing.T) {
	if _, err := NewCompositeObserver(nil, secondaryFixture{}, digest("v4"), digest("v6")); err == nil {
		t.Fatal("nil primary accepted")
	}
	if _, err := NewCompositeObserver(&primaryFixture{}, secondaryFixture{}, "bad", digest("v6")); err == nil {
		t.Fatal("bad bootstrap accepted")
	}
	primary := &primaryFixture{started: make(chan struct{}), release: make(chan struct{})}
	observer, err := NewCompositeObserver(primary, secondaryFixture{}, digest("v4"), digest("v6"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { _, err := observer.ObserveRIPEStat(ctx, "8.8.8.8/32"); result <- err }()
	<-primary.started
	cancel()
	if err := <-result; !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	close(primary.release)
}
