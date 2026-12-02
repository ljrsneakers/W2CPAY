package finalityegressnetwork

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalitynetwork"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitysecondobserver"
)

// This test is deliberately opt-in. Default candidate tests run with Docker
// --network none and never contact an external service.
func TestLiveCompositeObserverOptIn(t *testing.T) {
	if os.Getenv("W2CPAY_LIVE_EGRESS_NETWORK") != "1" {
		t.Skip("live egress-network test is opt-in")
	}
	prefix := os.Getenv("W2CPAY_LIVE_EGRESS_PREFIX")
	origin := os.Getenv("W2CPAY_LIVE_ROUTINATOR_ORIGIN")
	syncPath := os.Getenv("W2CPAY_LIVE_ROUTINATOR_SYNC_STATUS")
	syncPin := os.Getenv("W2CPAY_LIVE_ROUTINATOR_SYNC_STATUS_SHA256")
	if prefix == "" || origin == "" || syncPath == "" || syncPin == "" {
		t.Fatal("all W2CPAY_LIVE_* inputs are required")
	}
	syncRaw, err := os.ReadFile(syncPath)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := finalitysecondobserver.NewPinnedSyncStatusProvider(syncRaw, syncPin)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	status, err := provider.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	secondaryConfig := finalitysecondobserver.Config{VerifierBuildSHA256: digest("live-verifier-build"), RoutinatorInstanceID: status.InstanceID, RoutinatorBuildSHA256: status.BuildSHA256, RoutinatorTALSetSHA256: status.TALSetSHA256, RoutinatorSPKISHA256: status.SPKISHA256}
	secondary, err := finalitysecondobserver.NewHTTPObserver(secondaryConfig, finalitysecondobserver.HTTPObserverConfig{RoutinatorOrigin: origin, RequestTimeout: 20 * time.Second}, provider)
	if err != nil {
		t.Fatal(err)
	}
	observer, err := NewCompositeObserver(finalitynetwork.NewLiveObserver(), secondary, finalitynetwork.IANAIPv4BootstrapSHA256V1, finalitynetwork.IANAIPv6BootstrapSHA256V1)
	if err != nil {
		t.Fatal(err)
	}
	type primaryResult struct {
		route             RouteObservation
		rdap              RDAPObservation
		routeErr, rdapErr error
	}
	primaryDone := make(chan primaryResult, 1)
	go func() {
		var result primaryResult
		result.route, result.routeErr = observer.ObserveRIPEStat(ctx, prefix)
		result.rdap, result.rdapErr = observer.LookupRDAP(ctx, prefix)
		primaryDone <- result
	}()
	views, viewsErr := observer.ObserveRouteViews(ctx, prefix)
	primary := <-primaryDone
	if primary.routeErr != nil || primary.rdapErr != nil || viewsErr != nil {
		t.Fatalf("ripe=%v rdap=%v views=%v", primary.routeErr, primary.rdapErr, viewsErr)
	}
	if primary.route.RoutedPrefix != views.RoutedPrefix || primary.route.OriginASN != views.OriginASN || primary.rdap.NetworkOwnerID == "" {
		t.Fatalf("route disagreement: ripe=%#v views=%#v rdap=%#v", primary.route, views, primary.rdap)
	}
	rpki, err := observer.ValidateRPKI(ctx, primary.route.RoutedPrefix, primary.route.OriginASN)
	if err != nil {
		t.Fatal(err)
	}
	if rpki.Validity != "valid" {
		t.Fatalf("RPKI validity=%q", rpki.Validity)
	}
}
