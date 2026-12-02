package finalitynetwork

import (
	"context"
	"net/url"
	"os"
	"testing"
	"time"
)

// This opt-in smoke test verifies current external interoperability. It is not
// part of the deterministic security proof and never runs in the networkless
// candidate runner.
func TestLiveNetworkObserverInterop(t *testing.T) {
	if os.Getenv("W2CPAY_LIVE_NETWORK_TEST") != "1" {
		t.Skip("live network test is opt-in")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	observer := newLiveObserver().(*liveObserver)
	debugBody, debugErr := observer.getJSON(
		ctx,
		ripeStatOrigin+"/data/prefix-overview/data.json?min_peers_seeing=10&resource="+url.QueryEscape("8.8.8.8"),
		"stat.ripe.net",
		maximumAPIBody,
		"application/json",
	)
	var debugEnvelope ripeEnvelope
	parseErr := strictJSON(debugBody, &debugEnvelope)
	if debugErr != nil || parseErr != nil {
		t.Fatalf("RIPEstat envelope transport/parser interoperability failed: transport=%v parser=%v", debugErr, parseErr)
	}
	containerNow := time.Now().UTC()
	serverTime, _ := parseRIPETimestamp(debugEnvelope.Time)
	t.Logf("RIPEstat metadata version=%s call=%s support=%s status=%s code=%d time=%s local=%s delta=%s fresh=%v",
		debugEnvelope.Version, debugEnvelope.DataCallName, debugEnvelope.DataCallStatus,
		debugEnvelope.Status, debugEnvelope.StatusCode, debugEnvelope.Time, containerNow.Format(time.RFC3339Nano),
		serverTime.Sub(containerNow), freshAPIClock(debugEnvelope.Time, containerNow))
	observation, err := observer.Observe(ctx, "8.8.8.8/32")
	if err != nil {
		t.Fatal(err)
	}
	if observation.OriginASN != 15169 || observation.RPKIStatus != "valid" ||
		observation.NetworkOwnerID == "" || observation.RDAPServiceHost == "" {
		t.Fatalf("unexpected live observation: %+v", observation)
	}
}
