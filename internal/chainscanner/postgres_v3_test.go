package chainscanner

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func TestCanonicalObservationExcludesProviderSpecificEvidence(t *testing.T) {
	base := Batch{BatchID: "11111111-1111-4111-8111-111111111111", ScanFromBlock: 10, ScanThroughBlock: 10, Blocks: []Block{{Number: 10, Hash: "aa", ParentHash: "bb", Timestamp: time.Unix(100, 0).UTC(), TransactionCount: 1, PageCount: 1}}}
	peer := base.clone()
	peer.BatchID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	peer.LatestHead.NetworkResponseSHA256[0] ^= 0xff
	peer.SolidifiedHead.HeadResponseSHA256[0] ^= 0xff
	for index := range peer.Blocks {
		peer.Blocks[index].TransactionCount++
		peer.Blocks[index].PageCount++
		peer.Blocks[index].NetworkResponseSHA256[0] ^= 0xff
		peer.Blocks[index].ReceiptsResponseSHA256[0] ^= 0xff
	}
	m1, e1, h1, err := projectCanonicalObservationV3(base)
	if err != nil {
		t.Fatal(err)
	}
	m2, e2, h2, err := projectCanonicalObservationV3(peer)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(m1, m2) || !bytes.Equal(e1, e2) || !bytes.Equal(h1, h2) {
		t.Fatal("provider-specific evidence changed canonical chain facts")
	}
}

func TestCanonicalObservationCarriesVerifiedAddressPayloads(t *testing.T) {
	claim := validScannerClaim(1)
	batch := validScannerBatch(t, claim)
	_, raw, _, err := projectCanonicalObservationV3(batch)
	if err != nil {
		t.Fatal(err)
	}
	var events observationEventsV3
	if err := json.Unmarshal(raw, &events); err != nil {
		t.Fatal(err)
	}
	if len(events.Transfers) != 1 {
		t.Fatalf("transfers=%d", len(events.Transfers))
	}
	transfer := batch.Blocks[0].Transfers[0]
	if events.Transfers[0].FromAddressCanonical != hex.EncodeToString(transfer.FromPayload[:]) ||
		events.Transfers[0].ToAddressCanonical != hex.EncodeToString(transfer.ToPayload[:]) ||
		events.Transfers[0].TransactionStatus != "SUCCESS" {
		t.Fatal("verified address payloads were not retained in canonical facts")
	}
}
