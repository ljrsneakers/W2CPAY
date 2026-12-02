package main

import (
	"strings"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/releaseevidence"
	"github.com/w2cpay/w2c-crypto-pay/internal/restorecandidate"
)

func summaryFixture() restorecandidate.Summary {
	run := "00000000-0000-7000-8000-000000000046"
	rpo, rto := int64(10), int64(20)
	state := "MATCH"
	return restorecandidate.Summary{
		Disposition: "RESTORE_CANDIDATE", Generation: 2, ChangedAt: time.Date(2026, 8, 2, 1, 2, 3, 0, time.UTC),
		SchemaVersion: 46, RestoreRunID: &run, ObservedRPOSeconds: &rpo, ObservedRTOSeconds: &rto,
		ManifestState: &state, ManifestSHA256: []byte(strings.Repeat("a", 32)), Verified: true,
	}
}

func TestDocumentFromCandidateSummary(t *testing.T) {
	document, err := documentFromSummary(summaryFixture())
	if err != nil {
		t.Fatal(err)
	}
	if document.Verification != releaseevidence.StatusPass || document.PromotionExecuted {
		t.Fatalf("document=%+v", document)
	}
}

func TestDocumentFromLiveSummaryRequiresMatchingApprovalGeneration(t *testing.T) {
	summary := summaryFixture()
	summary.Disposition = "LIVE"
	state := "APPROVED_HISTORICAL"
	summary.ManifestState = &state
	summary.Approved = true
	wrong := int64(2)
	summary.ApprovalGeneration = &wrong
	summary.Generation = 3
	document, err := documentFromSummary(summary)
	if err != nil {
		t.Fatal(err)
	}
	if document.Verification != releaseevidence.StatusUnknown {
		t.Fatal("stale approval accepted")
	}
	matching := int64(3)
	summary.ApprovalGeneration = &matching
	document, err = documentFromSummary(summary)
	if err != nil || document.Verification != releaseevidence.StatusPass {
		t.Fatalf("matching approval rejected: %+v %v", document, err)
	}
}

func TestDocumentFromSummaryFailsClosed(t *testing.T) {
	summary := summaryFixture()
	summary.ManifestSHA256 = nil
	if _, err := documentFromSummary(summary); err == nil {
		t.Fatal("missing manifest accepted")
	}
	summary = summaryFixture()
	summary.UnassessedRevocations = 1
	document, err := documentFromSummary(summary)
	if err != nil || document.Verification != releaseevidence.StatusUnknown {
		t.Fatal("unassessed revocation accepted")
	}
}
