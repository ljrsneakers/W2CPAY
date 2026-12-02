package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/activationverifier"
	"github.com/w2cpay/w2c-crypto-pay/internal/releaseevidence"
	"github.com/w2cpay/w2c-crypto-pay/internal/restorecandidate"
)

func main() {
	flags := flag.NewFlagSet("release-evidence", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	output := flags.String("output", "", "absolute atomic artifact path; defaults to stdout")
	expectedDatabase := flags.String("expected-database", "", "exact restore target database")
	if flags.Parse(os.Args[1:]) != nil || flags.NArg() != 0 {
		fail()
	}
	if !restorecandidate.ValidDatabaseName(*expectedDatabase) {
		fail()
	}
	dsn, err := activationverifier.ReadPrivateDSN("/run/w2cpay-secrets/restore_exporter_dsn")
	if err != nil {
		fail()
	}
	defer wipe(dsn)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, err := restorecandidate.OpenExporter(ctx, dsn, *expectedDatabase)
	if err != nil {
		fail()
	}
	defer client.Close()
	summary, err := client.Summary(ctx)
	if err != nil {
		fail()
	}
	document, err := documentFromSummary(summary)
	if err != nil {
		fail()
	}
	if *output != "" {
		if err := releaseevidence.WriteAtomic(ctx, *output, document, releaseevidence.DefaultMaxSize); err != nil {
			fail()
		}
		return
	}
	if err := releaseevidence.Export(os.Stdout, document, releaseevidence.DefaultMaxSize); err != nil {
		fail()
	}
}

func documentFromSummary(summary restorecandidate.Summary) (releaseevidence.Document, error) {
	if summary.RestoreRunID == nil || summary.ObservedRPOSeconds == nil || summary.ObservedRTOSeconds == nil || summary.ManifestState == nil || len(summary.ManifestSHA256) != 32 {
		return releaseevidence.Document{}, fmt.Errorf("incomplete restore summary")
	}
	manifest := hex.EncodeToString(summary.ManifestSHA256)
	status := releaseevidence.StatusUnknown
	candidateReady := summary.Disposition == "RESTORE_CANDIDATE" && *summary.ManifestState == "MATCH" && summary.Verified
	liveReady := summary.Disposition == "LIVE" && *summary.ManifestState == "APPROVED_HISTORICAL" && summary.Approved && summary.ApprovalGeneration != nil && *summary.ApprovalGeneration == summary.Generation
	manifestOK := candidateReady || liveReady
	if !summary.SchemaDirty && (candidateReady || liveReady) && summary.UnresolvedActivationImpact == 0 && summary.UnassessedRevocations == 0 {
		status = releaseevidence.StatusPass
	}
	document := releaseevidence.Document{
		SchemaVersion: releaseevidence.SchemaV1, CandidateID: *summary.RestoreRunID,
		GeneratedAt: summary.ChangedAt.UTC().Truncate(time.Second), MigrationVersion: uint(summary.SchemaVersion), MigrationDirty: summary.SchemaDirty,
		RuntimeDisposition: summary.Disposition, RuntimeGeneration: summary.Generation, ManifestState: *summary.ManifestState,
		Verified: summary.Verified, Approved: summary.Approved, ObservedRPOSeconds: *summary.ObservedRPOSeconds, ObservedRTOSeconds: *summary.ObservedRTOSeconds,
		Verification: status, SourceSHA256: manifest,
		Checks: []releaseevidence.Check{
			{Code: "ACTIVATION_IMPACTS", Status: zeroStatus(summary.UnresolvedActivationImpact), Count: uint64(summary.UnresolvedActivationImpact), EvidenceSHA256: manifest},
			{Code: "MANIFEST_BINDING", Status: boolStatus(manifestOK), Count: 1, EvidenceSHA256: manifest},
			{Code: "REVOCATION_ASSESSMENTS", Status: zeroStatus(summary.UnassessedRevocations), Count: uint64(summary.UnassessedRevocations), EvidenceSHA256: manifest},
		},
	}
	if err := releaseevidence.Validate(document); err != nil {
		return releaseevidence.Document{}, err
	}
	return document, nil
}

func zeroStatus(value int64) releaseevidence.Status { return boolStatus(value == 0) }
func boolStatus(value bool) releaseevidence.Status {
	if value {
		return releaseevidence.StatusPass
	}
	return releaseevidence.StatusFail
}
func wipe(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
func fail() { _, _ = fmt.Fprintln(os.Stderr, "release evidence export failed"); os.Exit(1) }
