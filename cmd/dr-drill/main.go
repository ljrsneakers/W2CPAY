package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/w2cpay/w2c-crypto-pay/internal/activationops"
	"github.com/w2cpay/w2c-crypto-pay/internal/activationverifier"
	"github.com/w2cpay/w2c-crypto-pay/internal/drdrill"
	"github.com/w2cpay/w2c-crypto-pay/internal/drdrillpg"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fail()
	}
	op := os.Args[1]
	defaults := map[string]int{"mark": 900, "stage-next": 3600, "build-next": 300, "finalize": 300, "verify": 7200, "status": 30}
	defaultTimeout, known := defaults[op]
	if !known {
		fail()
	}
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	expected := fs.String("expected-database", "", "exact drill database")
	execute := fs.Bool("execute", false, "execute mutation")
	timeoutSeconds := fs.Int("timeout-seconds", defaultTimeout, "bounded operation timeout")
	runID := fs.String("run-id", "", "manifest run UUID")
	limit := fs.Int("limit", 0, "bounded batch size")
	var action func(context.Context) any
	switch op {
	case "mark":
		drill := fs.String("drill-id", "", "drill UUID")
		backup := fs.String("backup-id", "", "signed backup identity")
		backupAt := fs.String("backup-completed-at", "", "RFC3339")
		restoreAt := fs.String("restore-started-at", "", "RFC3339")
		rpo := fs.Int64("max-rpo-seconds", 0, "RPO")
		rto := fs.Int64("max-rto-seconds", 0, "RTO")
		chunk := fs.Int("chunk-size", 0, "chunk size")
		reason := fs.String("reason", "", "reason")
		evidence := fs.String("evidence-sha256", "", "digest")
		idem := fs.String("idempotency-sha256", "", "digest")
		action = func(ctx context.Context) any {
			d := uuid(*drill)
			ba := timestamp(*backupAt)
			ra := timestamp(*restoreAt)
			ev := digest(*evidence)
			id := digest(*idem)
			r := drdrill.Request{DrillID: d, ExpectedDatabase: *expected, BackupID: *backup, BackupCompletedAt: ba, RestoreStartedAt: ra, MaximumRPOSeconds: *rpo, MaximumRTOSeconds: *rto, ChunkSize: *chunk, MarkerReason: *reason, MarkerEvidence: ev, MarkerIdempotency: id}
			if drdrill.ValidateMarkRequest(r) != nil {
				fail()
			}
			if !*execute {
				return dry(op)
			}
			c := marker(ctx, *expected, time.Duration(*timeoutSeconds)*time.Second)
			defer c.Close()
			o, e := c.Mark(ctx, r)
			if e != nil {
				fail()
			}
			return map[string]any{"run_id": o.RunID, "disposition": o.Disposition, "generation": o.Generation}
		}
	case "stage-next":
		action = func(ctx context.Context) any {
			r := uuid(*runID)
			if !validLimit(op, *limit) {
				fail()
			}
			if !*execute {
				return dry(op)
			}
			c := marker(ctx, *expected, time.Duration(*timeoutSeconds)*time.Second)
			defer c.Close()
			o, e := c.StageNext(ctx, r, *limit)
			if e != nil {
				fail()
			}
			return map[string]any{"staged_domains": o.Built, "remaining_domains": o.Remaining}
		}
	case "build-next":
		action = func(ctx context.Context) any {
			r := uuid(*runID)
			if !validLimit(op, *limit) {
				fail()
			}
			if !*execute {
				return dry(op)
			}
			c := marker(ctx, *expected, time.Duration(*timeoutSeconds)*time.Second)
			defer c.Close()
			o, e := c.BuildNext(ctx, r, *limit)
			if e != nil {
				fail()
			}
			return map[string]any{"built": o.Built, "remaining": o.Remaining}
		}
	case "finalize":
		action = func(ctx context.Context) any {
			r := uuid(*runID)
			if !*execute {
				return dry(op)
			}
			c := marker(ctx, *expected, time.Duration(*timeoutSeconds)*time.Second)
			defer c.Close()
			o, e := c.Finalize(ctx, r)
			if e != nil {
				fail()
			}
			return map[string]any{"root_id": o.RootID, "root_sha256": hex.EncodeToString(o.RootSHA256[:]), "replayed": o.Replayed}
		}
	case "verify":
		evidence := fs.String("evidence-sha256", "", "digest")
		idem := fs.String("idempotency-sha256", "", "digest")
		action = func(ctx context.Context) any {
			r := uuid(*runID)
			ev := digest(*evidence)
			id := digest(*idem)
			if !*execute {
				return dry(op)
			}
			dsn := secret("/run/w2cpay-secrets/dr_drill_verifier_dsn")
			defer wipe(dsn)
			c, e := drdrillpg.OpenVerifier(ctx, dsn, *expected, time.Duration(*timeoutSeconds)*time.Second)
			if e != nil {
				fail()
			}
			defer c.Close()
			o, e := c.Verify(ctx, r, ev, id)
			if e != nil {
				fail()
			}
			return map[string]any{"verification_id": o.VerificationID, "root_sha256": hex.EncodeToString(o.RootSHA256[:])}
		}
	case "status":
		action = func(ctx context.Context) any {
			r := uuid(*runID)
			dsn := secret("/run/w2cpay-secrets/dr_drill_exporter_dsn")
			defer wipe(dsn)
			c, e := drdrillpg.OpenExporter(ctx, dsn, *expected, time.Duration(*timeoutSeconds)*time.Second)
			if e != nil {
				fail()
			}
			defer c.Close()
			o, e := c.Status(ctx, r)
			if e != nil {
				fail()
			}
			var root any = nil
			if len(o.RootSHA256) == 32 {
				root = hex.EncodeToString(o.RootSHA256)
			}
			return map[string]any{"run_id": o.RunID, "purpose": o.Purpose, "disposition": o.Disposition, "generation": o.Generation, "schema_version": o.SchemaVersion, "schema_dirty": o.SchemaDirty, "total_rows": o.TotalRows, "expected_chunks": o.ExpectedChunks, "staged_domains": o.StagedDomains, "built_chunks": o.BuiltChunks, "remaining_chunks": o.RemainingChunks, "root_sha256": root, "verified": o.Verified, "approved": o.Approved, "manifest_state": o.ManifestState, "unresolved_activation_impacts": o.UnresolvedActivationImpacts, "unassessed_revocations": o.UnassessedRevocations, "approval_generation": o.ApprovalGeneration}
		}
	default:
		fail()
	}
	if fs.Parse(os.Args[2:]) != nil || fs.NArg() != 0 {
		fail()
	}
	if !drdrill.ValidDatabase(*expected) {
		fail()
	}
	if !validTimeout(*timeoutSeconds) {
		fail()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeoutSeconds)*time.Second)
	defer cancel()
	write(action(ctx))
}
func validTimeout(value int) bool { return value >= 10 && value <= 7200 }
func validLimit(operation string, value int) bool {
	if operation == "stage-next" {
		return value >= 1 && value <= 24
	}
	if operation == "build-next" {
		return value >= 1 && value <= 1000
	}
	return false
}
func marker(ctx context.Context, db string, timeout time.Duration) *drdrillpg.Client {
	d := secret("/run/w2cpay-secrets/dr_drill_marker_dsn")
	defer wipe(d)
	c, e := drdrillpg.OpenMarker(ctx, d, db, timeout)
	if e != nil {
		fail()
	}
	return c
}
func uuid(v string) string {
	o, e := activationops.ParseUUID(v)
	if e != nil {
		fail()
	}
	return o
}
func digest(v string) [32]byte {
	o, e := activationops.ParseDigest(v)
	if e != nil {
		fail()
	}
	return o
}
func timestamp(v string) time.Time {
	o, e := time.Parse(time.RFC3339, v)
	if e != nil {
		fail()
	}
	return o
}
func secret(p string) []byte {
	o, e := activationverifier.ReadPrivateDSN(p)
	if e != nil {
		fail()
	}
	return o
}
func wipe(v []byte) {
	for i := range v {
		v[i] = 0
	}
}
func dry(op string) any {
	return map[string]any{"executed": false, "operation": op, "status": "DRY_RUN"}
}
func write(v any) {
	if json.NewEncoder(os.Stdout).Encode(v) != nil {
		fail()
	}
}
func fail() { fmt.Fprintln(os.Stderr, "isolated DR drill operation failed"); os.Exit(1) }
