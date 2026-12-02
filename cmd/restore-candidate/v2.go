package main

import (
	"context"
	"encoding/hex"
	"flag"
	"github.com/w2cpay/w2c-crypto-pay/internal/activationimpact"
	"github.com/w2cpay/w2c-crypto-pay/internal/activationops"
	"github.com/w2cpay/w2c-crypto-pay/internal/activationverifier"
	"github.com/w2cpay/w2c-crypto-pay/internal/drdrill"
	"github.com/w2cpay/w2c-crypto-pay/internal/drdrillpg"
	"time"
)

func runV2(op string, args []string) {
	defs := map[string]int{"mark-v2": 900, "stage-v2": 3600, "build-v2": 300, "finalize-v2": 300, "verify-v2": 7200, "approve-v2": 7200, "status-v2": 30}
	def, ok := defs[op]
	if !ok {
		fail()
	}
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	expected := fs.String("expected-database", "", "target")
	timeout := fs.Int("timeout-seconds", def, "timeout")
	execute := fs.Bool("execute", false, "execute")
	run := fs.String("run-id", "", "run")
	limit := fs.Int("limit", 0, "limit")
	var action func(context.Context) any
	switch op {
	case "mark-v2":
		restoreRun := fs.String("restore-run-id", "", "uuid")
		backup := fs.String("backup-id", "", "backup")
		ba := fs.String("backup-completed-at", "", "time")
		ra := fs.String("restore-started-at", "", "time")
		rpo := fs.Int64("max-rpo-seconds", 0, "rpo")
		rto := fs.Int64("max-rto-seconds", 0, "rto")
		chunk := fs.Int("chunk-size", 0, "chunk")
		reason := fs.String("reason", "", "reason")
		ev := fs.String("evidence-sha256", "", "digest")
		idem := fs.String("idempotency-sha256", "", "digest")
		action = func(ctx context.Context) any {
			d := v2uuid(*restoreRun)
			e := v2digest(*ev)
			i := v2digest(*idem)
			r := drdrill.Request{DrillID: d, ExpectedDatabase: *expected, BackupID: *backup, BackupCompletedAt: v2time(*ba), RestoreStartedAt: v2time(*ra), MaximumRPOSeconds: *rpo, MaximumRTOSeconds: *rto, ChunkSize: *chunk, MarkerReason: *reason, MarkerEvidence: e, MarkerIdempotency: i}
			if drdrill.ValidateMarkRequest(r) != nil {
				fail()
			}
			if !*execute {
				return dry("mark-v2")
			}
			c := v2marker(ctx, *expected, *timeout)
			defer c.Close()
			o, x := c.MarkProduction(ctx, r)
			if x != nil {
				fail()
			}
			return map[string]any{"run_id": o.RunID, "disposition": o.Disposition, "generation": o.Generation}
		}
	case "stage-v2", "build-v2", "finalize-v2":
		action = func(ctx context.Context) any {
			r := v2uuid(*run)
			if (op == "stage-v2" || op == "build-v2") && !validV2Limit(op, *limit) {
				fail()
			}
			if !*execute {
				return dry(op)
			}
			c := v2marker(ctx, *expected, *timeout)
			defer c.Close()
			if op == "stage-v2" {
				o, e := c.StageNext(ctx, r, *limit)
				if e != nil {
					fail()
				}
				return map[string]any{"staged_domains": o.Built, "remaining_domains": o.Remaining}
			}
			if op == "build-v2" {
				o, e := c.BuildNext(ctx, r, *limit)
				if e != nil {
					fail()
				}
				return map[string]any{"built": o.Built, "remaining": o.Remaining}
			}
			o, e := c.Finalize(ctx, r)
			if e != nil {
				fail()
			}
			return map[string]any{"root_id": o.RootID, "root_sha256": hex.EncodeToString(o.RootSHA256[:]), "replayed": o.Replayed}
		}
	case "verify-v2":
		ev := fs.String("evidence-sha256", "", "digest")
		idem := fs.String("idempotency-sha256", "", "digest")
		action = func(ctx context.Context) any {
			r := v2uuid(*run)
			e := v2digest(*ev)
			i := v2digest(*idem)
			if !*execute {
				return dry(op)
			}
			d := v2secret("/run/w2cpay-secrets/restore_verifier_dsn")
			defer wipe(d)
			c, x := drdrillpg.OpenVerifier(ctx, d, *expected, time.Duration(*timeout)*time.Second)
			if x != nil {
				fail()
			}
			defer c.Close()
			o, x := c.Verify(ctx, r, e, i)
			if x != nil {
				fail()
			}
			return map[string]any{"verification_id": o.VerificationID, "root_sha256": hex.EncodeToString(o.RootSHA256[:])}
		}
	case "approve-v2":
		verification := fs.String("verification-id", "", "uuid")
		reason := fs.String("reason", "", "reason")
		ev := fs.String("evidence-sha256", "", "digest")
		idem := fs.String("idempotency-sha256", "", "digest")
		action = func(ctx context.Context) any {
			r := v2uuid(*run)
			v := v2uuid(*verification)
			e := v2digest(*ev)
			i := v2digest(*idem)
			parsedReason, reasonErr := activationimpact.ParseReason(*reason)
			if reasonErr != nil {
				fail()
			}
			if !*execute {
				return dry(op)
			}
			d := v2secret("/run/w2cpay-secrets/restore_approver_dsn")
			defer wipe(d)
			c, x := drdrillpg.OpenApprover(ctx, d, *expected, time.Duration(*timeout)*time.Second)
			if x != nil {
				fail()
			}
			defer c.Close()
			o, x := c.Approve(ctx, r, v, parsedReason, e, i)
			if x != nil {
				fail()
			}
			return map[string]any{"approval_id": o.ApprovalID, "disposition": o.Disposition, "generation": o.Generation}
		}
	case "status-v2":
		action = func(ctx context.Context) any {
			r := v2uuid(*run)
			d := v2secret("/run/w2cpay-secrets/restore_exporter_dsn")
			defer wipe(d)
			c, e := drdrillpg.OpenRestoreExporter(ctx, d, *expected, time.Duration(*timeout)*time.Second)
			if e != nil {
				fail()
			}
			defer c.Close()
			o, e := c.StatusProduction(ctx, r)
			if e != nil {
				fail()
			}
			var root any = nil
			if len(o.RootSHA256) == 32 {
				root = hex.EncodeToString(o.RootSHA256)
			}
			return map[string]any{"run_id": o.RunID, "purpose": o.Purpose, "disposition": o.Disposition, "generation": o.Generation, "schema_version": o.SchemaVersion, "schema_dirty": o.SchemaDirty, "total_rows": o.TotalRows, "expected_chunks": o.ExpectedChunks, "staged_domains": o.StagedDomains, "built_chunks": o.BuiltChunks, "remaining_chunks": o.RemainingChunks, "root_sha256": root, "verified": o.Verified, "approved": o.Approved, "approval_generation": o.ApprovalGeneration, "manifest_state": o.ManifestState, "unresolved_activation_impacts": o.UnresolvedActivationImpacts, "unassessed_revocations": o.UnassessedRevocations}
		}
	}
	if fs.Parse(args) != nil || fs.NArg() != 0 || !drdrill.ValidDatabase(*expected) || *timeout < 10 || *timeout > 7200 {
		fail()
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeout)*time.Second)
	defer cancel()
	writeJSON(action(ctx))
}
func v2marker(ctx context.Context, db string, t int) *drdrillpg.Client {
	d := v2secret("/run/w2cpay-secrets/restore_marker_dsn")
	defer wipe(d)
	c, e := drdrillpg.OpenMarker(ctx, d, db, time.Duration(t)*time.Second)
	if e != nil {
		fail()
	}
	return c
}
func v2uuid(v string) string {
	o, e := activationops.ParseUUID(v)
	if e != nil {
		fail()
	}
	return o
}
func v2digest(v string) [32]byte {
	o, e := activationops.ParseDigest(v)
	if e != nil {
		fail()
	}
	return o
}
func v2time(v string) time.Time {
	o, e := time.Parse(time.RFC3339, v)
	if e != nil {
		fail()
	}
	return o
}
func v2secret(p string) []byte {
	o, e := activationverifier.ReadPrivateDSN(p)
	if e != nil {
		fail()
	}
	return o
}
func dry(operation string) any {
	return map[string]any{"executed": false, "operation": operation, "status": "DRY_RUN"}
}
func validV2Limit(op string, n int) bool {
	if op == "stage-v2" {
		return n >= 1 && n <= 24
	}
	if op == "build-v2" {
		return n >= 1 && n <= 1000
	}
	return false
}
