package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/activationops"
	"github.com/w2cpay/w2c-crypto-pay/internal/activationverifier"
	"github.com/w2cpay/w2c-crypto-pay/internal/restorecandidate"
)

type opener func(context.Context, []byte, string) (*restorecandidate.Client, error)
type action func(context.Context, *restorecandidate.Client) (any, error)

func main() {
	if len(os.Args) < 2 {
		fail()
	}
	if strings.HasSuffix(os.Args[1], "-v2") {
		runV2(os.Args[1], os.Args[2:])
		return
	}
	operation := os.Args[1]
	flags := flag.NewFlagSet(operation, flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	execute := flags.Bool("execute", false, "execute append-only operation")
	expectedDatabase := flags.String("expected-database", "", "exact restore target database")
	var dsnDefault string
	var open opener
	var run action
	switch operation {
	case "mark":
		dsnDefault = "/run/w2cpay-secrets/restore_marker_dsn"
		open = restorecandidate.OpenMarker
		run = markAction(flags)
	case "verify":
		dsnDefault = "/run/w2cpay-secrets/restore_verifier_dsn"
		open = restorecandidate.OpenVerifier
		run = verifyAction(flags)
	case "approve":
		dsnDefault = "/run/w2cpay-secrets/restore_approver_dsn"
		open = restorecandidate.OpenApprover
		run = approveAction(flags)
	default:
		fail()
	}
	dsnFile := flags.String("dsn-file", dsnDefault, "private capability DSN file")
	if flags.Parse(os.Args[2:]) != nil || flags.NArg() != 0 {
		fail()
	}
	if !restorecandidate.ValidDatabaseName(*expectedDatabase) {
		fail()
	}
	if !*execute {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := run(ctx, nil); err != nil {
			fail()
		}
		writeJSON(map[string]any{"executed": false, "operation": operation, "status": "DRY_RUN"})
		return
	}
	dsn, err := activationverifier.ReadPrivateDSN(*dsnFile)
	if err != nil {
		fail()
	}
	defer wipe(dsn)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, err := open(ctx, dsn, *expectedDatabase)
	if err != nil {
		fail()
	}
	defer client.Close()
	result, err := run(ctx, client)
	if err != nil {
		fail()
	}
	writeJSON(result)
}

func markAction(flags *flag.FlagSet) action {
	runID := flags.String("restore-run-id", "", "restore run UUID")
	backupID := flags.String("backup-id", "", "backup artifact identity")
	backupAt := flags.String("backup-completed-at", "", "backup completion RFC3339 time")
	restoreAt := flags.String("restore-started-at", "", "restore start RFC3339 time")
	maxRPO := flags.Int64("max-rpo-seconds", 0, "maximum accepted RPO")
	maxRTO := flags.Int64("max-rto-seconds", 0, "maximum accepted RTO")
	reason := flags.String("reason", "", "marker reason")
	evidence := flags.String("evidence-sha256", "", "evidence digest")
	idem := flags.String("idempotency-sha256", "", "retry identity digest")
	return func(ctx context.Context, client *restorecandidate.Client) (any, error) {
		run, err := activationops.ParseUUID(*runID)
		if err != nil {
			return nil, err
		}
		ba, err := time.Parse(time.RFC3339, *backupAt)
		if err != nil {
			return nil, err
		}
		rs, err := time.Parse(time.RFC3339, *restoreAt)
		if err != nil {
			return nil, err
		}
		ed, err := activationops.ParseDigest(*evidence)
		if err != nil {
			return nil, err
		}
		id, err := activationops.ParseDigest(*idem)
		if err != nil {
			return nil, err
		}
		input := restorecandidate.MarkInput{RestoreRunID: run, BackupID: *backupID, Reason: *reason, BackupCompletedAt: ba, RestoreStartedAt: rs, MaximumRPOSeconds: *maxRPO, MaximumRTOSeconds: *maxRTO, EvidenceSHA256: ed[:], IdempotencySHA256: id[:]}
		if err := restorecandidate.ValidateMark(input); err != nil {
			return nil, err
		}
		if client == nil {
			return nil, nil
		}
		result, err := client.Mark(ctx, input)
		if err != nil {
			return nil, err
		}
		return map[string]any{"marker_id": result.MarkerID, "disposition": result.Disposition, "generation": result.Generation, "manifest_sha256": hex.EncodeToString(result.ManifestSHA256)}, nil
	}
}

func verifyAction(flags *flag.FlagSet) action {
	marker := flags.String("marker-id", "", "restore marker UUID")
	evidence := flags.String("evidence-sha256", "", "independent evidence digest")
	idem := flags.String("idempotency-sha256", "", "retry identity digest")
	return func(ctx context.Context, client *restorecandidate.Client) (any, error) {
		m, err := activationops.ParseUUID(*marker)
		if err != nil {
			return nil, err
		}
		ed, err := activationops.ParseDigest(*evidence)
		if err != nil {
			return nil, err
		}
		id, err := activationops.ParseDigest(*idem)
		if err != nil {
			return nil, err
		}
		if client == nil {
			return nil, nil
		}
		result, err := client.Verify(ctx, m, ed[:], id[:])
		if err != nil {
			return nil, err
		}
		return map[string]any{"verification_id": result.VerificationID, "schema_version": result.SchemaVersion, "manifest_sha256": hex.EncodeToString(result.ManifestSHA256)}, nil
	}
}

func approveAction(flags *flag.FlagSet) action {
	marker := flags.String("marker-id", "", "restore marker UUID")
	verification := flags.String("verification-id", "", "verification UUID")
	reason := flags.String("reason", "", "approval reason")
	evidence := flags.String("evidence-sha256", "", "approval evidence digest")
	idem := flags.String("idempotency-sha256", "", "retry identity digest")
	return func(ctx context.Context, client *restorecandidate.Client) (any, error) {
		m, err := activationops.ParseUUID(*marker)
		if err != nil {
			return nil, err
		}
		v, err := activationops.ParseUUID(*verification)
		if err != nil {
			return nil, err
		}
		ed, err := activationops.ParseDigest(*evidence)
		if err != nil {
			return nil, err
		}
		id, err := activationops.ParseDigest(*idem)
		if err != nil {
			return nil, err
		}
		if client == nil {
			if err := restorecandidate.ValidateReason(*reason); err != nil {
				return nil, err
			}
			return nil, nil
		}
		result, err := client.Approve(ctx, m, v, *reason, ed[:], id[:])
		if err != nil {
			return nil, err
		}
		return map[string]any{"approval_id": result.ApprovalID, "disposition": result.Disposition, "generation": result.Generation}, nil
	}
}

func writeJSON(value any) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(true)
	if encoder.Encode(value) != nil {
		fail()
	}
}
func wipe(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
func fail() { _, _ = fmt.Fprintln(os.Stderr, "restore candidate operation failed"); os.Exit(1) }
