package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/activationverifier"
	"github.com/w2cpay/w2c-crypto-pay/internal/discoveryrecovery"
)

func main() {
	if len(os.Args) < 2 {
		fail()
	}
	op := os.Args[1]
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	expected := fs.String("expected-database", "", "exact database name")
	execute := fs.Bool("execute", false, "execute mutating operation")
	timeout := fs.Int("timeout-seconds", 15, "operation timeout (5..60)")
	dsnFile := fs.String("dsn-file", defaultDSN(op), "private DSN file")
	var action func(context.Context, *discoveryrecovery.Client, string) (any, error)
	switch op {
	case "request-v2":
		action = requestAction(fs)
	case "approve-security-v2":
		action = decisionAction(fs, discoveryrecovery.RoleSecurity, "APPROVE_SECURITY_V2")
	case "approve-operations-v2":
		action = decisionAction(fs, discoveryrecovery.RoleOperations, "APPROVE_OPERATIONS_V2")
	case "execute-v2":
		action = executeAction(fs)
	case "status-v2":
		action = statusAction(fs)
	default:
		fail()
	}
	if fs.Parse(os.Args[2:]) != nil || fs.NArg() != 0 || *timeout < 5 || *timeout > 60 {
		fail()
	}
	db, err := discoveryrecovery.ParseDatabase(*expected)
	if err != nil {
		fail()
	}
	mutation := op != "status-v2"
	if mutation && !*execute {
		if _, err = action(context.Background(), nil, db); err != nil {
			fail()
		}
		write(map[string]any{"operation": op, "status": "DRY_RUN", "executed": false, "payments_changed": false, "fulfillment_changed": false})
		return
	}
	dsn, err := activationverifier.ReadPrivateDSN(*dsnFile)
	if err != nil {
		fail()
	}
	defer wipe(dsn)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*timeout)*time.Second)
	defer cancel()
	client, err := discoveryrecovery.Open(ctx, dsn)
	if err != nil {
		fail()
	}
	defer client.Close()
	out, err := action(ctx, client, db)
	if err != nil {
		fail()
	}
	write(out)
}

func defaultDSN(op string) string {
	switch op {
	case "request-v2", "status-v2":
		return "/run/w2cpay-secrets/discovery_recovery_requester_dsn"
	case "approve-security-v2":
		return "/run/w2cpay-secrets/discovery_recovery_security_dsn"
	case "approve-operations-v2":
		return "/run/w2cpay-secrets/discovery_recovery_operations_dsn"
	case "execute-v2":
		return "/run/w2cpay-secrets/discovery_recovery_executor_dsn"
	}
	return ""
}
func requestAction(fs *flag.FlagSet) func(context.Context, *discoveryrecovery.Client, string) (any, error) {
	blocked := fs.String("blocked-promotion-id", "", "blocked promotion UUID")
	replay := fs.String("replay-aggregation-id", "", "reviewed replay aggregation UUID")
	activation := fs.String("activation-attestation-id", "", "active attestation UUID")
	containment := fs.String("containment-assessment-id", "", "contained incident assessment UUID")
	reason := fs.String("reason", "", "review reason")
	evidence := fs.String("evidence-sha256", "", "evidence digest")
	idem := fs.String("idempotency-sha256", "", "idempotency digest")
	ttl := fs.Int("ttl-seconds", 0, "request TTL")
	return func(ctx context.Context, c *discoveryrecovery.Client, db string) (any, error) {
		var in discoveryrecovery.RequestInput
		var err error
		if in.BlockedPromotionID, err = discoveryrecovery.ParseUUID(*blocked); err != nil {
			return nil, err
		}
		if in.ReplayAggregationID, err = discoveryrecovery.ParseUUID(*replay); err != nil {
			return nil, err
		}
		if in.ActivationAttestationID, err = discoveryrecovery.ParseUUID(*activation); err != nil {
			return nil, err
		}
		v, e := discoveryrecovery.ParseUUID(*containment)
		if e != nil {
			return nil, e
		}
		in.ContainmentAssessmentID = &v
		if in.Reason, err = discoveryrecovery.ParseReason(*reason); err != nil {
			return nil, err
		}
		if in.Evidence, err = discoveryrecovery.ParseDigest(*evidence); err != nil {
			return nil, err
		}
		if in.Idempotency, err = discoveryrecovery.ParseDigest(*idem); err != nil {
			return nil, err
		}
		if *ttl < 300 || *ttl > 86400 {
			return nil, errors.New("invalid recovery TTL")
		}
		in.TTL = *ttl
		if c == nil {
			return map[string]bool{"validated": true}, nil
		}
		return c.Request(ctx, db, in)
	}
}
func decisionAction(fs *flag.FlagSet, role, operation string) func(context.Context, *discoveryrecovery.Client, string) (any, error) {
	request := fs.String("request-id", "", "request UUID")
	reason := fs.String("reason", "", "approval reason")
	evidence := fs.String("evidence-sha256", "", "evidence digest")
	idem := fs.String("idempotency-sha256", "", "idempotency digest")
	return func(ctx context.Context, c *discoveryrecovery.Client, db string) (any, error) {
		id, e := discoveryrecovery.ParseUUID(*request)
		if e != nil {
			return nil, e
		}
		r, e := discoveryrecovery.ParseReason(*reason)
		if e != nil {
			return nil, e
		}
		d, e := discoveryrecovery.ParseDigest(*evidence)
		if e != nil {
			return nil, e
		}
		i, e := discoveryrecovery.ParseDigest(*idem)
		if e != nil {
			return nil, e
		}
		if c == nil {
			return map[string]bool{"validated": true}, nil
		}
		return c.Decide(ctx, db, role, operation, id, "APPROVE", r, d, i)
	}
}
func executeAction(fs *flag.FlagSet) func(context.Context, *discoveryrecovery.Client, string) (any, error) {
	request := fs.String("request-id", "", "request UUID")
	evidence := fs.String("evidence-sha256", "", "execution evidence")
	idem := fs.String("idempotency-sha256", "", "idempotency digest")
	return func(ctx context.Context, c *discoveryrecovery.Client, db string) (any, error) {
		id, e := discoveryrecovery.ParseUUID(*request)
		if e != nil {
			return nil, e
		}
		d, e := discoveryrecovery.ParseDigest(*evidence)
		if e != nil {
			return nil, e
		}
		i, e := discoveryrecovery.ParseDigest(*idem)
		if e != nil {
			return nil, e
		}
		if c == nil {
			return map[string]bool{"validated": true}, nil
		}
		return c.Execute(ctx, db, id, d, i)
	}
}
func statusAction(fs *flag.FlagSet) func(context.Context, *discoveryrecovery.Client, string) (any, error) {
	request := fs.String("request-id", "", "request UUID")
	return func(ctx context.Context, c *discoveryrecovery.Client, db string) (any, error) {
		id, e := discoveryrecovery.ParseUUID(*request)
		if e != nil {
			return nil, e
		}
		return c.Status(ctx, db, discoveryrecovery.RoleRequester, id)
	}
}
func write(v any) {
	b, e := json.Marshal(v)
	if e != nil {
		fail()
	}
	_, _ = os.Stdout.Write(append(b, '\n'))
}
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
func fail() { fmt.Fprintln(os.Stderr, "discovery recovery operation failed"); os.Exit(1) }
