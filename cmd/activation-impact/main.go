package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/w2cpay/w2c-crypto-pay/internal/activationimpact"
	"github.com/w2cpay/w2c-crypto-pay/internal/activationops"
	"github.com/w2cpay/w2c-crypto-pay/internal/activationverifier"
	"os"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fail()
	}
	operation := os.Args[1]
	fs := flag.NewFlagSet(operation, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dsnFile := fs.String("dsn-file", defaultDSN(operation), "private DSN file")
	execute := fs.Bool("execute", false, "execute mutation")
	var action func(context.Context, *activationimpact.Client) (any, error)
	switch operation {
	case "preview":
		action = preview(fs)
	case "assess":
		action = assess(fs)
	case "contain":
		action = contain(fs)
	case "status", "export":
		action = status(fs)
	default:
		fail()
	}
	if fs.Parse(os.Args[2:]) != nil || fs.NArg() != 0 {
		fail()
	}
	mutation := operation == "assess" || operation == "contain"
	if mutation && !*execute {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := action(ctx, nil); err != nil {
			fail()
		}
		write(map[string]any{"executed": false, "operation": strings.ToUpper(operation), "status": "DRY_RUN"})
		return
	}
	dsn, err := activationverifier.ReadPrivateDSN(*dsnFile)
	if err != nil {
		fail()
	}
	defer wipe(dsn)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, err := activationimpact.Open(ctx, dsn)
	if err != nil {
		fail()
	}
	defer client.Close()
	result, err := action(ctx, client)
	if err != nil {
		fail()
	}
	write(result)
}
func defaultDSN(operation string) string {
	if operation == "contain" {
		return "/run/w2cpay-secrets/activation_impact_approver_dsn"
	}
	return "/run/w2cpay-secrets/activation_impact_assessor_dsn"
}
func preview(fs *flag.FlagSet) func(context.Context, *activationimpact.Client) (any, error) {
	id := fs.String("attestation-id", "", "attestation UUID")
	from := fs.Uint64("from-block", 0, "first block")
	through := fs.Uint64("through-block", 0, "last block")
	return func(ctx context.Context, c *activationimpact.Client) (any, error) {
		v, err := activationops.ParseUUID(*id)
		if err != nil {
			return nil, err
		}
		r, err := activationimpact.ParseRange(*from, *through)
		if err != nil {
			return nil, err
		}
		return c.Preview(ctx, v, r)
	}
}
func assess(fs *flag.FlagSet) func(context.Context, *activationimpact.Client) (any, error) {
	id := fs.String("attestation-id", "", "attestation UUID")
	from := fs.Uint64("from-block", 0, "first block")
	through := fs.Uint64("through-block", 0, "last block")
	reason := fs.String("reason", "", "assessment reason")
	evidence := fs.String("evidence-sha256", "", "evidence digest")
	idem := fs.String("idempotency-sha256", "", "idempotency digest")
	return func(ctx context.Context, c *activationimpact.Client) (any, error) {
		v, err := activationops.ParseUUID(*id)
		if err != nil {
			return nil, err
		}
		r, err := activationimpact.ParseRange(*from, *through)
		if err != nil {
			return nil, err
		}
		why, err := activationimpact.ParseReason(*reason)
		if err != nil {
			return nil, err
		}
		e, err := activationops.ParseDigest(*evidence)
		if err != nil {
			return nil, err
		}
		i, err := activationops.ParseDigest(*idem)
		if err != nil {
			return nil, err
		}
		if c == nil {
			return map[string]bool{"validated": true}, nil
		}
		return c.Assess(ctx, v, r, why, e, i)
	}
}
func contain(fs *flag.FlagSet) func(context.Context, *activationimpact.Client) (any, error) {
	id := fs.String("assessment-id", "", "assessment UUID")
	decision := fs.String("decision", "", "APPROVE or REJECT")
	reason := fs.String("reason", "", "containment reason")
	evidence := fs.String("evidence-sha256", "", "evidence digest")
	idem := fs.String("idempotency-sha256", "", "idempotency digest")
	return func(ctx context.Context, c *activationimpact.Client) (any, error) {
		v, err := activationops.ParseUUID(*id)
		if err != nil {
			return nil, err
		}
		d := strings.ToUpper(strings.TrimSpace(*decision))
		if d != "APPROVE" && d != "REJECT" {
			return nil, fmt.Errorf("invalid decision")
		}
		why, err := activationimpact.ParseReason(*reason)
		if err != nil {
			return nil, err
		}
		e, err := activationops.ParseDigest(*evidence)
		if err != nil {
			return nil, err
		}
		i, err := activationops.ParseDigest(*idem)
		if err != nil {
			return nil, err
		}
		if c == nil {
			return map[string]bool{"validated": true}, nil
		}
		return c.Contain(ctx, v, d, why, e, i)
	}
}
func status(fs *flag.FlagSet) func(context.Context, *activationimpact.Client) (any, error) {
	id := fs.String("attestation-id", "", "attestation UUID")
	return func(ctx context.Context, c *activationimpact.Client) (any, error) {
		v, err := activationops.ParseUUID(*id)
		if err != nil {
			return nil, err
		}
		return c.Status(ctx, v)
	}
}
func write(v any) {
	document, err := json.Marshal(v)
	if err != nil {
		fail()
	}
	_, _ = os.Stdout.Write(append(document, '\n'))
}
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
func fail() { fmt.Fprintln(os.Stderr, "activation impact operation failed"); os.Exit(1) }
