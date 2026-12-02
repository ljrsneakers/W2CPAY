package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/w2cpay/w2c-crypto-pay/internal/activationops"
	"github.com/w2cpay/w2c-crypto-pay/internal/activationverifier"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fail()
	}
	op := os.Args[1]
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	dsnFile := fs.String("dsn-file", defaultDSN(op), "private DSN file")
	execute := fs.Bool("execute", false, "execute mutating operation")
	var action func(context.Context, *activationops.Client) (any, error)
	switch op {
	case "request":
		action = requestAction(fs, execute)
	case "approve-security":
		action = approveAction(fs, execute, "w2cpay_activation_security_reviewer", "APPROVE_SECURITY")
	case "approve-operations":
		action = approveAction(fs, execute, "w2cpay_activation_operations_approver", "APPROVE_OPERATIONS")
	case "export-status":
		action = healthAction(fs)
	case "verify":
		action = verifyAction(fs)
	case "revoke":
		action = revokeAction(fs, execute)
	default:
		fail()
	}
	if fs.Parse(os.Args[2:]) != nil || fs.NArg() != 0 {
		fail()
	}
	if isMutation(op) && !*execute {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := action(ctx, nil); err != nil {
			fail()
		}
		write(map[string]any{"operation": op, "status": "DRY_RUN", "executed": false})
		return
	}
	dsn, err := activationverifier.ReadPrivateDSN(*dsnFile)
	if err != nil {
		fail()
	}
	defer wipe(dsn)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client, err := activationops.Open(ctx, dsn)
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
	switch operation {
	case "request":
		return "/run/w2cpay-secrets/activation_requester_dsn"
	case "approve-security":
		return "/run/w2cpay-secrets/activation_security_approver_dsn"
	case "approve-operations":
		return "/run/w2cpay-secrets/activation_operations_approver_dsn"
	case "revoke":
		return "/run/w2cpay-secrets/activation_revoker_dsn"
	default:
		return activationverifier.DefaultDSNFile
	}
}
func isMutation(op string) bool {
	return op == "request" || op == "approve-security" || op == "approve-operations" || op == "revoke"
}
func requestAction(fs *flag.FlagSet, execute *bool) func(context.Context, *activationops.Client) (any, error) {
	s := func(n string) *string { return fs.String(n, "", n) }
	groupA, manifestA, groupB, manifestB := s("group-a"), s("manifest-a"), s("group-b"), s("manifest-b")
	legalA, legalB, cloudA, cloudB := s("legal-a-sha256"), s("legal-b-sha256"), s("cloud-a-sha256"), s("cloud-b-sha256")
	regionA, regionB, ipA, ipB := s("region-a"), s("region-b"), s("egress-a"), s("egress-b")
	backendA, backendB, infra, testReport, idempotency := s("backend-a-sha256"), s("backend-b-sha256"), s("infrastructure-sha256"), s("test-report-sha256"), s("idempotency-sha256")
	asnA, asnB := fs.Uint64("asn-a", 0, "ASN A"), fs.Uint64("asn-b", 0, "ASN B")
	ttl := fs.Int("ttl-seconds", 0, "TTL")
	return func(ctx context.Context, c *activationops.Client) (any, error) {
		var in activationops.RequestInput
		var err error
		if in.GroupA, err = activationops.ParseUUID(*groupA); err != nil {
			return nil, err
		}
		if in.ManifestA, err = activationops.ParseUUID(*manifestA); err != nil {
			return nil, err
		}
		if in.GroupB, err = activationops.ParseUUID(*groupB); err != nil {
			return nil, err
		}
		if in.ManifestB, err = activationops.ParseUUID(*manifestB); err != nil {
			return nil, err
		}
		digests := []struct {
			raw string
			dst *activationops.Digest
		}{{*legalA, &in.LegalA}, {*legalB, &in.LegalB}, {*cloudA, &in.CloudA}, {*cloudB, &in.CloudB}, {*backendA, &in.BackendA}, {*backendB, &in.BackendB}, {*infra, &in.Infrastructure}, {*testReport, &in.TestReport}, {*idempotency, &in.Idempotency}}
		for _, d := range digests {
			if *d.dst, err = activationops.ParseDigest(d.raw); err != nil {
				return nil, err
			}
		}
		if in.ASNA, err = activationops.ParseASN(*asnA); err != nil {
			return nil, err
		}
		if in.ASNB, err = activationops.ParseASN(*asnB); err != nil {
			return nil, err
		}
		var ip parsedIP
		if ip.addr, err = parseIP(*ipA); err != nil {
			return nil, err
		}
		in.IPA = ip.addr
		if ip.addr, err = parseIP(*ipB); err != nil {
			return nil, err
		}
		in.IPB = ip.addr
		if in.RegionA, err = activationops.ParseRegion(*regionA); err != nil {
			return nil, err
		}
		if in.RegionB, err = activationops.ParseRegion(*regionB); err != nil {
			return nil, err
		}
		if in.TTL, err = activationops.ParseTTL(*ttl); err != nil {
			return nil, err
		}
		if err = activationops.ValidateIndependence(in); err != nil {
			return nil, err
		}
		if c == nil {
			return map[string]any{"validated": true}, nil
		}
		return c.Request(ctx, in)
	}
}

type parsedIP struct{ addr string }

func parseIP(v string) (string, error) {
	ip, err := activationops.ParseIP(v)
	if err != nil {
		return "", err
	}
	return ip.String(), nil
}
func approveAction(fs *flag.FlagSet, execute *bool, role, operation string) func(context.Context, *activationops.Client) (any, error) {
	request := fs.String("request-id", "", "request UUID")
	reason := fs.String("reason", "", "approval reason")
	evidence := fs.String("evidence-sha256", "", "evidence digest")
	return func(ctx context.Context, c *activationops.Client) (any, error) {
		id, err := activationops.ParseUUID(*request)
		if err != nil {
			return nil, err
		}
		r, err := activationops.ParseReason(*reason)
		if err != nil {
			return nil, err
		}
		d, err := activationops.ParseDigest(*evidence)
		if err != nil {
			return nil, err
		}
		if c == nil {
			return map[string]any{"validated": true}, nil
		}
		return c.Approve(ctx, role, operation, id, r, d)
	}
}
func healthAction(fs *flag.FlagSet) func(context.Context, *activationops.Client) (any, error) {
	id := fs.String("attestation-id", "", "attestation UUID")
	return func(ctx context.Context, c *activationops.Client) (any, error) {
		v, err := activationops.ParseUUID(*id)
		if err != nil {
			return nil, err
		}
		return c.Health(ctx, v)
	}
}
func verifyAction(fs *flag.FlagSet) func(context.Context, *activationops.Client) (any, error) {
	id := fs.String("attestation-id", "", "attestation UUID")
	request := fs.String("request-sha256", "", "request digest")
	testReport := fs.String("test-report-sha256", "", "test report digest")
	return func(ctx context.Context, c *activationops.Client) (any, error) {
		v, err := activationops.ParseUUID(*id)
		if err != nil {
			return nil, err
		}
		r, err := activationops.ParseDigest(*request)
		if err != nil {
			return nil, err
		}
		t, err := activationops.ParseDigest(*testReport)
		if err != nil {
			return nil, err
		}
		return c.Verify(ctx, v, r, t)
	}
}
func revokeAction(fs *flag.FlagSet, execute *bool) func(context.Context, *activationops.Client) (any, error) {
	id := fs.String("attestation-id", "", "attestation UUID")
	reason := fs.String("reason", "", "revocation reason")
	evidence := fs.String("evidence-sha256", "", "evidence digest")
	idem := fs.String("idempotency-sha256", "", "idempotency digest")
	return func(ctx context.Context, c *activationops.Client) (any, error) {
		v, err := activationops.ParseUUID(*id)
		if err != nil {
			return nil, err
		}
		r, err := activationops.ParseReason(*reason)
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
			return map[string]any{"validated": true}, nil
		}
		return c.Revoke(ctx, v, r, e, i)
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
func fail() { fmt.Fprintln(os.Stderr, "activation operation failed"); os.Exit(1) }
