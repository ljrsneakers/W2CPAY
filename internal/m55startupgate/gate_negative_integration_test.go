package m55startupgate

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestPostgres16StartupGateNegative(t *testing.T) {
	if os.Getenv("W2CPAY_RUN_M55_STARTUP_GATE_NEGATIVE") != "1" {
		t.Skip("explicit negative startup gate opt-in required")
	}
	dimension := mustEnv(t, "W2CPAY_M55_NEGATIVE_DIMENSION")
	expected := integrationExpected(t)
	inputs := integrationInputs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	caps, err := Open(ctx, inputs, expected)
	if caps != nil {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer closeCancel()
		_ = caps.Close(closeCtx)
		t.Fatal("negative fixture unexpectedly returned capabilities")
	}
	if !errors.Is(err, ErrCapabilityRejected) {
		t.Fatalf("negative fixture rejected for wrong class: %v", err)
	}
	if dimension == "tls_off" {
		return
	}
	diagnosticCtx, diagnosticCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer diagnosticCancel()
	f := diagnoseIntegrationFacts(t, diagnosticCtx, integrationInputs(t).Dispatcher, expected)
	switch dimension {
	case "extra_membership", "nologin_inherit":
		if f.roleGraphOK {
			t.Fatal("role graph dimension did not drift")
		}
	case "widen_execute":
		if f.functionCatalogOK {
			t.Fatal("function allowlist dimension did not drift")
		}
	case "missing_execute":
		if f.aclDigest == expected.ACLDigest {
			t.Fatal("ACL digest dimension did not drift")
		}
	default:
		t.Fatalf("unknown negative dimension %q", dimension)
	}
}
