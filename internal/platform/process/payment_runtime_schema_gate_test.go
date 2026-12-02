package process

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestLegacyPaymentRuntimeReleaseBoundary(t *testing.T) {
	tests := []struct {
		name   string
		value  string
		reader func(string) string
		ok     bool
	}{
		{
			name:  "exact legacy schema",
			value: legacyPaymentRuntimeSchemaVersion,
			ok:    true,
		},
		{name: "missing"},
		{name: "candidate 55", value: "55"},
		{name: "candidate 56", value: "56"},
		{name: "non-canonical", value: "054"},
		{name: "whitespace", value: "54 "},
		{name: "nil environment reader", reader: nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			reader := test.reader
			if reader == nil && test.name != "nil environment reader" {
				reader = func(key string) string {
					if key != paymentRuntimeSchemaVersionEnv {
						t.Fatalf("unexpected environment key %q", key)
					}
					return test.value
				}
			}
			err := requireLegacyPaymentRuntimeReleaseBoundary(reader)
			if test.ok {
				if err != nil {
					t.Fatalf("approved boundary rejected: %v", err)
				}
				return
			}
			if !errors.Is(err, errPaymentRuntimeSchemaNotApproved) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestLegacyPaymentRuntimeComposeBoundaryIsLiteralAndPaired(t *testing.T) {
	raw, err := os.ReadFile("../../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	compose := string(raw)
	literal := paymentRuntimeSchemaVersionEnv + `: "` +
		legacyPaymentRuntimeSchemaVersion + `"`
	if count := strings.Count(compose, literal); count != 2 {
		t.Fatalf("legacy payment runtime boundary occurrences = %d; want 2", count)
	}
	if strings.Contains(compose, paymentRuntimeSchemaVersionEnv+": ${") {
		t.Fatal("legacy payment runtime boundary became operator-overridable")
	}
	if count := strings.Count(
		compose,
		`command: ["up-to", "`+legacyPaymentRuntimeSchemaVersion+`"]`,
	); count != 2 {
		t.Fatalf("bounded release/restore migration targets = %d; want 2", count)
	}
}

func TestProductionPaymentProcessesDoNotImportCandidateMoneyPackages(
	t *testing.T,
) {
	forbidden := []string{
		"internal/m55startupgate",
		"internal/paymentmodel",
		"internal/paymentreconcilerjournalpg",
		"internal/paymentreconcilerv2pg",
		"internal/v3funding",
	}
	for _, path := range []string{"matcher.go", "reconciler.go"} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, candidate := range forbidden {
			if strings.Contains(string(raw), candidate) {
				t.Fatalf("%s imports unapproved candidate package %s", path, candidate)
			}
		}
	}
}
