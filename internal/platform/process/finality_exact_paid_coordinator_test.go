package process

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLoadFinalityExactPaidCoordinatorConfig(t *testing.T) {
	environment := validFinalityCoordinatorEnvironment()
	config, err := loadFinalityExactPaidCoordinatorConfig(
		mapGetenv(environment), rejectedReadFile,
	)
	if err != nil {
		t.Fatalf("load valid config: %v", err)
	}
	if config.environment != "development" ||
		config.principalID != "principal.production.primary" ||
		config.businessRootID != "business.production.primary" ||
		config.poolMaxConnections != 4 {
		t.Fatalf("unexpected config: %+v", config)
	}
}

func TestFinalityExactPaidReadinessWaitsForInitialCycleAndFailsClosedV1(t *testing.T) {
	initialDone := make(chan struct{})
	checkFailure := errors.New("primary identity drift")
	checks := make(chan struct{}, 1)
	result := make(chan error, 1)
	go func() {
		result <- runFinalityExactPaidReadinessV1(
			context.Background(), initialDone, time.Hour, time.Second,
			func(context.Context) error {
				checks <- struct{}{}
				return checkFailure
			},
		)
	}()
	select {
	case <-checks:
		t.Fatal("readiness check ran before the initial delivery cycle")
	case <-time.After(20 * time.Millisecond):
	}
	close(initialDone)
	select {
	case err := <-result:
		if !errors.Is(err, checkFailure) {
			t.Fatalf("readiness error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("readiness did not fail closed")
	}
}

func TestFinalityExactPaidReadinessStopsCleanlyWithContextV1(t *testing.T) {
	initialDone := make(chan struct{})
	close(initialDone)
	ctx, cancel := context.WithCancel(context.Background())
	checks := make(chan struct{}, 2)
	result := make(chan error, 1)
	go func() {
		result <- runFinalityExactPaidReadinessV1(
			ctx, initialDone, 5*time.Millisecond, time.Second,
			func(context.Context) error {
				checks <- struct{}{}
				return nil
			},
		)
	}()
	select {
	case <-checks:
	case <-time.After(time.Second):
		t.Fatal("initial readiness check did not run")
	}
	cancel()
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("readiness did not stop with context")
	}
}

func TestLoadFinalityExactPaidCoordinatorConfigAcceptsSecretFiles(t *testing.T) {
	environment := validFinalityCoordinatorEnvironment()
	files := make(map[string][]byte)
	for _, name := range []string{
		"W2CPAY_FA_ADMISSION_DATABASE_URL",
		"W2CPAY_FA_FENCE_CONSUMPTION_DATABASE_URL",
		"W2CPAY_FA_EXACT_PAID_DATABASE_URL",
	} {
		path := "/run/secrets/" + name
		files[path] = []byte(environment[name] + "\n")
		delete(environment, name)
		environment[name+"_FILE"] = path
	}
	_, err := loadFinalityExactPaidCoordinatorConfig(
		mapGetenv(environment), func(path string) ([]byte, error) {
			value, ok := files[path]
			if !ok {
				return nil, errors.New("missing test file")
			}
			return value, nil
		},
	)
	if err != nil {
		t.Fatalf("load file-backed config: %v", err)
	}
}

func TestLoadFinalityExactPaidCoordinatorConfigRejectsIdentityAndTargetDrift(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]string)
	}{
		{
			name: "wrong admission role",
			mutate: func(values map[string]string) {
				values["W2CPAY_FA_ADMISSION_DATABASE_URL"] =
					"postgres://w2cpay_fa_fence_consumption_login:secret@postgres:5432/w2cpay?sslmode=disable"
			},
		},
		{
			name: "different database",
			mutate: func(values map[string]string) {
				values["W2CPAY_FA_EXACT_PAID_DATABASE_URL"] =
					"postgres://w2cpay_fa_exact_paid_workflow_login:secret@postgres:5432/other?sslmode=disable"
			},
		},
		{
			name: "query user override",
			mutate: func(values map[string]string) {
				values["W2CPAY_FA_ADMISSION_DATABASE_URL"] +=
					"&user=w2cpay_fa_admission_login"
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			environment := validFinalityCoordinatorEnvironment()
			test.mutate(environment)
			if _, err := loadFinalityExactPaidCoordinatorConfig(
				mapGetenv(environment), rejectedReadFile,
			); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

func TestLoadFinalityExactPaidCoordinatorConfigRejectsAmbiguousOrInvalidValues(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(map[string]string)
	}{
		{
			name: "invalid environment",
			mutate: func(values map[string]string) {
				values["W2CPAY_ENVIRONMENT"] = "prod"
			},
		},
		{
			name: "value and file",
			mutate: func(values map[string]string) {
				values["W2CPAY_FA_ADMISSION_DATABASE_URL_FILE"] = "/secret"
			},
		},
		{
			name: "invalid principal",
			mutate: func(values map[string]string) {
				values["W2CPAY_FA_PRINCIPAL_ID"] = "Principal Uppercase"
			},
		},
		{
			name: "undersized pool",
			mutate: func(values map[string]string) {
				values["W2CPAY_FA_POOL_MAX_CONNECTIONS"] = "1"
			},
		},
		{
			name: "oversized pool",
			mutate: func(values map[string]string) {
				values["W2CPAY_FA_POOL_MAX_CONNECTIONS"] = "9"
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			environment := validFinalityCoordinatorEnvironment()
			test.mutate(environment)
			if _, err := loadFinalityExactPaidCoordinatorConfig(
				mapGetenv(environment), rejectedReadFile,
			); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

func validFinalityCoordinatorEnvironment() map[string]string {
	return map[string]string{
		"W2CPAY_ENVIRONMENT":                       "development",
		"W2CPAY_FA_ADMISSION_DATABASE_URL":         "postgres://w2cpay_fa_admission_login:secret@postgres:5432/w2cpay?sslmode=disable",
		"W2CPAY_FA_FENCE_CONSUMPTION_DATABASE_URL": "postgres://w2cpay_fa_fence_consumption_login:secret@postgres:5432/w2cpay?sslmode=disable",
		"W2CPAY_FA_EXACT_PAID_DATABASE_URL":        "postgres://w2cpay_fa_exact_paid_workflow_login:secret@postgres:5432/w2cpay?sslmode=disable",
		"W2CPAY_FA_PRINCIPAL_ID":                   "principal.production.primary",
		"W2CPAY_FA_BUSINESS_ROOT_ID":               "business.production.primary",
	}
}

func mapGetenv(values map[string]string) func(string) string {
	return func(name string) string { return values[name] }
}

func rejectedReadFile(string) ([]byte, error) {
	return nil, errors.New("unexpected file read")
}

func TestFinalityExactPaidCutoverUsesExactCandidateTargetsV1(t *testing.T) {
	raw, err := os.ReadFile("../../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	compose := string(raw)
	for _, forbidden := range []string{
		`command: ["up-to", "56"]`,
		`command: ["up-to", "57"]`,
	} {
		if strings.Contains(compose, forbidden) {
			t.Fatalf("finality cutover bypasses candidate migration admission: %s", forbidden)
		}
	}
	required := []string{
		`command: ["candidate-up-to", "55"]`,
		`W2CPAY_ALLOW_CANDIDATE_MIGRATION: ${W2CPAY_ALLOW_SCHEMA55_REPAIR_MIGRATION:-false}`,
		`W2CPAY_APPROVED_CANDIDATE_MIGRATION_TARGET: "55"`,
		`command: ["candidate-up-to", "56"]`,
		`W2CPAY_ALLOW_CANDIDATE_MIGRATION: ${W2CPAY_ALLOW_SCHEMA56_FOUNDATION_MIGRATION:-false}`,
		`W2CPAY_APPROVED_CANDIDATE_MIGRATION_TARGET: "56"`,
		`command: ["candidate-up-to", "57"]`,
		`W2CPAY_ALLOW_CANDIDATE_MIGRATION: ${W2CPAY_ALLOW_SCHEMA57_CUTOVER_MIGRATION:-false}`,
		`W2CPAY_APPROVED_CANDIDATE_MIGRATION_TARGET: "57"`,
	}
	for _, value := range required {
		if strings.Count(compose, value) != 1 {
			t.Fatalf("finality cutover exact admission occurrence drifted for %q", value)
		}
	}
	repair := strings.Index(compose, "  migrate-finality-repair:")
	foundation := strings.Index(compose, "  migrate-foundation:")
	provision := strings.Index(compose, "  provision-finality-authority:")
	cutover := strings.Index(compose, "  migrate-finality-cutover:")
	coordinator := strings.Index(compose, "  finality-exact-paid-coordinator:")
	if repair < 0 || foundation <= repair || provision <= foundation ||
		cutover <= provision || coordinator <= cutover {
		t.Fatal("finality cutover stage ordering drifted")
	}
	stages := []struct {
		name       string
		start      int
		end        int
		dependency string
	}{
		{
			name:       "repair waits for released schema",
			start:      repair,
			end:        foundation,
			dependency: "      migrate:\n        condition: service_completed_successfully",
		},
		{
			name:       "foundation waits for repair",
			start:      foundation,
			end:        provision,
			dependency: "      migrate-finality-repair:\n        condition: service_completed_successfully",
		},
		{
			name:       "cutover waits for authority",
			start:      cutover,
			end:        coordinator,
			dependency: "      provision-finality-authority:\n        condition: service_completed_successfully",
		},
	}
	for _, stage := range stages {
		if !strings.Contains(compose[stage.start:stage.end], stage.dependency) {
			t.Fatalf("%s dependency drifted", stage.name)
		}
	}
	coordinatorEnd := strings.Index(compose[coordinator+1:], "\n  api:")
	if coordinatorEnd < 0 {
		t.Fatal("finality coordinator service boundary is absent")
	}
	coordinatorEnd += coordinator + 1
	if !strings.Contains(
		compose[coordinator:coordinatorEnd],
		"      migrate-finality-cutover:\n        condition: service_completed_successfully",
	) {
		t.Fatal("coordinator can start before the clean Schema57 cutover")
	}
}
