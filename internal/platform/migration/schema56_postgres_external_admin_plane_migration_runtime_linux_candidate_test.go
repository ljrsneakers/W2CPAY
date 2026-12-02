//go:build linux

package migration

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneMigrationEnvironmentAcceptsOnlyFixedSelectors(t *testing.T) {
	environment := schema56PostgresExternalAdminPlaneMigrationRuntimeEnvironmentCandidate()
	commandEnvironment := append(append([]string(nil), environment...),
		schema56PostgresAdminPlaneMigrationCommandDatabaseURLFileEnvironmentCandidate+"="+
			schema56PostgresAdminPlaneMigrationCommandDatabaseURLSecretPathCandidate,
		schema56PostgresAdminPlaneMigrationCommandApprovalFileEnvironmentCandidate+"="+
			schema56PostgresAdminPlaneMigrationCommandApprovalSecretPathCandidate,
	)
	if got, err := schema56PostgresExternalAdminPlaneMigrationManifestFileFromEnvironmentCandidate(environment); err != nil ||
		got != schema56PostgresExternalAdminPlaneMigrationManifestSecretPathCandidate {
		t.Fatalf("manifest path/error = %q/%v", got, err)
	}
	if got, err := schema56PostgresExternalAdminPlaneMigrationManifestFileFromEnvironmentCandidate(commandEnvironment); err != nil ||
		got != schema56PostgresExternalAdminPlaneMigrationManifestSecretPathCandidate {
		t.Fatalf("command/runtime manifest path/error = %q/%v", got, err)
	}
	if _, err := schema56PostgresExternalAdminPlaneRuntimeFilesFromEnvironmentCandidate(environment); err != nil {
		t.Fatalf("runtime environment: %v", err)
	}
	if _, err := schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesFromEnvironmentCandidate(environment); err != nil {
		t.Fatalf("remote environment: %v", err)
	}

	for name, mutate := range map[string]func([]string) []string{
		"missing": func(values []string) []string { return values[1:] },
		"duplicate": func(values []string) []string {
			return append(values, values[0])
		},
		"wrong path": func(values []string) []string {
			values[0] = schema56PostgresExternalAdminPlaneMigrationManifestFileEnvironmentCandidate + "=/tmp/manifest"
			return values
		},
		"unknown migration selector": func(values []string) []string {
			return append(values, "W2CPAY_SCHEMA56_MIGRATION_TARGET=56")
		},
		"wrong command selector path": func(values []string) []string {
			return append(values,
				schema56PostgresAdminPlaneMigrationCommandDatabaseURLFileEnvironmentCandidate+"=/tmp/database",
			)
		},
		"duplicate command selector": func(values []string) []string {
			selector := schema56PostgresAdminPlaneMigrationCommandApprovalFileEnvironmentCandidate + "=" +
				schema56PostgresAdminPlaneMigrationCommandApprovalSecretPathCandidate
			return append(values, selector, selector)
		},
		"ambient libpq": func(values []string) []string {
			return append(values, "PGSERVICE=production")
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := mutate(append([]string(nil), environment...))
			if _, err := schema56PostgresExternalAdminPlaneMigrationManifestFileFromEnvironmentCandidate(candidate); err == nil {
				t.Fatal("migration manifest environment accepted drift")
			}
		})
	}
}

func TestSchema56PostgresExternalAdminPlaneMigrationRuntimeInputsBindSelectorTLSAndAuthority(t *testing.T) {
	fixture := schema56PostgresExternalAdminPlaneMigrationRuntimeFixtureCandidate(t)
	inputs, err := loadSchema56PostgresExternalAdminPlaneMigrationRuntimeInputsFromFilesCandidate(
		fixture.manifestFile,
		fixture.runtimeFiles,
		fixture.remote.files,
		fixture.targetDatabaseDSN,
		fixture.remote.uid,
	)
	if err != nil {
		t.Fatal(err)
	}
	if inputs.selector != fixture.selector ||
		inputs.runtimeConfig.externalAuthority != fixture.remote.authority ||
		inputs.remoteConfig.clientConfig.externalAuthoritySHA256 != fixture.remote.authority ||
		inputs.remoteConfig.clientConfig.endpoint != fixture.remote.manifest.Endpoint ||
		inputs.remoteConfig.clientConfig.serverLeafSPKISHA256 == ([sha256.Size]byte{}) ||
		inputs.remoteConfig.resolveAttempts != 3 {
		t.Fatalf("migration runtime inputs are incomplete: %#v", inputs)
	}
}

func TestSchema56PostgresExternalAdminPlaneMigrationRuntimeInputsRejectManifestDrift(t *testing.T) {
	for name, mutate := range map[string]func(*testing.T, *schema56PostgresExternalAdminPlaneMigrationRuntimeFixture){
		"noncanonical": func(t *testing.T, fixture *schema56PostgresExternalAdminPlaneMigrationRuntimeFixture) {
			raw, err := os.ReadFile(fixture.manifestFile)
			if err != nil {
				t.Fatal(err)
			}
			schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(
				t, fixture.manifestFile, append(raw, '\n'),
			)
		},
		"target database splice": func(_ *testing.T, fixture *schema56PostgresExternalAdminPlaneMigrationRuntimeFixture) {
			parsed, err := url.Parse(fixture.targetDatabaseDSN)
			if err != nil {
				panic(err)
			}
			parsed.Path = "/other_database"
			fixture.targetDatabaseDSN = parsed.String()
		},
		"group readable manifest": func(t *testing.T, fixture *schema56PostgresExternalAdminPlaneMigrationRuntimeFixture) {
			if err := os.Chmod(fixture.manifestFile, 0o640); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := schema56PostgresExternalAdminPlaneMigrationRuntimeFixtureCandidate(t)
			mutate(t, &fixture)
			if _, err := loadSchema56PostgresExternalAdminPlaneMigrationRuntimeInputsFromFilesCandidate(
				fixture.manifestFile,
				fixture.runtimeFiles,
				fixture.remote.files,
				fixture.targetDatabaseDSN,
				fixture.remote.uid,
			); err == nil {
				t.Fatal("migration runtime accepted manifest drift")
			}
		})
	}
}

func TestSchema56PostgresExternalAdminPlaneMigrationRuntimeRemainsCandidateOnly(t *testing.T) {
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate migration runtime test")
	}
	directory := filepath.Dir(currentFile)
	for _, name := range []string{
		"schema56_postgres_external_admin_plane_migration_runtime_candidate.go",
		"schema56_postgres_external_admin_plane_migration_runtime_linux_candidate.go",
	} {
		raw, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{
			"func main(", "ReleaseSchemaMax = 56", "Target:       56",
			"compiledCandidateTargetDescriptors", "runUnregisteredStoppedSafeCandidate(",
		} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatalf("%s contains activation authority %q", name, forbidden)
			}
		}
	}
	migrationSource, err := os.ReadFile(filepath.Join(directory, "migration.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^\s*ReleaseSchemaMax\s+uint\s*=\s*54\s*$`).Match(migrationSource) {
		t.Fatal("ordinary release ceiling is not exactly Schema 54")
	}
}

type schema56PostgresExternalAdminPlaneMigrationRuntimeFixture struct {
	manifestFile      string
	runtimeFiles      schema56PostgresExternalAdminPlaneRuntimeFilesCandidate
	remote            schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigFixtureCandidate
	selector          schema56PostgresExternalAdminPlaneSelector
	targetDatabaseDSN string
}

func schema56PostgresExternalAdminPlaneMigrationRuntimeFixtureCandidate(
	t *testing.T,
) schema56PostgresExternalAdminPlaneMigrationRuntimeFixture {
	t.Helper()
	remote := schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigFixture(t)
	directory := t.TempDir()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		t.Fatal(err)
	}
	manifest := schema56PostgresExternalAdminPlaneMigrationManifestCandidate{
		Schema:      schema56PostgresExternalAdminPlaneMigrationManifestSchemaCandidate,
		SelectorHex: hex.EncodeToString(selectorRaw),
	}
	schema56PostgresExternalAdminPlaneWipeBytes(selectorRaw)
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	manifestFile := filepath.Join(directory, "migration-manifest.json")
	authorizationCAFile := filepath.Join(directory, "authorization-ca.pem")
	authorizationURLFile := filepath.Join(directory, "authorization-url")
	consumerFile := filepath.Join(directory, "consumer-sha256")
	authorityFile := filepath.Join(directory, "authority-sha256")
	remoteCA, err := os.ReadFile(remote.files.serverCAFile)
	if err != nil {
		t.Fatal(err)
	}
	authorizationURL := &url.URL{
		Scheme: "postgres",
		User: url.UserPassword(
			schema56PostgresExternalAdminPlaneRuntimeConsumerLogin,
			"authorization-runtime-password-0123456789abcdef",
		),
		Host: "authorization-db.schema56.test:5432",
		Path: "/schema56_external_control",
	}
	authorizationQuery := authorizationURL.Query()
	authorizationQuery.Set("sslmode", "verify-full")
	authorizationQuery.Set("sslrootcert", authorizationCAFile)
	authorizationQuery.Set("connect_timeout", "5")
	authorizationQuery.Set("target_session_attrs", "read-write")
	authorizationURL.RawQuery = authorizationQuery.Encode()
	consumer := sha256.Sum256([]byte("schema56-migration-runtime-consumer"))
	for path, raw := range map[string][]byte{
		manifestFile:         manifestRaw,
		authorizationCAFile:  remoteCA,
		authorizationURLFile: []byte(authorizationURL.String()),
		consumerFile:         []byte(hex.EncodeToString(consumer[:])),
		authorityFile:        []byte(hex.EncodeToString(remote.authority[:])),
	} {
		schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(t, path, raw)
	}
	targetURL := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword("w2cpay_owner", "target-migration-password-0123456789abcdef"),
		Host:   "target-db.schema56.test:5432",
		Path:   "/" + selector.targetDatabaseName,
	}
	return schema56PostgresExternalAdminPlaneMigrationRuntimeFixture{
		manifestFile: manifestFile,
		runtimeFiles: schema56PostgresExternalAdminPlaneRuntimeFilesCandidate{
			authorizationDatabaseURLFile: authorizationURLFile,
			consumerPrincipalSHA256File:  consumerFile,
			externalAuthoritySHA256File:  authorityFile,
		},
		remote: remote, selector: selector, targetDatabaseDSN: targetURL.String(),
	}
}

func schema56PostgresExternalAdminPlaneMigrationRuntimeEnvironmentCandidate() []string {
	return []string{
		schema56PostgresExternalAdminPlaneMigrationManifestFileEnvironmentCandidate + "=" + schema56PostgresExternalAdminPlaneMigrationManifestSecretPathCandidate,
		schema56PostgresExternalAdminPlaneRuntimeDatabaseURLFileEnvironment + "=" + schema56PostgresExternalAdminPlaneRuntimeDatabaseURLSecretPath,
		schema56PostgresExternalAdminPlaneRuntimeConsumerSHAFileEnvironment + "=" + schema56PostgresExternalAdminPlaneRuntimeConsumerSHASecretPath,
		schema56PostgresExternalAdminPlaneRuntimeAuthoritySHAFileEnvironment + "=" + schema56PostgresExternalAdminPlaneRuntimeAuthoritySHASecretPath,
		schema56PostgresExternalAdminPlaneProtocolControllerRemoteManifestFileEnvironmentCandidate + "=" + schema56PostgresExternalAdminPlaneProtocolControllerRemoteManifestSecretPathCandidate,
		schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerCAFileEnvironmentCandidate + "=" + schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerCASecretPathCandidate,
		schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientCertificateFileEnvironmentCandidate + "=" + schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientCertificateSecretPathCandidate,
		schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientPrivateKeyFileEnvironmentCandidate + "=" + schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientPrivateKeySecretPathCandidate,
		schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerPinFileEnvironmentCandidate + "=" + schema56PostgresExternalAdminPlaneProtocolControllerRemoteServerPinSecretPathCandidate,
		"PATH=/usr/local/bin:/usr/bin",
	}
}
