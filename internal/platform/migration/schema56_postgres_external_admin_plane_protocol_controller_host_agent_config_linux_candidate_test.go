//go:build linux

package migration

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigFixtureCandidate struct {
	files       schema56PostgresExternalAdminPlaneProtocolControllerHostAgentFilesCandidate
	manifest    schema56PostgresExternalAdminPlaneProtocolControllerHostAgentManifestCandidate
	selector    schema56PostgresExternalAdminPlaneSelector
	credentials []schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate
	uid         uint32
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigLoadsProtectedCandidate(t *testing.T) {
	fixture := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigFixture(t)
	config, err := loadSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate(fixture.files, fixture.uid)
	if err != nil {
		t.Fatal(err)
	}
	defer config.closeCandidate()
	if config.selector != fixture.selector || config.databaseConfig == nil ||
		config.databaseConfig.User != fixture.manifest.DatabaseAdminRole ||
		config.databaseConfig.Database != fixture.selector.targetDatabaseName ||
		config.manifest.ControllerUID != fixture.manifest.ControllerUID ||
		config.credentialSource == nil || sha256.Sum256(config.hbaPolicy) != fixture.selector.hbaPolicySHA256 {
		t.Fatal("loaded host-agent config drifted")
	}
	credentials, err := config.credentialSource.loadSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialsCandidate(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWipeCredentialsCandidate(credentials)
	canonical, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalCredentialsCandidate(credentials)
	if err != nil {
		t.Fatal(err)
	}
	defer schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWipeCredentialsCandidate(canonical)
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSetSHA256Candidate(canonical) != fixture.selector.credentialSetSHA256 {
		t.Fatal("loaded credential set digest drifted")
	}
	if os.Geteuid() == 0 {
		actuator, err := newSchema56PostgresExternalAdminPlaneProtocolControllerCurrentRootHostActuatorCandidate(config)
		if err != nil || actuator == nil || actuator.credential == nil || actuator.hba == nil ||
			actuator.hba.controlSessions == nil {
			t.Fatalf("current root actuator composition failed: %v", err)
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigRejectsDriftCandidate(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*testing.T, schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigFixtureCandidate)
	}{
		{name: "group-readable manifest", mutate: func(t *testing.T, fixture schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigFixtureCandidate) {
			if err := os.Chmod(fixture.files.manifestFile, 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "group-readable database CA", mutate: func(t *testing.T, fixture schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigFixtureCandidate) {
			if err := os.Chmod(fixture.files.databaseCAFile, 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "database CA symlink", mutate: func(t *testing.T, fixture schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigFixtureCandidate) {
			raw, err := os.ReadFile(fixture.files.databaseCAFile)
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(filepath.Dir(fixture.files.databaseCAFile), "outside-database-ca.pem")
			schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(t, target, raw)
			if err := os.Remove(fixture.files.databaseCAFile); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, fixture.files.databaseCAFile); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "credential directory mode", mutate: func(t *testing.T, fixture schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigFixtureCandidate) {
			if err := os.Chmod(fixture.files.credentialDirectory, 0o750); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "credential symlink", mutate: func(t *testing.T, fixture schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigFixtureCandidate) {
			role := fixture.manifest.CredentialRoles[0]
			path := filepath.Join(fixture.files.credentialDirectory, role+".password")
			target := filepath.Join(filepath.Dir(fixture.files.credentialDirectory), "outside-password")
			schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(t, target, []byte("outside-password-0123456789abcdef"))
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "credential digest", mutate: func(t *testing.T, fixture schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigFixtureCandidate) {
			role := fixture.manifest.CredentialRoles[0]
			schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(
				t, filepath.Join(fixture.files.credentialDirectory, role+".password"), []byte("different-password-0123456789abcdef"),
			)
		}},
		{name: "HBA digest", mutate: func(t *testing.T, fixture schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigFixtureCandidate) {
			schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(t, fixture.files.hbaPolicyFile, []byte("local all all reject\n"))
		}},
		{name: "noncanonical manifest", mutate: func(t *testing.T, fixture schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigFixtureCandidate) {
			raw, err := os.ReadFile(fixture.files.manifestFile)
			if err != nil {
				t.Fatal(err)
			}
			schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(t, fixture.files.manifestFile, append(raw, '\n'))
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fixture := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigFixture(t)
			test.mutate(t, fixture)
			config, err := loadSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate(fixture.files, fixture.uid)
			config.closeCandidate()
			if err == nil {
				t.Fatal("accepted protected host-agent config drift")
			}
		})
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigFixture(
	t *testing.T,
) schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigFixtureCandidate {
	t.Helper()
	directory := t.TempDir()
	credentialDirectory := filepath.Join(directory, "credentials")
	if err := os.Mkdir(credentialDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(credentialDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	files := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentFilesCandidate{
		manifestFile:        filepath.Join(directory, "manifest.json"),
		databaseURLFile:     filepath.Join(directory, "database-url"),
		databaseCAFile:      filepath.Join(directory, "database-ca.pem"),
		hbaPolicyFile:       filepath.Join(directory, "closed-hba.conf"),
		credentialDirectory: credentialDirectory,
	}
	credentials := []schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate{
		{role: "w2cpay_host_admin_a", password: []byte("host-admin-a-password-0123456789abcdef")},
		{role: "w2cpay_host_admin_b", password: []byte("host-admin-b-password-0123456789abcdef")},
	}
	canonical, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalCredentialsCandidate(credentials)
	if err != nil {
		t.Fatal(err)
	}
	defer schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWipeCredentialsCandidate(canonical)
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.targetDatabaseName = "schema56_target"
	selector.credentialSetSHA256 = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSetSHA256Candidate(canonical)
	hbaPolicy := []byte("local all postgres peer\nhostssl all all 10.0.0.0/24 scram-sha-256\n")
	selector.hbaPolicySHA256 = sha256.Sum256(hbaPolicy)
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		t.Fatal(err)
	}
	manifest := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentManifestCandidate{
		Schema:            schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigSchemaCandidate,
		ControllerUID:     10001,
		PostgresUID:       999,
		DatabaseAdminRole: "postgres",
		HBAFile:           "/var/lib/postgresql/data/pg_hba.conf",
		CredentialRoles:   []string{credentials[0].role, credentials[1].role},
		SelectorHex:       hex.EncodeToString(selectorRaw),
	}
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.server.Certificate[1]})
	databaseURL := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword("postgres", "host-agent-admin-password-0123456789abcdef"),
		Host:   pki.serverName + ":5432",
		Path:   "/" + selector.targetDatabaseName,
	}
	query := databaseURL.Query()
	query.Set("sslmode", "verify-full")
	query.Set("sslrootcert", files.databaseCAFile)
	query.Set("connect_timeout", "5")
	query.Set("target_session_attrs", "read-write")
	databaseURL.RawQuery = query.Encode()
	for path, raw := range map[string][]byte{
		files.manifestFile:    manifestRaw,
		files.databaseURLFile: []byte(databaseURL.String()),
		files.databaseCAFile:  caPEM,
		files.hbaPolicyFile:   hbaPolicy,
	} {
		schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(t, path, raw)
	}
	for _, credential := range credentials {
		schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(
			t, filepath.Join(files.credentialDirectory, credential.role+".password"), credential.password,
		)
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigFixtureCandidate{
		files: files, manifest: manifest, selector: selector, credentials: credentials, uid: uint32(os.Geteuid()),
	}
}
