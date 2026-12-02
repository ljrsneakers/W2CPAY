//go:build linux

package migration

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

type schema56PostgresExternalAdminPlaneProtocolControllerProcessFixtureCandidate struct {
	files    schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesCandidate
	manifest schema56PostgresExternalAdminPlaneProtocolControllerProcessManifestCandidate
	uid      uint32
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigLoadsProtectedInputs(t *testing.T) {
	fixture := schema56PostgresExternalAdminPlaneProtocolControllerProcessFixture(t)
	config, err := loadSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate(
		fixture.files, fixture.uid,
	)
	if err != nil {
		t.Fatal(err)
	}
	if config.listenAddress != fixture.manifest.ListenAddress || config.databaseConfig == nil ||
		config.databaseConfig.User != schema56PostgresExternalAdminPlaneProtocolControllerDatabaseLoginCandidate ||
		config.databaseConfig.RuntimeParams["application_name"] !=
			schema56PostgresExternalAdminPlaneProtocolControllerDatabaseApplicationCandidate ||
		config.runtimeConfig.authority != fixture.manifest.Authority ||
		config.runtimeConfig.serverName != fixture.manifest.ServerName ||
		config.runtimeConfig.externalAuthoritySHA256 == ([sha256.Size]byte{}) ||
		config.runtimeConfig.clientLeafSPKISHA256 == ([sha256.Size]byte{}) ||
		config.runtimeConfig.clientRoots == nil || len(config.runtimeConfig.clientRoots.Subjects()) != 1 ||
		len(config.runtimeConfig.serverCertificate.Certificate) != 2 {
		t.Fatalf("loaded controller process config is incomplete: %#v", config)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigRejectsFilesystemAndContentDrift(t *testing.T) {
	t.Run("group readable", func(t *testing.T) {
		fixture := schema56PostgresExternalAdminPlaneProtocolControllerProcessFixture(t)
		if err := os.Chmod(fixture.files.serverPrivateKeyFile, 0o640); err != nil {
			t.Fatal(err)
		}
		schema56PostgresExternalAdminPlaneProtocolControllerRequireProcessConfigRefusal(t, fixture)
	})
	t.Run("wrong owner", func(t *testing.T) {
		fixture := schema56PostgresExternalAdminPlaneProtocolControllerProcessFixture(t)
		fixture.uid++
		schema56PostgresExternalAdminPlaneProtocolControllerRequireProcessConfigRefusal(t, fixture)
	})
	t.Run("root owner", func(t *testing.T) {
		fixture := schema56PostgresExternalAdminPlaneProtocolControllerProcessFixture(t)
		fixture.uid = 0
		schema56PostgresExternalAdminPlaneProtocolControllerRequireProcessConfigRefusal(t, fixture)
	})
	t.Run("symlink", func(t *testing.T) {
		fixture := schema56PostgresExternalAdminPlaneProtocolControllerProcessFixture(t)
		target := fixture.files.externalAuthoritySHA256File
		link := target + ".link"
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		fixture.files.externalAuthoritySHA256File = link
		schema56PostgresExternalAdminPlaneProtocolControllerRequireProcessConfigRefusal(t, fixture)
	})
	t.Run("duplicate path", func(t *testing.T) {
		fixture := schema56PostgresExternalAdminPlaneProtocolControllerProcessFixture(t)
		fixture.files.clientLeafSPKISHA256File = fixture.files.externalAuthoritySHA256File
		schema56PostgresExternalAdminPlaneProtocolControllerRequireProcessConfigRefusal(t, fixture)
	})
	t.Run("noncanonical manifest", func(t *testing.T) {
		fixture := schema56PostgresExternalAdminPlaneProtocolControllerProcessFixture(t)
		raw, err := os.ReadFile(fixture.files.manifestFile)
		if err != nil {
			t.Fatal(err)
		}
		schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(
			t, fixture.files.manifestFile, append(raw, '\n'),
		)
		schema56PostgresExternalAdminPlaneProtocolControllerRequireProcessConfigRefusal(t, fixture)
	})
	t.Run("wildcard listen", func(t *testing.T) {
		fixture := schema56PostgresExternalAdminPlaneProtocolControllerProcessFixture(t)
		fixture.manifest.ListenAddress = "0.0.0.0:9443"
		raw, err := json.Marshal(fixture.manifest)
		if err != nil {
			t.Fatal(err)
		}
		schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(
			t, fixture.files.manifestFile, raw,
		)
		schema56PostgresExternalAdminPlaneProtocolControllerRequireProcessConfigRefusal(t, fixture)
	})
	t.Run("database option injection", func(t *testing.T) {
		fixture := schema56PostgresExternalAdminPlaneProtocolControllerProcessFixture(t)
		raw, err := os.ReadFile(fixture.files.databaseURLFile)
		if err != nil {
			t.Fatal(err)
		}
		schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(
			t, fixture.files.databaseURLFile, append(raw, []byte("&application_name=injected")...),
		)
		schema56PostgresExternalAdminPlaneProtocolControllerRequireProcessConfigRefusal(t, fixture)
	})
}

func schema56PostgresExternalAdminPlaneProtocolControllerRequireProcessConfigRefusal(
	t *testing.T,
	fixture schema56PostgresExternalAdminPlaneProtocolControllerProcessFixtureCandidate,
) {
	t.Helper()
	if _, err := loadSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate(
		fixture.files, fixture.uid,
	); err == nil {
		t.Fatal("controller process config unexpectedly accepted invalid input")
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerProcessFixture(
	t *testing.T,
) schema56PostgresExternalAdminPlaneProtocolControllerProcessFixtureCandidate {
	t.Helper()
	directory := t.TempDir()
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	manifest := schema56PostgresExternalAdminPlaneProtocolControllerProcessManifestCandidate{
		Schema:        schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigSchemaCandidate,
		ListenAddress: "127.0.0.1:9443",
		Authority:     pki.serverName + ":9443",
		ServerName:    pki.serverName,
	}
	files := schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesCandidate{
		manifestFile:                filepath.Join(directory, "manifest.json"),
		databaseURLFile:             filepath.Join(directory, "database-url"),
		databaseCAFile:              filepath.Join(directory, "database-ca.pem"),
		serverCertificateFile:       filepath.Join(directory, "server-cert.pem"),
		serverPrivateKeyFile:        filepath.Join(directory, "server-key.pem"),
		clientCAFile:                filepath.Join(directory, "client-ca.pem"),
		clientLeafSPKISHA256File:    filepath.Join(directory, "client-spki-sha256"),
		externalAuthoritySHA256File: filepath.Join(directory, "authority-sha256"),
	}
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.server.Certificate[1]})
	var certificatePEM []byte
	for _, raw := range pki.server.Certificate {
		certificatePEM = append(certificatePEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})...)
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(pki.server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})
	clientPin := sha256.Sum256(pki.client.Leaf.RawSubjectPublicKeyInfo)
	databaseURL := &url.URL{
		Scheme: "postgres",
		User: url.UserPassword(
			schema56PostgresExternalAdminPlaneProtocolControllerDatabaseLoginCandidate,
			"controller-runtime-password-0123456789abcdef",
		),
		Host: "controller-db.schema56.test:5432",
		Path: "/schema56_controller",
	}
	query := databaseURL.Query()
	query.Set("sslmode", "verify-full")
	query.Set("sslrootcert", files.databaseCAFile)
	query.Set("connect_timeout", "5")
	query.Set("target_session_attrs", "read-write")
	databaseURL.RawQuery = query.Encode()
	for path, raw := range map[string][]byte{
		files.manifestFile:                manifestRaw,
		files.databaseURLFile:             []byte(databaseURL.String()),
		files.databaseCAFile:              caPEM,
		files.serverCertificateFile:       certificatePEM,
		files.serverPrivateKeyFile:        privateKeyPEM,
		files.clientCAFile:                caPEM,
		files.clientLeafSPKISHA256File:    []byte(hex.EncodeToString(clientPin[:])),
		files.externalAuthoritySHA256File: []byte(hex.EncodeToString(pki.authority[:])),
	} {
		schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(t, path, raw)
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerProcessFixtureCandidate{
		files: files, manifest: manifest, uid: uint32(os.Geteuid()),
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(
	t *testing.T,
	path string,
	raw []byte,
) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
}
