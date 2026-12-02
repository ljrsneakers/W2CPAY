//go:build linux

package migration

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

type schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigFixtureCandidate struct {
	files     schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesCandidate
	manifest  schema56PostgresExternalAdminPlaneProtocolControllerRemoteManifestCandidate
	authority [sha256.Size]byte
	uid       uint32
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigLoadsProtectedInputs(t *testing.T) {
	fixture := schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigFixture(t)
	config, err := loadSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate(
		fixture.files, fixture.uid, fixture.authority,
	)
	if err != nil {
		t.Fatal(err)
	}
	if config.clientConfig.endpoint != fixture.manifest.Endpoint ||
		config.clientConfig.serverName != fixture.manifest.ServerName ||
		config.clientConfig.serverRoots == nil || len(config.clientConfig.serverRoots.Subjects()) != 1 ||
		config.clientConfig.externalAuthoritySHA256 != fixture.authority ||
		config.clientConfig.serverLeafSPKISHA256 == ([sha256.Size]byte{}) ||
		config.resolveAttempts != 3 {
		t.Fatalf("remote controller config is incomplete: %#v", config)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigRejectsDrift(t *testing.T) {
	for name, mutate := range map[string]func(*testing.T, *schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigFixtureCandidate){
		"group readable key": func(t *testing.T, fixture *schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigFixtureCandidate) {
			if err := os.Chmod(fixture.files.clientPrivateKeyFile, 0o640); err != nil {
				t.Fatal(err)
			}
		},
		"duplicate path": func(_ *testing.T, fixture *schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigFixtureCandidate) {
			fixture.files.serverLeafSPKISHA256File = fixture.files.serverCAFile
		},
		"noncanonical manifest": func(t *testing.T, fixture *schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigFixtureCandidate) {
			raw, err := os.ReadFile(fixture.files.manifestFile)
			if err != nil {
				t.Fatal(err)
			}
			schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(
				t, fixture.files.manifestFile, append(raw, '\n'),
			)
		},
		"plaintext endpoint": func(t *testing.T, fixture *schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigFixtureCandidate) {
			fixture.manifest.Endpoint = "http://" + fixture.manifest.ServerName + ":9444"
			raw, err := json.Marshal(fixture.manifest)
			if err != nil {
				t.Fatal(err)
			}
			schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(
				t, fixture.files.manifestFile, raw,
			)
		},
		"wrong authority": func(_ *testing.T, fixture *schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigFixtureCandidate) {
			fixture.authority = [sha256.Size]byte{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			fixture := schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigFixture(t)
			mutate(t, &fixture)
			if _, err := loadSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate(
				fixture.files, fixture.uid, fixture.authority,
			); err == nil {
				t.Fatal("remote controller config accepted drift")
			}
		})
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigFixture(
	t *testing.T,
) schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigFixtureCandidate {
	t.Helper()
	directory := t.TempDir()
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	manifest := schema56PostgresExternalAdminPlaneProtocolControllerRemoteManifestCandidate{
		Schema:     schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigSchemaCandidate,
		Endpoint:   "https://" + pki.serverName + ":9444",
		ServerName: pki.serverName,
	}
	files := schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesCandidate{
		manifestFile:             filepath.Join(directory, "remote-manifest.json"),
		serverCAFile:             filepath.Join(directory, "remote-server-ca.pem"),
		clientCertificateFile:    filepath.Join(directory, "remote-client-cert.pem"),
		clientPrivateKeyFile:     filepath.Join(directory, "remote-client-key.pem"),
		serverLeafSPKISHA256File: filepath.Join(directory, "remote-server-spki-sha256"),
	}
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.server.Certificate[1]})
	var certificatePEM []byte
	for _, raw := range pki.client.Certificate {
		certificatePEM = append(certificatePEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})...)
	}
	privateKeyDER, err := x509.MarshalPKCS8PrivateKey(pki.client.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateKeyDER})
	for path, raw := range map[string][]byte{
		files.manifestFile:             manifestRaw,
		files.serverCAFile:             caPEM,
		files.clientCertificateFile:    certificatePEM,
		files.clientPrivateKeyFile:     privateKeyPEM,
		files.serverLeafSPKISHA256File: []byte(hex.EncodeToString(pki.serverPin[:])),
	} {
		schema56PostgresExternalAdminPlaneProtocolControllerWriteProtectedFixture(t, path, raw)
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigFixtureCandidate{
		files: files, manifest: manifest, authority: pki.authority, uid: uint32(os.Geteuid()),
	}
}
