package migration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"time"
)

var errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane controller remote config candidate refused",
)

const schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigSchemaCandidate = "w2cpay.schema56-controller-remote-coordinator.v1"

type schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesCandidate struct {
	manifestFile             string
	serverCAFile             string
	clientCertificateFile    string
	clientPrivateKeyFile     string
	serverLeafSPKISHA256File string
}

type schema56PostgresExternalAdminPlaneProtocolControllerRemoteManifestCandidate struct {
	Schema     string `json:"schema"`
	Endpoint   string `json:"endpoint"`
	ServerName string `json:"server_name"`
}

type schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate struct {
	clientConfig    schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate
	resolveTimeout  time.Duration
	resolveAttempts uint32
}

func loadSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate(
	files schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesCandidate,
	expectedUID uint32,
	externalAuthority [sha256.Size]byte,
) (schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate, error) {
	if expectedUID == 0 || externalAuthority == ([sha256.Size]byte{}) {
		return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
	}
	paths := []string{
		files.manifestFile,
		files.serverCAFile,
		files.clientCertificateFile,
		files.clientPrivateKeyFile,
		files.serverLeafSPKISHA256File,
	}
	seen := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
		}
		if _, duplicate := seen[path]; duplicate {
			return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
		}
		seen[path] = struct{}{}
	}
	manifestRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.manifestFile, expectedUID, 4096,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(manifestRaw)
	manifest, err := schema56PostgresExternalAdminPlaneProtocolControllerParseRemoteManifestCandidate(manifestRaw)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{}, err
	}
	serverCARaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.serverCAFile, expectedUID, 256<<10,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(serverCARaw)
	clientCertificateRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.clientCertificateFile, expectedUID, 256<<10,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(clientCertificateRaw)
	clientPrivateKeyRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.clientPrivateKeyFile, expectedUID, 64<<10,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(clientPrivateKeyRaw)
	serverPinRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.serverLeafSPKISHA256File, expectedUID, 66,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(serverPinRaw)

	serverRoots := x509.NewCertPool()
	if !serverRoots.AppendCertsFromPEM(serverCARaw) || len(serverRoots.Subjects()) == 0 {
		return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
	}
	clientCertificate, err := tls.X509KeyPair(clientCertificateRaw, clientPrivateKeyRaw)
	if err != nil || !schema56PostgresExternalAdminPlaneProtocolHTTPValidClientCertificate(clientCertificate) {
		return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
	}
	serverPin, err := schema56PostgresExternalAdminPlaneParseRuntimeDigest(serverPinRaw)
	if err != nil || serverPin == externalAuthority {
		return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
	}
	clientConfig := schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate{
		endpoint:                 manifest.Endpoint,
		serverName:               manifest.ServerName,
		serverLeafSPKISHA256:     serverPin,
		externalAuthoritySHA256:  externalAuthority,
		serverRoots:              serverRoots,
		clientCertificate:        clientCertificate,
		dialTimeout:              5 * time.Second,
		tlsHandshakeTimeout:      5 * time.Second,
		responseHeaderTimeout:    30 * time.Second,
		maximumResponseHeaderRaw: schema56PostgresExternalAdminPlaneProtocolHTTPMaximumHeaders,
	}
	client, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(clientConfig)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
	}
	closeContext, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if client.close(closeContext) != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{
		clientConfig: clientConfig, resolveTimeout: 5 * time.Second, resolveAttempts: 3,
	}, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerParseRemoteManifestCandidate(
	raw []byte,
) (schema56PostgresExternalAdminPlaneProtocolControllerRemoteManifestCandidate, error) {
	var manifest schema56PostgresExternalAdminPlaneProtocolControllerRemoteManifestCandidate
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&manifest) != nil {
		return manifest, errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return manifest, errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
	}
	canonical, err := json.Marshal(manifest)
	if err != nil || !bytes.Equal(raw, canonical) ||
		manifest.Schema != schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigSchemaCandidate {
		return manifest, errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
	}
	return manifest, nil
}
