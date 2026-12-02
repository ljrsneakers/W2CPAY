package migration

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane controller process config candidate refused",
)

const (
	schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigSchemaCandidate = "w2cpay.schema56-controller-process-config.v1"
	schema56PostgresExternalAdminPlaneProtocolControllerDatabaseLoginCandidate       = "w2cpay_schema56_controller_runtime_login"
	schema56PostgresExternalAdminPlaneProtocolControllerDatabaseApplicationCandidate = "w2cpay/schema56-controller-runtime-candidate"
)

type schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesCandidate struct {
	manifestFile                string
	databaseURLFile             string
	databaseCAFile              string
	serverCertificateFile       string
	serverPrivateKeyFile        string
	clientCAFile                string
	clientLeafSPKISHA256File    string
	externalAuthoritySHA256File string
}

type schema56PostgresExternalAdminPlaneProtocolControllerProcessManifestCandidate struct {
	Schema        string `json:"schema"`
	ListenAddress string `json:"listen_address"`
	Authority     string `json:"authority"`
	ServerName    string `json:"server_name"`
}

type schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate struct {
	listenAddress  string
	databaseConfig *pgx.ConnConfig
	runtimeConfig  schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate
}

func loadSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate(
	files schema56PostgresExternalAdminPlaneProtocolControllerProcessFilesCandidate,
	expectedUID uint32,
) (schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate, error) {
	if expectedUID == 0 {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	paths := []string{
		files.manifestFile,
		files.databaseURLFile,
		files.databaseCAFile,
		files.serverCertificateFile,
		files.serverPrivateKeyFile,
		files.clientCAFile,
		files.clientLeafSPKISHA256File,
		files.externalAuthoritySHA256File,
	}
	seen := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
		}
		if _, duplicate := seen[path]; duplicate {
			return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
		}
		seen[path] = struct{}{}
	}
	manifestRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.manifestFile, expectedUID, 4096,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(manifestRaw)
	manifest, err := schema56PostgresExternalAdminPlaneProtocolControllerParseManifestCandidate(manifestRaw)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{}, err
	}
	databaseURLRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.databaseURLFile, expectedUID, 4096,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(databaseURLRaw)
	databaseCARaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.databaseCAFile, expectedUID, 256<<10,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(databaseCARaw)
	certificateRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.serverCertificateFile, expectedUID, 256<<10,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(certificateRaw)
	privateKeyRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.serverPrivateKeyFile, expectedUID, 64<<10,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(privateKeyRaw)
	clientCARaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.clientCAFile, expectedUID, 256<<10,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(clientCARaw)
	clientPinRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.clientLeafSPKISHA256File, expectedUID, 66,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(clientPinRaw)
	authorityRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.externalAuthoritySHA256File, expectedUID, 66,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{}, err
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(authorityRaw)

	if !schema56PostgresExternalAdminPlaneProtocolControllerValidListenCandidate(
		manifest.ListenAddress, manifest.Authority, manifest.ServerName,
	) {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	databaseRoots := x509.NewCertPool()
	if !databaseRoots.AppendCertsFromPEM(databaseCARaw) || len(databaseRoots.Subjects()) == 0 {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	clientRoots := x509.NewCertPool()
	if !clientRoots.AppendCertsFromPEM(clientCARaw) || len(clientRoots.Subjects()) == 0 {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	serverCertificate, err := tls.X509KeyPair(certificateRaw, privateKeyRaw)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	clientPin, err := schema56PostgresExternalAdminPlaneParseRuntimeDigest(clientPinRaw)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	authority, err := schema56PostgresExternalAdminPlaneParseRuntimeDigest(authorityRaw)
	if err != nil || authority == clientPin {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	runtimeConfig := schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate{
		authority:               manifest.Authority,
		serverName:              manifest.ServerName,
		externalAuthoritySHA256: authority,
		clientLeafSPKISHA256:    clientPin,
		serverCertificate:       serverCertificate,
		clientRoots:             clientRoots,
		mutationTimeout:         30 * time.Second,
		resolveTimeout:          5 * time.Second,
		readHeaderTimeout:       5 * time.Second,
		readTimeout:             10 * time.Second,
		writeTimeout:            45 * time.Second,
		idleTimeout:             15 * time.Second,
		maximumHeaderBytes:      16 << 10,
	}
	if !schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigValidCandidate(runtimeConfig) {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	databaseConfig, err := schema56PostgresExternalAdminPlaneProtocolControllerParseDatabaseCandidate(
		schema56PostgresExternalAdminPlaneProtocolControllerTrimOneLineCandidate(databaseURLRaw),
		files.databaseCAFile,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{}, err
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{
		listenAddress:  manifest.ListenAddress,
		databaseConfig: databaseConfig,
		runtimeConfig:  runtimeConfig,
	}, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerParseManifestCandidate(
	raw []byte,
) (schema56PostgresExternalAdminPlaneProtocolControllerProcessManifestCandidate, error) {
	var manifest schema56PostgresExternalAdminPlaneProtocolControllerProcessManifestCandidate
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&manifest) != nil {
		return manifest, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return manifest, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	canonical, err := json.Marshal(manifest)
	if err != nil || !bytes.Equal(raw, canonical) ||
		manifest.Schema != schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigSchemaCandidate {
		return manifest, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	return manifest, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerValidListenCandidate(
	listenAddress string,
	authority string,
	serverName string,
) bool {
	host, port, err := net.SplitHostPort(listenAddress)
	if err != nil || host == "" || port == "" {
		return false
	}
	ip := net.ParseIP(host)
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil || portNumber == 0 || ip == nil || ip.IsUnspecified() || ip.IsMulticast() ||
		net.JoinHostPort(ip.String(), port) != listenAddress ||
		!schema56PostgresExternalAdminPlaneProtocolHTTPValidServerName(serverName) ||
		!schema56PostgresExternalAdminPlaneProtocolHTTPValidAuthority(authority, serverName) {
		return false
	}
	_, authorityPort, err := net.SplitHostPort(authority)
	return err == nil && authorityPort == port
}

func schema56PostgresExternalAdminPlaneProtocolControllerParseDatabaseCandidate(
	raw string,
	databaseCAFile string,
) (*pgx.ConnConfig, error) {
	parsedURL, err := url.Parse(raw)
	if err != nil || parsedURL.Scheme != "postgres" || parsedURL.Fragment != "" ||
		parsedURL.User == nil || parsedURL.User.Username() != schema56PostgresExternalAdminPlaneProtocolControllerDatabaseLoginCandidate ||
		parsedURL.Hostname() == "" || parsedURL.Port() == "" || strings.TrimPrefix(parsedURL.EscapedPath(), "/") == "" {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	password, hasPassword := parsedURL.User.Password()
	if !hasPassword || len(password) < 32 || len(password) > 128 || strings.ContainsAny(password, "\x00\r\n") {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	query := parsedURL.Query()
	if len(query) != 4 || query.Get("sslmode") != "verify-full" ||
		query.Get("sslrootcert") != databaseCAFile || query.Get("connect_timeout") != "5" ||
		query.Get("target_session_attrs") != "read-write" {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	for _, key := range []string{"sslmode", "sslrootcert", "connect_timeout", "target_session_attrs"} {
		if len(query[key]) != 1 {
			return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
		}
	}
	parsed, err := pgx.ParseConfig(raw)
	if err != nil || parsed.User != schema56PostgresExternalAdminPlaneProtocolControllerDatabaseLoginCandidate ||
		parsed.ConnectTimeout != 5*time.Second {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	parsed.RuntimeParams = map[string]string{
		"application_name": schema56PostgresExternalAdminPlaneProtocolControllerDatabaseApplicationCandidate,
		"search_path":      "pg_catalog",
	}
	if parsed.TLSConfig == nil || parsed.TLSConfig.InsecureSkipVerify || parsed.TLSConfig.RootCAs == nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate
	}
	parsed.TLSConfig.MinVersion = tls.VersionTLS13
	parsed.TLSConfig.MaxVersion = tls.VersionTLS13
	parsed.StatementCacheCapacity = 0
	parsed.DescriptionCacheCapacity = 0
	parsed.DefaultQueryExecMode = pgx.QueryExecModeExec
	return parsed, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerTrimOneLineCandidate(raw []byte) string {
	trimmed := raw
	if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\n' {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if len(trimmed) > 0 && trimmed[len(trimmed)-1] == '\r' {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if len(trimmed) == 0 || bytes.IndexByte(trimmed, 0) >= 0 || bytes.ContainsAny(trimmed, "\r\n") {
		return ""
	}
	return string(trimmed)
}
