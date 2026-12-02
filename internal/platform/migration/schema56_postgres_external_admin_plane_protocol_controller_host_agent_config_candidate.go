package migration

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigSchemaCandidate = "w2cpay.schema56-host-agent-config.v1"

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentFilesCandidate struct {
	manifestFile        string
	databaseURLFile     string
	databaseCAFile      string
	hbaPolicyFile       string
	credentialDirectory string
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentManifestCandidate struct {
	Schema            string   `json:"schema"`
	ControllerUID     uint32   `json:"controller_uid"`
	PostgresUID       uint32   `json:"postgres_uid"`
	DatabaseAdminRole string   `json:"database_admin_role"`
	HBAFile           string   `json:"hba_file"`
	CredentialRoles   []string `json:"credential_roles"`
	SelectorHex       string   `json:"selector_hex"`
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate struct {
	manifest         schema56PostgresExternalAdminPlaneProtocolControllerHostAgentManifestCandidate
	selector         schema56PostgresExternalAdminPlaneSelector
	databaseConfig   *pgx.ConnConfig
	credentialSource *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFileSourceLinuxCandidate
	hbaPolicy        []byte
}

func loadSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate(
	files schema56PostgresExternalAdminPlaneProtocolControllerHostAgentFilesCandidate,
	expectedOwnerUID uint32,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate, error) {
	var config schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate
	paths := []string{files.manifestFile, files.databaseURLFile, files.databaseCAFile, files.hbaPolicyFile, files.credentialDirectory}
	seen := make(map[string]struct{}, len(paths))
	for _, path := range paths {
		if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return config, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		if _, duplicate := seen[path]; duplicate {
			return config, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		seen[path] = struct{}{}
	}
	manifestRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.manifestFile, expectedOwnerUID, 32<<10,
	)
	if err != nil {
		return config, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(manifestRaw)
	manifest, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentParseManifestCandidate(manifestRaw)
	if err != nil {
		return config, err
	}
	selectorRaw, err := hex.DecodeString(manifest.SelectorHex)
	if err != nil {
		return config, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	selector, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(selectorRaw)
	schema56PostgresExternalAdminPlaneWipeBytes(selectorRaw)
	if err != nil || selector.targetDatabaseName == "" || selector.hbaPolicyVersion == 0 {
		return config, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	hbaPolicy, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.hbaPolicyFile, expectedOwnerUID,
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAMaximumBytesCandidate,
	)
	if err != nil || len(hbaPolicy) == 0 || hbaPolicy[len(hbaPolicy)-1] != '\n' ||
		bytes.IndexByte(hbaPolicy, 0) >= 0 || sha256.Sum256(hbaPolicy) != selector.hbaPolicySHA256 {
		schema56PostgresExternalAdminPlaneWipeBytes(hbaPolicy)
		return config, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	databaseURLRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.databaseURLFile, expectedOwnerUID, 4096,
	)
	if err != nil {
		schema56PostgresExternalAdminPlaneWipeBytes(hbaPolicy)
		return config, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(databaseURLRaw)
	databaseCARaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		files.databaseCAFile, expectedOwnerUID, 256<<10,
	)
	if err != nil {
		schema56PostgresExternalAdminPlaneWipeBytes(hbaPolicy)
		return config, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(databaseCARaw)
	databaseConfig, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentParseDatabaseCandidate(
		schema56PostgresExternalAdminPlaneProtocolControllerTrimOneLineCandidate(databaseURLRaw),
		files.databaseCAFile,
		databaseCARaw,
		manifest.DatabaseAdminRole,
		selector.targetDatabaseName,
	)
	if err != nil {
		schema56PostgresExternalAdminPlaneWipeBytes(hbaPolicy)
		return config, err
	}
	source, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFileSourceLinuxCandidate(
		files.credentialDirectory, expectedOwnerUID, manifest.CredentialRoles,
	)
	if err != nil {
		schema56PostgresExternalAdminPlaneWipeBytes(hbaPolicy)
		return config, err
	}
	credentials, err := source.loadSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialsCandidate(nil)
	if err != nil {
		schema56PostgresExternalAdminPlaneWipeBytes(hbaPolicy)
		return config, err
	}
	canonical, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalCredentialsCandidate(credentials)
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWipeCredentialsCandidate(credentials)
	if err != nil {
		schema56PostgresExternalAdminPlaneWipeBytes(hbaPolicy)
		return config, err
	}
	credentialSHA256 := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSetSHA256Candidate(canonical)
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWipeCredentialsCandidate(canonical)
	if credentialSHA256 != selector.credentialSetSHA256 {
		schema56PostgresExternalAdminPlaneWipeBytes(hbaPolicy)
		return config, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	config = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate{
		manifest: manifest, selector: selector, databaseConfig: databaseConfig,
		credentialSource: source, hbaPolicy: hbaPolicy,
	}
	return config, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentParseManifestCandidate(
	raw []byte,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentManifestCandidate, error) {
	var manifest schema56PostgresExternalAdminPlaneProtocolControllerHostAgentManifestCandidate
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&manifest) != nil {
		return manifest, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return manifest, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	canonical, err := json.Marshal(manifest)
	if err != nil || !bytes.Equal(raw, canonical) ||
		manifest.Schema != schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigSchemaCandidate ||
		manifest.ControllerUID == 0 || manifest.PostgresUID == 0 || manifest.ControllerUID == manifest.PostgresUID ||
		manifest.DatabaseAdminRole == "" || len(manifest.DatabaseAdminRole) > 63 ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(manifest.DatabaseAdminRole) ||
		manifest.HBAFile == "" || !filepath.IsAbs(manifest.HBAFile) || filepath.Clean(manifest.HBAFile) != manifest.HBAFile ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(manifest.SelectorHex) ||
		len(manifest.CredentialRoles) == 0 || len(manifest.CredentialRoles) > 32 {
		return manifest, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	roles := append([]string(nil), manifest.CredentialRoles...)
	sort.Strings(roles)
	for index, role := range roles {
		if role == "" || len(role) > 63 || !schema56DatabaseConnectionFenceIdentifierPattern.MatchString(role) ||
			role == manifest.DatabaseAdminRole || role != manifest.CredentialRoles[index] ||
			(index > 0 && roles[index-1] == role) {
			return manifest, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	}
	return manifest, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentParseDatabaseCandidate(
	raw string,
	databaseCAFile string,
	databaseCARaw []byte,
	expectedAdminRole string,
	expectedDatabase string,
) (*pgx.ConnConfig, error) {
	parsedURL, err := url.Parse(raw)
	if err != nil || parsedURL.Scheme != "postgres" || parsedURL.Fragment != "" || parsedURL.User == nil ||
		parsedURL.User.Username() != expectedAdminRole || parsedURL.Hostname() == "" || parsedURL.Port() == "" ||
		strings.TrimPrefix(parsedURL.EscapedPath(), "/") != expectedDatabase {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	password, hasPassword := parsedURL.User.Password()
	if !hasPassword || len(password) < 32 || len(password) > 128 || strings.ContainsAny(password, "\x00\r\n") {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	query := parsedURL.Query()
	if len(query) != 4 || query.Get("sslmode") != "verify-full" || query.Get("sslrootcert") != databaseCAFile ||
		query.Get("connect_timeout") != "5" || query.Get("target_session_attrs") != "read-write" {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	for _, key := range []string{"sslmode", "sslrootcert", "connect_timeout", "target_session_attrs"} {
		if len(query[key]) != 1 {
			return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	}
	roots := x509.NewCertPool()
	if len(databaseCARaw) == 0 || !roots.AppendCertsFromPEM(databaseCARaw) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	// pgx must not reopen the CA path after the protected O_NOFOLLOW read above.
	// Parse the already validated URL without sslrootcert, then install only the
	// roots produced from the protected bytes.
	parseQuery := parsedURL.Query()
	parseQuery.Del("sslrootcert")
	parsedURL.RawQuery = parseQuery.Encode()
	parsed, err := pgx.ParseConfig(parsedURL.String())
	if err != nil || parsed.User != expectedAdminRole || parsed.Database != expectedDatabase || parsed.ConnectTimeout != 5*time.Second ||
		parsed.TLSConfig == nil || parsed.TLSConfig.InsecureSkipVerify {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	parsed.TLSConfig.RootCAs = roots
	parsed.TLSConfig.MinVersion = tls.VersionTLS13
	parsed.TLSConfig.MaxVersion = tls.VersionTLS13
	parsed.StatementCacheCapacity = 0
	parsed.DescriptionCacheCapacity = 0
	parsed.DefaultQueryExecMode = pgx.QueryExecModeExec
	parsed.RuntimeParams = map[string]string{
		"application_name": "w2cpay/schema56-host-agent-root-candidate",
		"search_path":      "pg_catalog",
	}
	return parsed, nil
}

func (config *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate) closeCandidate() {
	if config == nil {
		return
	}
	schema56PostgresExternalAdminPlaneWipeBytes(config.hbaPolicy)
	config.hbaPolicy = nil
	if config.databaseConfig != nil {
		config.databaseConfig.Password = ""
	}
	config.databaseConfig = nil
	config.credentialSource = nil
}
