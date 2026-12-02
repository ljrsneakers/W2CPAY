package migration

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
)

var errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane migration runtime candidate refused",
)

const (
	schema56PostgresExternalAdminPlaneMigrationManifestSchemaCandidate = "w2cpay.schema56-migration-runtime.v1"

	schema56PostgresExternalAdminPlaneMigrationManifestFileEnvironmentCandidate = "W2CPAY_SCHEMA56_MIGRATION_MANIFEST_FILE"
	schema56PostgresExternalAdminPlaneMigrationManifestSecretPathCandidate      = "/run/secrets/schema56_migration_manifest"
)

type schema56PostgresExternalAdminPlaneMigrationManifestCandidate struct {
	Schema      string `json:"schema"`
	SelectorHex string `json:"selector_hex"`
}

type schema56PostgresExternalAdminPlaneMigrationRuntimeInputsCandidate struct {
	selector      schema56PostgresExternalAdminPlaneSelector
	runtimeFiles  schema56PostgresExternalAdminPlaneRuntimeFilesCandidate
	runtimeConfig schema56PostgresExternalAdminPlaneRuntimeConfigCandidate
	remoteConfig  schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate
}

// schema56PostgresExternalAdminPlaneMigrationRuntimeCandidate owns the
// migration-side authenticated controller client and the independent
// authorization-database consumer. It does not own a migration Runner or
// register a target descriptor.
type schema56PostgresExternalAdminPlaneMigrationRuntimeCandidate struct {
	selector  schema56PostgresExternalAdminPlaneSelector
	root      *schema56PostgresExternalAdminPlaneRuntimeRootCandidate
	authority *schema56PostgresExternalAdminPlaneProtocolRootCandidate
	client    *schema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate

	mu     sync.Mutex
	closed bool
}

func schema56PostgresExternalAdminPlaneMigrationManifestFileFromEnvironmentCandidate(
	environment []string,
) (string, error) {
	value := ""
	commandDatabaseURLSeen := false
	commandApprovalSeen := false
	for _, assignment := range environment {
		name, candidate, ok := strings.Cut(assignment, "=")
		if !ok || name == "" || strings.HasPrefix(name, "PG") {
			return "", errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
		}
		if name == schema56PostgresExternalAdminPlaneMigrationManifestFileEnvironmentCandidate {
			if value != "" || candidate != schema56PostgresExternalAdminPlaneMigrationManifestSecretPathCandidate {
				return "", errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
			}
			value = candidate
			continue
		}
		if name == schema56PostgresAdminPlaneMigrationCommandDatabaseURLFileEnvironmentCandidate {
			if commandDatabaseURLSeen ||
				candidate != schema56PostgresAdminPlaneMigrationCommandDatabaseURLSecretPathCandidate {
				return "", errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
			}
			commandDatabaseURLSeen = true
			continue
		}
		if name == schema56PostgresAdminPlaneMigrationCommandApprovalFileEnvironmentCandidate {
			if commandApprovalSeen ||
				candidate != schema56PostgresAdminPlaneMigrationCommandApprovalSecretPathCandidate {
				return "", errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
			}
			commandApprovalSeen = true
			continue
		}
		if strings.HasPrefix(name, "W2CPAY_SCHEMA56_MIGRATION_") {
			return "", errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
		}
	}
	if value != schema56PostgresExternalAdminPlaneMigrationManifestSecretPathCandidate {
		return "", errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	return value, nil
}

func loadSchema56PostgresExternalAdminPlaneMigrationRuntimeInputsCandidate(
	environment []string,
	targetDatabaseDSN string,
	expectedUID uint32,
) (schema56PostgresExternalAdminPlaneMigrationRuntimeInputsCandidate, error) {
	var inputs schema56PostgresExternalAdminPlaneMigrationRuntimeInputsCandidate
	if expectedUID == 0 || strings.TrimSpace(targetDatabaseDSN) == "" {
		return inputs, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	manifestFile, err := schema56PostgresExternalAdminPlaneMigrationManifestFileFromEnvironmentCandidate(environment)
	if err != nil {
		return inputs, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	runtimeFiles, err := schema56PostgresExternalAdminPlaneRuntimeFilesFromEnvironmentCandidate(environment)
	if err != nil {
		return inputs, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	remoteFiles, err := schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesFromEnvironmentCandidate(environment)
	if err != nil {
		return inputs, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	return loadSchema56PostgresExternalAdminPlaneMigrationRuntimeInputsFromFilesCandidate(
		manifestFile, runtimeFiles, remoteFiles, targetDatabaseDSN, expectedUID,
	)
}

func loadSchema56PostgresExternalAdminPlaneMigrationRuntimeInputsFromFilesCandidate(
	manifestFile string,
	runtimeFiles schema56PostgresExternalAdminPlaneRuntimeFilesCandidate,
	remoteFiles schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesCandidate,
	targetDatabaseDSN string,
	expectedUID uint32,
) (schema56PostgresExternalAdminPlaneMigrationRuntimeInputsCandidate, error) {
	var inputs schema56PostgresExternalAdminPlaneMigrationRuntimeInputsCandidate
	if expectedUID == 0 || strings.TrimSpace(targetDatabaseDSN) == "" {
		return inputs, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	runtimeConfig, err := loadSchema56PostgresExternalAdminPlaneRuntimeConfigCandidate(
		runtimeFiles, targetDatabaseDSN,
	)
	if err != nil {
		return inputs, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	remoteConfig, err := loadSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate(
		remoteFiles, expectedUID, runtimeConfig.externalAuthority,
	)
	if err != nil {
		return inputs, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	manifestRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		manifestFile, expectedUID, 32<<10,
	)
	if err != nil {
		return inputs, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(manifestRaw)
	manifest, err := schema56PostgresExternalAdminPlaneParseMigrationManifestCandidate(manifestRaw)
	if err != nil {
		return inputs, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	selectorRaw, err := hex.DecodeString(manifest.SelectorHex)
	if err != nil {
		return inputs, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	selector, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(selectorRaw)
	schema56PostgresExternalAdminPlaneWipeBytes(selectorRaw)
	if err != nil {
		return inputs, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	targetIdentity, err := schema56PostgresExternalAdminPlaneParseRuntimeURL(targetDatabaseDSN, false)
	if err != nil || targetIdentity.database != selector.targetDatabaseName {
		return inputs, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	return schema56PostgresExternalAdminPlaneMigrationRuntimeInputsCandidate{
		selector: selector, runtimeFiles: runtimeFiles, runtimeConfig: runtimeConfig,
		remoteConfig: remoteConfig,
	}, nil
}

func schema56PostgresExternalAdminPlaneParseMigrationManifestCandidate(
	raw []byte,
) (schema56PostgresExternalAdminPlaneMigrationManifestCandidate, error) {
	var manifest schema56PostgresExternalAdminPlaneMigrationManifestCandidate
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&manifest) != nil {
		return manifest, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return manifest, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	canonical, err := json.Marshal(manifest)
	if err != nil || !bytes.Equal(raw, canonical) ||
		manifest.Schema != schema56PostgresExternalAdminPlaneMigrationManifestSchemaCandidate ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(manifest.SelectorHex) {
		return manifest, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	return manifest, nil
}

func newSchema56PostgresExternalAdminPlaneMigrationRuntimeFromInputsCandidate(
	ctx context.Context,
	targetDatabaseDSN string,
	inputs schema56PostgresExternalAdminPlaneMigrationRuntimeInputsCandidate,
) (*schema56PostgresExternalAdminPlaneMigrationRuntimeCandidate, error) {
	if ctx == nil || ctx.Err() != nil || strings.TrimSpace(targetDatabaseDSN) == "" ||
		schema56PostgresExternalAdminPlaneValidateSelector(inputs.selector) != nil ||
		inputs.runtimeConfig.externalAuthority == ([32]byte{}) ||
		inputs.remoteConfig.clientConfig.externalAuthoritySHA256 != inputs.runtimeConfig.externalAuthority {
		return nil, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	client, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(
		inputs.remoteConfig.clientConfig,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	closeClient := true
	defer func() {
		if closeClient {
			schema56PostgresExternalAdminPlaneProtocolControllerCloseRemoteClientCandidate(client)
		}
	}()
	transport, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate(
		client, inputs.remoteConfig.resolveTimeout, inputs.remoteConfig.resolveAttempts,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	authority, err := newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(transport)
	if err != nil || authority.externalAuthorityIdentitySHA256() != inputs.runtimeConfig.externalAuthority {
		return nil, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	root, err := newSchema56PostgresExternalAdminPlaneRuntimeRootCandidate(
		ctx, inputs.runtimeFiles, targetDatabaseDSN, authority,
	)
	if err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	closeClient = false
	return &schema56PostgresExternalAdminPlaneMigrationRuntimeCandidate{
		selector: inputs.selector, root: root, authority: authority, client: client,
	}, nil
}

func (runtime *schema56PostgresExternalAdminPlaneMigrationRuntimeCandidate) Close() error {
	if runtime == nil {
		return errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	runtime.mu.Lock()
	defer runtime.mu.Unlock()
	if runtime.closed {
		return nil
	}
	if runtime.root == nil || runtime.authority == nil || runtime.client == nil {
		return errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	rootErr := runtime.root.Close()
	closeContext, cancel := context.WithTimeout(
		context.Background(), schema56PostgresExternalAdminPlaneProtocolReleaseTimeout,
	)
	defer cancel()
	clientErr := runtime.client.close(closeContext)
	if rootErr != nil || clientErr != nil {
		return errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
	}
	runtime.closed = true
	return nil
}
