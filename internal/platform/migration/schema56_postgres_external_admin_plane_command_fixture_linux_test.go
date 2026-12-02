//go:build linux

package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	schema56HostAgentCommandFixtureOptIn           = "I_UNDERSTAND_THIS_WRITES_ONE_DISPOSABLE_SCHEMA56_HOST_AGENT_COMMAND_FIXTURE"
	schema56MigrationControlSessionLiveServerOptIn = "I_UNDERSTAND_THIS_SERVES_ONE_DISPOSABLE_LIVE_FIVE_SESSION_ATTESTATION"
	schema56RootControlSessionLiveClientOptIn      = "I_UNDERSTAND_THIS_REQUESTS_ONE_DISPOSABLE_LIVE_FIVE_SESSION_ATTESTATION"
	schema56MigrationControlSessionLiveSelector    = "/run/w2cpay/schema56-live-control-session-selector"
	schema56MigrationControlSessionLiveReady       = "/run/w2cpay/schema56-live-control-session-ready"
	schema56MigrationControlSessionLiveClientOK    = "/run/w2cpay/schema56-live-control-session-client-ok"
	schema56MigrationControlSessionLivePrepared    = "/run/w2cpay/schema56-live-host-agent-prepared"
	schema56MigrationControlSessionLiveEffectsOK   = "/run/w2cpay/schema56-live-host-agent-effects-ok"
	schema56MigrationControlSessionLivePhaseOneOK  = "/run/w2cpay/schema56-live-host-agent-phase-one-ok"
	schema56MigrationControlSessionSourceReady     = "/run/w2cpay/schema56-process-death-source-ready"
	schema56LiveHostAgentEffectsOptIn              = "I_UNDERSTAND_THIS_RUNS_DISPOSABLE_ROOT_HOST_AGENT_CREDENTIAL_HBA_PASSWORD_NULL_EFFECTS"
	schema56LiveHostAgentRemoteEffectsOptIn        = "I_UNDERSTAND_THIS_RUNS_THE_LIVE_EFFECTS_THROUGH_ACTUAL_CONTROLLER_COORDINATOR_RELEASE_CHANGE"
	schema56LiveHostAgentDeferredCompletionOptIn   = "I_UNDERSTAND_THIS_HOLDS_THE_LIVE_FIVE_SESSION_SCOPE_FOR_REMOTE_RELEASE_CHANGE"
)

func schema56LiveHostAgentCredentialsCandidate() []schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate {
	return []schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialCandidate{
		{role: "w2cpay_s56_live_host_a", password: []byte("live-host-a-rotated-password-0123456789abcdef")},
		{role: "w2cpay_s56_live_host_b", password: []byte("live-host-b-rotated-password-0123456789abcdef")},
	}
}

func schema56LiveRoleACLRoleNamesCandidate() []string {
	roles := []string{
		schema56PostgresExpectedMigrationRole,
		"w2cpay_state_owner",
		"w2cpay_table_owner",
	}
	for _, capability := range schema56WriterCapabilitiesInventory() {
		roles = append(roles, capability.Role)
	}
	roles = append(roles, schema56FixedWriterLoginInventory()...)
	for _, credential := range schema56LiveHostAgentCredentialsCandidate() {
		roles = append(roles, credential.role)
	}
	return roles
}

func schema56LiveRoleACLReceiptCandidate(
	t *testing.T,
	selector schema56PostgresExternalAdminPlaneSelector,
	bindings []schema56PostgresRoleACLFenceRoleBinding,
) (schema56PostgresRoleACLFenceReceipt, error) {
	t.Helper()
	byName := make(map[string]schema56PostgresRoleACLFenceRoleBinding, len(bindings))
	for _, binding := range bindings {
		if binding.Name == "" || binding.OID == 0 {
			return schema56PostgresRoleACLFenceReceipt{}, fmt.Errorf("invalid live role/ACL binding")
		}
		if _, exists := byName[binding.Name]; exists {
			return schema56PostgresRoleACLFenceReceipt{}, fmt.Errorf("duplicate live role/ACL binding %s", binding.Name)
		}
		byName[binding.Name] = binding
	}
	require := func(name string) (schema56PostgresRoleACLFenceRoleBinding, error) {
		binding, exists := byName[name]
		if !exists {
			return schema56PostgresRoleACLFenceRoleBinding{}, fmt.Errorf("missing live role/ACL binding %s", name)
		}
		return binding, nil
	}
	migrationOwner, err := require(schema56PostgresExpectedMigrationRole)
	if err != nil {
		return schema56PostgresRoleACLFenceReceipt{}, err
	}
	isolatedOwners := make([]schema56PostgresRoleACLFenceRoleBinding, 0, 2)
	for _, name := range []string{"w2cpay_state_owner", "w2cpay_table_owner"} {
		binding, bindErr := require(name)
		if bindErr != nil {
			return schema56PostgresRoleACLFenceReceipt{}, bindErr
		}
		isolatedOwners = append(isolatedOwners, binding)
	}
	writerCapabilities := make([]schema56PostgresRoleACLFenceRoleBinding, 0, len(schema56WriterCapabilitiesInventory()))
	for _, capability := range schema56WriterCapabilitiesInventory() {
		binding, bindErr := require(capability.Role)
		if bindErr != nil {
			return schema56PostgresRoleACLFenceReceipt{}, bindErr
		}
		writerCapabilities = append(writerCapabilities, binding)
	}
	writerLogins := make([]schema56PostgresRoleACLFenceRoleBinding, 0, len(schema56FixedWriterLoginInventory()))
	for _, name := range schema56FixedWriterLoginInventory() {
		binding, bindErr := require(name)
		if bindErr != nil {
			return schema56PostgresRoleACLFenceReceipt{}, bindErr
		}
		writerLogins = append(writerLogins, binding)
	}
	directGrantees := make([]schema56PostgresRoleACLFenceRoleBinding, 0, len(schema56LiveHostAgentCredentialsCandidate()))
	for _, credential := range schema56LiveHostAgentCredentialsCandidate() {
		binding, bindErr := require(credential.role)
		if bindErr != nil {
			return schema56PostgresRoleACLFenceReceipt{}, bindErr
		}
		directGrantees = append(directGrantees, binding)
	}
	identity := func(slot postgresControlSessionName, pid int32, oid uint32, name string) postgresControlSessionIdentity {
		result := validPostgresControlSessionIdentity(slot, pid, oid, name)
		result.ClusterSystemIdentifier = selector.clusterSystemID
		return result
	}
	connectionInput := schema56DatabaseConnectionFenceInput{
		TargetDatabaseName:      selector.targetDatabaseName,
		TargetDatabaseOID:       selector.targetDatabaseOID,
		TargetDatabaseOwner:     schema56PostgresExpectedMigrationRole,
		ClusterSystemIdentifier: selector.clusterSystemID,
		PreflightControlA: identity(
			postgresControlSessionPreflightControlA, 19003,
			selector.targetDatabaseOID, selector.targetDatabaseName,
		),
		PreflightControlB: identity(
			postgresControlSessionPreflightControlB, 19004,
			selector.targetDatabaseOID, selector.targetDatabaseName,
		),
		ClusterControlIdentity: identity(postgresControlSessionClusterControl, 19005, 5, "postgres"),
	}
	input := schema56PostgresRoleACLFenceInput{
		ConnectionFenceReceipt: schema56DatabaseConnectionFenceValidReceiptForTest(
			connectionInput, schema56DatabaseConnectionFenceExecutionReportedSuccess,
		),
		ClusterBackendDrainSHA256: sha256.Sum256([]byte("w2cpay/schema56/live-role-acl/test-built-cluster-drain/v1")),
		TargetDatabaseOID:         selector.targetDatabaseOID,
		TargetDatabaseName:        selector.targetDatabaseName,
		TargetDatabaseOwner:       schema56PostgresExpectedMigrationRole,
		ClusterSystemIdentifier:   selector.clusterSystemID,
		PreflightControlA:         connectionInput.PreflightControlA,
		PreflightControlB:         connectionInput.PreflightControlB,
		OuterOperationLock: identity(
			postgresControlSessionOuterOperationLock, 19001,
			selector.targetDatabaseOID, selector.targetDatabaseName,
		),
		MigrationDriver: identity(
			postgresControlSessionMigrationDriver, 19002,
			selector.targetDatabaseOID, selector.targetDatabaseName,
		),
		ClusterControl:       connectionInput.ClusterControlIdentity,
		MigrationOwner:       migrationOwner,
		IsolatedObjectOwners: isolatedOwners,
		WriterCapabilities:   writerCapabilities,
		WriterLogins:         writerLogins,
		DirectACLGrantees:    directGrantees,
		ClassifierManifestSHA256: sha256.Sum256(
			[]byte("w2cpay/schema56/live-role-acl/test-built-classifier-manifest/v1"),
		),
		ClassifierReceiptSHA256: sha256.Sum256(
			[]byte("w2cpay/schema56/live-role-acl/test-built-classifier-receipt/v1"),
		),
		ExpectedStoppedAuthorizationGraphRows: uint64(len(bindings)),
		ExpectedStoppedAuthorizationGraphSHA256: sha256.Sum256(
			[]byte("w2cpay/schema56/live-role-acl/test-built-stopped-authorization-graph/v1"),
		),
	}
	canonical, err := schema56PostgresRoleACLFenceCanonicalizeInput(input)
	if err != nil {
		return schema56PostgresRoleACLFenceReceipt{}, err
	}
	receipt, err := schema56PostgresRoleACLFenceApply(
		context.Background(), canonical,
		schema56PostgresRoleACLFenceValidExecutor(canonical, nil),
		schema56PostgresRoleACLFenceValidResolver(t, canonical, canonical.PreflightControlA, nil),
		schema56PostgresRoleACLFenceValidResolver(t, canonical, canonical.PreflightControlB, nil),
	)
	if err != nil || schema56PostgresRoleACLFenceValidateReceipt(receipt) != nil {
		return schema56PostgresRoleACLFenceReceipt{}, fmt.Errorf("validated live role/ACL receipt refused: %w", err)
	}
	return receipt, nil
}

func schema56LiveHostAgentClosedHBAPolicyCandidate() []byte {
	return []byte("local all all trust\n" +
		"host all postgres all scram-sha-256\n" +
		"host schema56_controller_journal w2cpay_schema56_controller_runtime_login all scram-sha-256\n" +
		"hostssl w2cpay_fence w2cpay_owner all scram-sha-256\n" +
		"host all all all reject\n")
}

type schema56LiveHostAgentEffectsProtocolTransportCandidate struct {
	identity [sha256.Size]byte
	selector schema56PostgresExternalAdminPlaneSelector
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence
	actuator *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate
	session  *schema56LiveHostAgentEffectsProtocolChangeSessionCandidate
}

func (transport *schema56LiveHostAgentEffectsProtocolTransportCandidate) externalAuthorityIdentitySHA256() [sha256.Size]byte {
	if transport == nil {
		return [sha256.Size]byte{}
	}
	return transport.identity
}

func (transport *schema56LiveHostAgentEffectsProtocolTransportCandidate) acquireChangeLease(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
) (context.Context, schema56PostgresExternalAdminPlaneProtocolChangeSessionCandidate, error) {
	if transport == nil || ctx == nil || ctx.Err() != nil || selector != transport.selector ||
		transport.session != nil || transport.evidence.lifetime == nil ||
		!transport.evidence.lifetime.isOpen() {
		return nil, nil, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	leaseContext, cancel := context.WithCancel(ctx)
	transport.session = &schema56LiveHostAgentEffectsProtocolChangeSessionCandidate{
		transport: transport,
		cancel:    cancel,
	}
	return leaseContext, transport.session, nil
}

func (*schema56LiveHostAgentEffectsProtocolTransportCandidate) acquireCrashRecoveryOwner(
	context.Context,
	schema56PostgresExternalAdminPlaneSelector,
	[sha256.Size]byte,
) (context.Context, schema56PostgresExternalAdminPlaneProtocolCrashSessionCandidate, error) {
	return nil, nil, errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
}

type schema56LiveHostAgentEffectsProtocolChangeSessionCandidate struct {
	transport      *schema56LiveHostAgentEffectsProtocolTransportCandidate
	cancel         context.CancelFunc
	normalReleases uint32
	failStops      uint32
}

func (session *schema56LiveHostAgentEffectsProtocolChangeSessionCandidate) leaseEvidence() (
	schema56PostgresExternalAdminPlaneLeaseEvidence,
	error,
) {
	if session == nil || session.transport == nil {
		return schema56PostgresExternalAdminPlaneLeaseEvidence{},
			errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	return session.transport.evidence, nil
}

func (session *schema56LiveHostAgentEffectsProtocolChangeSessionCandidate) fenceCredentials(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	return session.transport.actuator.fenceExactCredentialSet(ctx, selector, evidence)
}

func (session *schema56LiveHostAgentEffectsProtocolChangeSessionCandidate) closeHostAdmission(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	return session.transport.actuator.closeExactHostAdmission(ctx, selector, evidence, credential)
}

func (session *schema56LiveHostAgentEffectsProtocolChangeSessionCandidate) attestRolePasswordsNullCandidate(
	ctx context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	return session.transport.actuator.attestRolePasswordsNullCandidate(ctx, evidence, request)
}

func (session *schema56LiveHostAgentEffectsProtocolChangeSessionCandidate) releaseMaintainingClosedAdmission(
	ctx context.Context,
) error {
	if session == nil || session.transport == nil || session.transport.actuator == nil ||
		ctx == nil || ctx.Err() != nil || session.normalReleases != 0 || session.failStops != 0 {
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	if err := session.transport.actuator.closePinnedAdminSessionForLeaseCandidate(
		ctx, session.transport.selector, session.transport.evidence,
	); err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	session.normalReleases++
	session.transport.evidence.lifetime.close()
	session.cancel()
	return nil
}

func (session *schema56LiveHostAgentEffectsProtocolChangeSessionCandidate) failStop(ctx context.Context) error {
	if session == nil || session.transport == nil || session.transport.actuator == nil ||
		ctx == nil || ctx.Err() != nil || session.normalReleases != 0 || session.failStops != 0 {
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	if err := session.transport.actuator.closePinnedAdminSessionForLeaseCandidate(
		ctx, session.transport.selector, session.transport.evidence,
	); err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolRootCandidate
	}
	session.failStops++
	session.transport.evidence.lifetime.close()
	session.cancel()
	return nil
}

func TestSchema56LiveHostAgentEffectsProtocolSessionClosesPinnedAdminCandidate(t *testing.T) {
	for _, testCase := range []struct {
		name   string
		finish func(*schema56LiveHostAgentEffectsProtocolChangeSessionCandidate, context.Context) error
	}{
		{
			name: "normal-release",
			finish: func(session *schema56LiveHostAgentEffectsProtocolChangeSessionCandidate, ctx context.Context) error {
				return session.releaseMaintainingClosedAdmission(ctx)
			},
		},
		{
			name: "fail-stop",
			finish: func(session *schema56LiveHostAgentEffectsProtocolChangeSessionCandidate, ctx context.Context) error {
				return session.failStop(ctx)
			},
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			selector := schema56PostgresExternalAdminPlaneValidSelector(t)
			evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
			evidence.lifetime = schema56PostgresExternalAdminPlaneNewLeaseLifetime()
			backend := &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorFake{}
			server, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServerCandidate(backend)
			if err != nil {
				t.Fatal(err)
			}
			serverResult := make(chan error, 1)
			actuator, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate(
				func(ctx context.Context) (net.Conn, error) {
					client, service := net.Pipe()
					go func() { serverResult <- server.serveConnectionCandidate(ctx, service) }()
					return client, nil
				},
			)
			if err != nil {
				t.Fatal(err)
			}
			leaseContext, cancel := context.WithCancel(context.Background())
			session := &schema56LiveHostAgentEffectsProtocolChangeSessionCandidate{
				transport: &schema56LiveHostAgentEffectsProtocolTransportCandidate{
					selector: selector, evidence: evidence, actuator: actuator,
				},
				cancel: cancel,
			}
			if err := testCase.finish(session, leaseContext); err != nil {
				t.Fatal(err)
			}
			if err := <-serverResult; err != nil {
				t.Fatal(err)
			}
			backend.mu.Lock()
			trace := append([]string(nil), backend.trace...)
			backend.mu.Unlock()
			if len(trace) != 1 || trace[0] != "close-pinned-admin" ||
				leaseContext.Err() == nil || evidence.lifetime.isOpen() {
				t.Fatalf("finish trace/context/lifetime = %#v/%v/%v", trace, leaseContext.Err(), evidence.lifetime.isOpen())
			}
		})
	}
}

func TestSchema56WriteHostAgentCommandFixture(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_WRITE_HOST_AGENT_COMMAND_FIXTURE") != schema56HostAgentCommandFixtureOptIn {
		t.Skip("disposable host-agent command fixture opt-in absent")
	}
	if os.Geteuid() != 0 {
		t.Fatal("host-agent command fixture writer must be root")
	}
	const (
		directory      = "/run/host-agent-secrets"
		databaseCAPath = "/controller-db-tls/server.crt"
	)
	postgresHost := os.Getenv("W2CPAY_SCHEMA56_FIXTURE_POSTGRES_HOST")
	postgresPassword := os.Getenv("W2CPAY_SCHEMA56_FIXTURE_POSTGRES_PASSWORD")
	if postgresHost == "" || len(postgresPassword) < 32 {
		t.Fatal("host-agent command fixture PostgreSQL input refused")
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	credentialDirectory := filepath.Join(directory, "schema56_host_agent_credentials")
	if err := os.Mkdir(credentialDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(credentialDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(credentialDirectory, 0, 0); err != nil {
		t.Fatal(err)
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
	selector.credentialSetSHA256 = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSetSHA256Candidate(canonical)
	hbaPolicy := []byte("local all postgres peer\nhostssl all all 10.0.0.0/8 scram-sha-256\n")
	selector.hbaPolicySHA256 = sha256.Sum256(hbaPolicy)
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		t.Fatal(err)
	}
	manifest := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentManifestCandidate{
		Schema:            schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigSchemaCandidate,
		ControllerUID:     65532,
		PostgresUID:       70,
		DatabaseAdminRole: "postgres",
		HBAFile:           "/var/lib/postgresql/data/pg_hba.conf",
		CredentialRoles:   []string{credentials[0].role, credentials[1].role},
		SelectorHex:       hex.EncodeToString(selectorRaw),
	}
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	databaseCARaw, err := os.ReadFile(databaseCAPath)
	if err != nil {
		t.Fatal(err)
	}
	databaseURL := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword("postgres", postgresPassword),
		Host:   net.JoinHostPort(postgresHost, "5432"),
		Path:   "/" + selector.targetDatabaseName,
	}
	query := databaseURL.Query()
	query.Set("sslmode", "verify-full")
	query.Set("sslrootcert", "/run/secrets/schema56_host_agent_database_ca.pem")
	query.Set("connect_timeout", "5")
	query.Set("target_session_attrs", "read-write")
	databaseURL.RawQuery = query.Encode()
	for path, raw := range map[string][]byte{
		filepath.Join(directory, "schema56_host_agent_manifest.json"):   manifestRaw,
		filepath.Join(directory, "schema56_host_agent_database_url"):    []byte(databaseURL.String()),
		filepath.Join(directory, "schema56_host_agent_database_ca.pem"): databaseCARaw,
		filepath.Join(directory, "schema56_host_agent_closed_hba.conf"): hbaPolicy,
	} {
		writeSchema56HostAgentCommandFixtureFile(t, path, raw)
	}
	for _, credential := range credentials {
		writeSchema56HostAgentCommandFixtureFile(
			t, filepath.Join(credentialDirectory, credential.role+".password"), credential.password,
		)
	}
	writeSchema56HostAgentCommandFixtureFile(t, filepath.Join(directory, ".ready"), []byte("ready"))
	fmt.Println("SCHEMA56_HOST_AGENT_COMMAND_SECRETS_READY|1")
}

func TestSchema56PrepareLiveHostAgentEffectsFixture(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_LIVE_HOST_AGENT_EFFECTS") != schema56LiveHostAgentEffectsOptIn {
		t.Skip("disposable live host-agent effects fixture opt-in absent")
	}
	if os.Geteuid() != 0 {
		t.Fatal("live host-agent effects fixture writer must be root")
	}
	const (
		directory      = "/run/host-agent-secrets"
		databaseCAPath = "/controller-db-tls/server.crt"
	)
	postgresHost := os.Getenv("W2CPAY_SCHEMA56_FIXTURE_POSTGRES_HOST")
	postgresPassword := os.Getenv("W2CPAY_SCHEMA56_FIXTURE_POSTGRES_PASSWORD")
	if postgresHost == "" || len(postgresPassword) < 32 {
		t.Fatal("live host-agent effects PostgreSQL input refused")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var selector schema56PostgresExternalAdminPlaneSelector
	for {
		raw, err := os.ReadFile(schema56MigrationControlSessionLiveSelector)
		if err == nil {
			selector, err = schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(raw)
			if err != nil {
				t.Fatal(err)
			}
			break
		}
		if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
	credentials, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalCredentialsCandidate(
		schema56LiveHostAgentCredentialsCandidate(),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWipeCredentialsCandidate(credentials)
	policy := schema56LiveHostAgentClosedHBAPolicyCandidate()
	defer schema56PostgresExternalAdminPlaneWipeBytes(policy)
	selector.credentialSetSHA256 = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSetSHA256Candidate(credentials)
	selector.hbaPolicySHA256 = sha256.Sum256(policy)
	selector.hbaPolicyVersion = 8

	databaseURL := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword("postgres", postgresPassword),
		Host:   net.JoinHostPort(postgresHost, "5432"),
		Path:   "/" + selector.targetDatabaseName,
	}
	query := databaseURL.Query()
	query.Set("sslmode", "verify-full")
	query.Set("sslrootcert", databaseCAPath)
	query.Set("connect_timeout", "5")
	query.Set("target_session_attrs", "read-write")
	databaseURL.RawQuery = query.Encode()
	databaseConfig, err := pgx.ParseConfig(databaseURL.String())
	if err != nil {
		t.Fatal(err)
	}
	connection, err := pgx.ConnectConfig(ctx, databaseConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	before, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentObserveHBAPostgresCandidate(ctx, connection)
	if err != nil || before.clusterSystemID != selector.clusterSystemID ||
		before.targetDatabaseOID != selector.targetDatabaseOID || before.targetDatabaseName != selector.targetDatabaseName {
		t.Fatal("live host-agent pre-close HBA identity refused")
	}
	info, err := os.Stat(before.hbaFile)
	if err != nil {
		t.Fatal(err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid == 0 {
		t.Fatal("live host-agent PostgreSQL HBA owner refused")
	}
	originalHBARaw, err := os.ReadFile(before.hbaFile)
	if err != nil || len(originalHBARaw) == 0 {
		t.Fatal("live host-agent original HBA read refused")
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(originalHBARaw)
	if digest, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReplaceHBALinuxCandidate(
		before.hbaFile, policy, stat.Uid,
	); err != nil || digest != selector.hbaPolicySHA256 {
		t.Fatal("live host-agent fixture HBA pre-close refused")
	}
	var reloaded bool
	if connection.QueryRow(ctx, `SELECT pg_catalog.pg_reload_conf()`).Scan(&reloaded) != nil || !reloaded {
		t.Fatal("live host-agent fixture HBA reload refused")
	}
	var after schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAObservationCandidate
	deadline := time.Now().Add(5 * time.Second)
	for {
		after, err = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentObserveHBAPostgresCandidate(ctx, connection)
		if err == nil && after.clusterSystemID == before.clusterSystemID && after.targetDatabaseOID == before.targetDatabaseOID &&
			after.targetDatabaseName == before.targetDatabaseName && after.hbaFile == before.hbaFile &&
			after.rulesSHA256 != before.rulesSHA256 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("live host-agent fixture did not observe closed HBA policy")
		}
		time.Sleep(25 * time.Millisecond)
	}
	selector.hbaReloadSHA256 = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAReloadSHA256Candidate(
		after, selector.hbaPolicySHA256, selector.hbaPolicyVersion,
	)
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		t.Fatal(err)
	}
	selectorTemporary := schema56MigrationControlSessionLiveSelector + ".root-tmp"
	if err := os.WriteFile(selectorTemporary, selectorRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(selectorTemporary, 65532, 65532); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(selectorTemporary, schema56MigrationControlSessionLiveSelector); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	credentialDirectory := filepath.Join(directory, "schema56_host_agent_credentials")
	if err := os.Mkdir(credentialDirectory, 0o700); err != nil {
		t.Fatal(err)
	}
	manifest := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentManifestCandidate{
		Schema:            schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigSchemaCandidate,
		ControllerUID:     65532,
		PostgresUID:       stat.Uid,
		DatabaseAdminRole: "postgres",
		HBAFile:           before.hbaFile,
		CredentialRoles:   []string{credentials[0].role, credentials[1].role},
		SelectorHex:       hex.EncodeToString(selectorRaw),
	}
	manifestRaw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	databaseCARaw, err := os.ReadFile(databaseCAPath)
	if err != nil {
		t.Fatal(err)
	}
	hostAgentURL := *databaseURL
	hostAgentQuery := hostAgentURL.Query()
	hostAgentQuery.Set("sslrootcert", "/run/secrets/schema56_host_agent_database_ca.pem")
	hostAgentURL.RawQuery = hostAgentQuery.Encode()
	for path, raw := range map[string][]byte{
		filepath.Join(directory, "schema56_host_agent_manifest.json"):     manifestRaw,
		filepath.Join(directory, "schema56_host_agent_database_url"):      []byte(hostAgentURL.String()),
		filepath.Join(directory, "schema56_host_agent_database_ca.pem"):   databaseCARaw,
		filepath.Join(directory, "schema56_host_agent_closed_hba.conf"):   policy,
		filepath.Join(directory, "schema56_host_agent_original_hba.conf"): originalHBARaw,
	} {
		writeSchema56HostAgentCommandFixtureFile(t, path, raw)
	}
	for _, credential := range credentials {
		writeSchema56HostAgentCommandFixtureFile(
			t, filepath.Join(credentialDirectory, credential.role+".password"), credential.password,
		)
	}
	writeSchema56HostAgentCommandFixtureFile(t, filepath.Join(directory, ".ready"), []byte("ready"))
	if err := os.WriteFile(schema56MigrationControlSessionLivePrepared, []byte("ready\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(schema56MigrationControlSessionLivePrepared, 65532, 65532); err != nil {
		t.Fatal(err)
	}
	fmt.Println("SCHEMA56_LIVE_HOST_AGENT_EFFECTS_SECRETS_HBA_READY|1")
}

func TestSchema56RestoreLiveHostAgentEffectsHBAFixture(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_RESTORE_LIVE_HOST_AGENT_EFFECTS_HBA") !=
		"I_UNDERSTAND_THIS_RESTORES_THE_DISPOSABLE_TEST_FIXTURE_HBA" {
		t.Skip("disposable live host-agent HBA restore opt-in absent")
	}
	if os.Geteuid() != 0 {
		t.Fatal("live host-agent HBA restore must run as root")
	}
	const directory = "/run/host-agent-secrets"
	manifestRaw, err := os.ReadFile(filepath.Join(directory, "schema56_host_agent_manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentParseManifestCandidate(manifestRaw)
	if err != nil {
		t.Fatal(err)
	}
	selectorRaw, err := hex.DecodeString(manifest.SelectorHex)
	if err != nil {
		t.Fatal(err)
	}
	selector, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(selectorRaw)
	if err != nil {
		t.Fatal(err)
	}
	originalHBARaw, err := os.ReadFile(filepath.Join(directory, "schema56_host_agent_original_hba.conf"))
	if err != nil || len(originalHBARaw) == 0 {
		t.Fatal("live host-agent original HBA restore input refused")
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(originalHBARaw)
	postgresHost := os.Getenv("W2CPAY_SCHEMA56_FIXTURE_POSTGRES_HOST")
	postgresPassword := os.Getenv("W2CPAY_SCHEMA56_FIXTURE_POSTGRES_PASSWORD")
	if postgresHost == "" || len(postgresPassword) < 32 {
		t.Fatal("live host-agent HBA restore PostgreSQL input refused")
	}
	databaseURL := &url.URL{
		Scheme: "postgres",
		User:   url.UserPassword("postgres", postgresPassword),
		Host:   net.JoinHostPort(postgresHost, "5432"),
		Path:   "/" + selector.targetDatabaseName,
	}
	query := databaseURL.Query()
	query.Set("sslmode", "verify-full")
	query.Set("sslrootcert", "/controller-db-tls/server.crt")
	databaseURL.RawQuery = query.Encode()
	config, err := pgx.ParseConfig(databaseURL.String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	connection, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	before, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentObserveHBAPostgresCandidate(ctx, connection)
	if err != nil || before.hbaFile != manifest.HBAFile {
		t.Fatal("live host-agent HBA restore identity refused")
	}
	if digest, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReplaceHBALinuxCandidate(
		manifest.HBAFile, originalHBARaw, manifest.PostgresUID,
	); err != nil || digest != sha256.Sum256(originalHBARaw) {
		t.Fatal("live host-agent original HBA atomic restore refused")
	}
	var reloaded bool
	if connection.QueryRow(ctx, `SELECT pg_catalog.pg_reload_conf()`).Scan(&reloaded) != nil || !reloaded {
		t.Fatal("live host-agent original HBA reload refused")
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		after, observeErr := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentObserveHBAPostgresCandidate(ctx, connection)
		if observeErr == nil && after.clusterSystemID == before.clusterSystemID &&
			after.targetDatabaseOID == before.targetDatabaseOID && after.targetDatabaseName == before.targetDatabaseName &&
			after.hbaFile == before.hbaFile && after.rulesSHA256 != before.rulesSHA256 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("live host-agent original HBA reload observation refused")
		}
		time.Sleep(25 * time.Millisecond)
	}
	fmt.Println("SCHEMA56_ROOT_HOST_AGENT_LIVE_EFFECTS_TEST_HBA_RESTORED_OK|1")
}

func TestSchema56WriteMigrationCommandRefusalFixture(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_WRITE_MIGRATION_COMMAND_REFUSAL_FIXTURE") !=
		"I_UNDERSTAND_THIS_WRITES_ONE_DISPOSABLE_NON_MUTATING_MIGRATION_COMMAND_FIXTURE" {
		t.Skip("disposable migration command refusal fixture opt-in absent")
	}
	if os.Geteuid() != 0 {
		t.Fatal("migration command refusal fixture writer must be root")
	}
	const directory = "/run/migrator-secrets"
	targetDatabaseDSN := os.Getenv("W2CPAY_SCHEMA56_FIXTURE_TARGET_DATABASE_URL")
	if targetDatabaseDSN == "" {
		t.Fatal("migration command target database URL absent")
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	descriptor, err := schema56PostgresAdminPlaneUnregisteredDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	databaseURLSHA256 := sha256.Sum256([]byte(targetDatabaseDSN))
	approvalRaw, err := json.Marshal(schema56PostgresAdminPlaneMigrationCommandApprovalCandidate{
		Schema:                schema56PostgresAdminPlaneMigrationCommandApprovalSchemaCandidate,
		Target:                56,
		ReleaseSchemaMax:      54,
		DatabaseURLSHA256:     hex.EncodeToString(databaseURLSHA256[:]),
		MigrationUpSHA256:     descriptor.UpSHA256,
		ExplicitAuthorization: schema56PostgresAdminPlaneMigrationCommandApprovalAuthorizationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	databaseCARaw, err := os.ReadFile("/controller-db-tls/server.crt")
	if err != nil {
		t.Fatal(err)
	}
	for path, raw := range map[string][]byte{
		filepath.Join(directory, "schema56_target_database_url"): []byte(targetDatabaseDSN),
		filepath.Join(directory, "schema56_migration_approval"):  approvalRaw,
		filepath.Join(directory, "schema56_target_database_ca"):  databaseCARaw,
	} {
		writeSchema56CommandFixtureFile(t, path, raw, 65532)
	}
	if err := os.Chown(directory, 65532, 65532); err != nil {
		t.Fatal(err)
	}
	fmt.Println("SCHEMA56_MIGRATION_COMMAND_REFUSAL_SECRETS_READY|1")
}

func TestSchema56WriteMigrationFullInputRefusalFixture(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_WRITE_MIGRATION_FULL_INPUT_REFUSAL_FIXTURE") !=
		"I_UNDERSTAND_THIS_WRITES_ONE_DISPOSABLE_ELEVEN_SECRET_MIGRATION_FIXTURE" {
		t.Skip("disposable eleven-secret migration fixture opt-in absent")
	}
	if os.Geteuid() != 0 {
		t.Fatal("eleven-secret migration fixture writer must be root")
	}
	const (
		directory                 = "/run/migrator-full-secrets"
		targetDatabaseName        = "w2cpay_fence"
		authorizationDatabaseName = "schema56_external_authorization"
	)
	targetDatabaseDSN := os.Getenv("W2CPAY_SCHEMA56_FIXTURE_TARGET_DATABASE_URL")
	if targetDatabaseDSN == "" {
		t.Fatal("eleven-secret migration target database URL absent")
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		t.Fatal(err)
	}

	remote := schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigFixture(t)
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.targetDatabaseName = targetDatabaseName
	selector.generation++
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		t.Fatal(err)
	}
	manifestRaw, err := json.Marshal(schema56PostgresExternalAdminPlaneMigrationManifestCandidate{
		Schema:      schema56PostgresExternalAdminPlaneMigrationManifestSchemaCandidate,
		SelectorHex: hex.EncodeToString(selectorRaw),
	})
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := schema56PostgresAdminPlaneUnregisteredDescriptor()
	if err != nil {
		t.Fatal(err)
	}
	databaseURLSHA256 := sha256.Sum256([]byte(targetDatabaseDSN))
	approvalRaw, err := json.Marshal(schema56PostgresAdminPlaneMigrationCommandApprovalCandidate{
		Schema:                schema56PostgresAdminPlaneMigrationCommandApprovalSchemaCandidate,
		Target:                56,
		ReleaseSchemaMax:      54,
		DatabaseURLSHA256:     hex.EncodeToString(databaseURLSHA256[:]),
		MigrationUpSHA256:     descriptor.UpSHA256,
		ExplicitAuthorization: schema56PostgresAdminPlaneMigrationCommandApprovalAuthorizationCandidate,
	})
	if err != nil {
		t.Fatal(err)
	}
	targetCARaw, err := os.ReadFile("/controller-db-tls/server.crt")
	if err != nil {
		t.Fatal(err)
	}
	authorizationHost := os.Getenv("W2CPAY_SCHEMA56_FIXTURE_AUTHORIZATION_HOST")
	authorizationPassword := os.Getenv("W2CPAY_SCHEMA56_FIXTURE_AUTHORIZATION_PASSWORD")
	authorizationCAPath := os.Getenv("W2CPAY_SCHEMA56_FIXTURE_AUTHORIZATION_CA_FILE")
	realAuthorization := authorizationHost != "" || authorizationPassword != "" || authorizationCAPath != ""
	if realAuthorization {
		if authorizationHost == "" || len(authorizationPassword) < 32 ||
			authorizationCAPath != "/authorization-db-tls/server.crt" {
			t.Fatal("real external authorization fixture input refused")
		}
	} else {
		authorizationHost = "authorization-db.schema56.test"
		authorizationPassword = "unreachable-authorization-password-0123456789abcdef"
		authorizationCAPath = remote.files.serverCAFile
	}
	authorizationCARaw, err := os.ReadFile(authorizationCAPath)
	if err != nil {
		t.Fatal(err)
	}
	authorizationURL := &url.URL{
		Scheme: "postgres",
		User: url.UserPassword(
			schema56PostgresExternalAdminPlaneRuntimeConsumerLogin,
			authorizationPassword,
		),
		Host: authorizationHost + ":5432",
		Path: "/" + authorizationDatabaseName,
	}
	authorizationQuery := authorizationURL.Query()
	authorizationQuery.Set("sslmode", "verify-full")
	authorizationQuery.Set("sslrootcert", "/run/secrets/schema56_external_authorization_database_ca")
	authorizationQuery.Set("connect_timeout", "5")
	authorizationQuery.Set("target_session_attrs", "read-write")
	authorizationURL.RawQuery = authorizationQuery.Encode()
	consumer := sha256.Sum256([]byte("schema56-migration-full-input-consumer"))

	copyProtected := func(destination string, source string) {
		t.Helper()
		raw, readErr := os.ReadFile(source)
		if readErr != nil {
			t.Fatal(readErr)
		}
		writeSchema56CommandFixtureFile(t, filepath.Join(directory, destination), raw, 65532)
	}
	for name, raw := range map[string][]byte{
		"schema56_target_database_url":                              []byte(targetDatabaseDSN),
		"schema56_migration_approval":                               approvalRaw,
		"schema56_migration_manifest":                               manifestRaw,
		"schema56_external_authorization_database_url":              []byte(authorizationURL.String()),
		"schema56_external_authorization_consumer_principal_sha256": []byte(hex.EncodeToString(consumer[:])),
		"schema56_external_authority_sha256":                        []byte(hex.EncodeToString(remote.authority[:])),
		"schema56_external_authorization_database_ca":               authorizationCARaw,
		"schema56_target_database_ca":                               targetCARaw,
	} {
		writeSchema56CommandFixtureFile(t, filepath.Join(directory, name), raw, 65532)
	}
	copyProtected("schema56_controller_remote_manifest", remote.files.manifestFile)
	copyProtected("schema56_controller_remote_server_ca", remote.files.serverCAFile)
	copyProtected("schema56_controller_remote_client_certificate", remote.files.clientCertificateFile)
	copyProtected("schema56_controller_remote_client_private_key", remote.files.clientPrivateKeyFile)
	copyProtected("schema56_controller_remote_server_leaf_spki_sha256", remote.files.serverLeafSPKISHA256File)
	if err := os.Chown(directory, 65532, 65532); err != nil {
		t.Fatal(err)
	}
	fmt.Println("SCHEMA56_MIGRATION_COMMAND_ELEVEN_SECRETS_READY|1")
	if realAuthorization {
		fmt.Println("SCHEMA56_MIGRATION_COMMAND_REAL_AUTHORIZATION_SECRETS_READY|1")
	}
}

func TestSchema56HostAgentCommandPeerUIDRefusalProbe(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_PROBE_HOST_AGENT_COMMAND_PEER_UID") !=
		"I_UNDERSTAND_THIS_SENDS_ONE_NON_MUTATING_REFUSAL_PROBE" {
		t.Skip("host-agent command peer-UID probe opt-in absent")
	}
	if os.Geteuid() != 65532 {
		t.Fatal("host-agent command peer-UID probe must run as UID 65532")
	}
	connection, err := net.DialUnix(
		"unix", nil,
		&net.UnixAddr{Name: schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSocketCandidate, Net: "unix"},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPeerUIDCandidate(connection) != 0 {
		t.Fatal("host-agent command peer is not UID 0")
	}
	if err := connection.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	evidence := schema56PostgresExternalAdminPlaneValidLeaseEvidence(t, selector)
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewBaseRequestCandidate(
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentFenceCredentialsCandidate,
		selector,
		evidence,
	)
	if err != nil {
		t.Fatal(err)
	}
	mismatched := selector
	mismatched.generation++
	mismatchedRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(mismatched)
	if err != nil {
		t.Fatal(err)
	}
	request.SelectorHex = hex.EncodeToString(mismatchedRaw)
	requestRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentMarshalRequestCandidate(request)
	if err != nil {
		t.Fatal(err)
	}
	if err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWriteFrameCandidate(connection, requestRaw); err != nil {
		t.Fatal(err)
	}
	responseRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReadFrameCandidate(connection)
	if err != nil {
		t.Fatal(err)
	}
	response, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentDecodeResponseCandidate(responseRaw)
	if err != nil {
		t.Fatal(err)
	}
	requestSHA256 := sha256.Sum256(requestRaw)
	if !response.Refused || response.RequestID != request.RequestID || response.Operation != request.Operation ||
		response.RequestSHA256 != hex.EncodeToString(requestSHA256[:]) {
		t.Fatal("host-agent command did not return the exact non-mutating refusal")
	}
	fmt.Println("SCHEMA56_HOST_AGENT_COMMAND_PEER_UID_REFUSAL_OK|1")
}

func TestSchema56MigrationCommandControlSessionFD3Probe(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_PROBE_MIGRATOR_CONTROL_SESSION_FD3") !=
		"I_UNDERSTAND_THIS_CLAIMS_ONE_DISPOSABLE_CONTROL_SESSION_ATTESTOR_SOCKET" {
		t.Skip("disposable migration control-session FD3 probe opt-in absent")
	}
	if os.Geteuid() != 65532 {
		t.Fatal("migration control-session FD3 probe must run as UID 65532")
	}
	listener, err := claimSchema56PostgresExternalAdminPlaneProtocolControllerCurrentControlSessionAttestorSystemdListenerCandidate()
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	address, ok := listener.Addr().(*net.UnixAddr)
	if !ok || address.Net != "unix" ||
		address.Name != schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSocketCandidate {
		t.Fatalf("migration control-session listener address = %#v", listener.Addr())
	}
	for _, name := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		if _, exists := os.LookupEnv(name); exists {
			t.Fatalf("systemd activation environment %s was not consumed", name)
		}
	}
	fmt.Println("SCHEMA56_MIGRATION_COMMAND_CONTROL_SESSION_FD3_CLAIMED_UID65532_OK|1")
}

func TestSchema56MigrationControlSessionAttestorLiveServerProbe(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_SERVER") !=
		schema56MigrationControlSessionLiveServerOptIn {
		t.Skip("disposable migration live control-session server opt-in absent")
	}
	if os.Geteuid() != 65532 {
		t.Fatal("migration live control-session server must run as UID 65532")
	}
	targetURL := os.Getenv("W2CPAY_SCHEMA56_LIVE_CONTROL_SESSION_TARGET_DATABASE_URL")
	targetDatabaseName := os.Getenv("W2CPAY_SCHEMA56_LIVE_CONTROL_SESSION_TARGET_DATABASE_NAME")
	targetDatabaseOIDRaw := os.Getenv("W2CPAY_SCHEMA56_LIVE_CONTROL_SESSION_TARGET_DATABASE_OID")
	targetDatabaseOID64, err := strconv.ParseUint(targetDatabaseOIDRaw, 10, 32)
	if err != nil || targetDatabaseOID64 == 0 || targetURL == "" ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(targetDatabaseName) {
		t.Fatal("migration live control-session target identity refused")
	}
	targetDatabaseOID := uint32(targetDatabaseOID64)

	timeout := 90 * time.Second
	if os.Getenv("W2CPAY_SCHEMA56_LIVE_HOST_AGENT_EFFECTS") == schema56LiveHostAgentEffectsOptIn {
		timeout = 180 * time.Second
		if os.Getenv("W2CPAY_SCHEMA56_LIVE_HOST_AGENT_DEFER_COMPLETION") ==
			schema56LiveHostAgentDeferredCompletionOptIn {
			timeout = 20 * time.Minute
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	outerPool := schema56DatabaseConnectionFenceOpenPG16Pool(t, ctx, targetURL, 1)
	defer outerPool.Close()
	outerConnection := schema56DatabaseConnectionFencePinnedConn(t, ctx, outerPool)
	outerTransaction, err := outerConnection.BeginTx(
		ctx,
		&sql.TxOptions{Isolation: sql.LevelReadCommitted},
	)
	if err != nil {
		_ = outerConnection.Close()
		t.Fatal(err)
	}
	defer func() {
		_ = outerTransaction.Rollback()
		_ = outerConnection.Close()
	}()
	for _, statement := range schema56ProtectedOuterOperationLockStatements(true) {
		if _, err := outerTransaction.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := outerTransaction.ExecContext(
		ctx,
		`SELECT pg_catalog.pg_advisory_xact_lock($1)`,
		migrationOperationLockKey,
	); err != nil {
		t.Fatal(err)
	}
	outerQueryRow := func(
		queryCtx context.Context,
		statement string,
		arguments ...any,
	) postgresIdentityRow {
		return outerTransaction.QueryRowContext(queryCtx, statement, arguments...)
	}
	if err := configurePostgresControlSessionApplicationName(
		ctx,
		postgresControlSessionOuterOperationLock,
		true,
		outerQueryRow,
	); err != nil {
		t.Fatal(err)
	}
	outerIdentity, err := readPostgresControlSessionIdentity(
		ctx,
		postgresControlSessionOuterOperationLock,
		outerQueryRow,
	)
	if err != nil {
		t.Fatal(err)
	}
	if outerIdentity.DatabaseOID != targetDatabaseOID ||
		outerIdentity.DatabaseName != targetDatabaseName ||
		outerIdentity.SessionUser != schema56PostgresExpectedMigrationRole ||
		outerIdentity.CurrentUser != schema56PostgresExpectedMigrationRole {
		t.Fatal("outer operation-lock session is not bound to the live target")
	}
	outerCapability, err := newSchema56OuterOperationLockSessionCapability(
		outerTransaction,
		outerIdentity,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer outerCapability.revoke()
	outerCapabilityCtx, err := contextWithSchema56ProtectedPostgresControlSessionCapabilities(
		ctx,
		outerCapability,
	)
	if err != nil {
		t.Fatal(err)
	}

	rawDriver, err := newBoundedPostgresMigrationDriver(
		ctx,
		targetURL,
		"schema_migrations",
	)
	if err != nil {
		t.Fatal(err)
	}
	driver, ok := rawDriver.(*boundedPostgresLockDriver)
	if !ok {
		_ = rawDriver.Close()
		t.Fatalf("bounded migration driver type = %T", rawDriver)
	}
	driver.wait = 2 * time.Second
	driver.poll = 10 * time.Millisecond
	defer func() { _ = driver.Close() }()
	if err := driver.Lock(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = driver.Unlock() }()
	protectedCtx, err := protectedMigrationControlSessionContext(
		outerCapabilityCtx,
		outerIdentity,
		driver,
	)
	if err != nil {
		t.Fatal(err)
	}

	plane, err := newSchema56PostgresControlPlane(
		protectedCtx,
		schema56PostgresControlPlaneConfig{
			TargetDatabaseDSN:      targetURL,
			ClusterControlDatabase: "postgres",
			ExpectedMigrationRole:  schema56PostgresExpectedMigrationRole,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = plane.Close() }()
	snapshot, err := plane.identitySnapshot(protectedCtx)
	if err != nil || len(snapshot.all()) != 5 {
		t.Fatalf("live five-session snapshot refused: count=%d error=%v", len(snapshot.all()), err)
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.clusterSystemID = outerIdentity.ClusterSystemIdentifier
	selector.targetDatabaseOID = targetDatabaseOID
	selector.targetDatabaseName = targetDatabaseName
	selector.controlSessionsSHA256 = schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(
		snapshot.all(),
	)
	liveHostAgentEffects := os.Getenv("W2CPAY_SCHEMA56_LIVE_HOST_AGENT_EFFECTS") == schema56LiveHostAgentEffectsOptIn
	if liveHostAgentEffects {
		if os.Getenv("W2CPAY_SCHEMA56_LIVE_HOST_AGENT_DEFER_COMPLETION") ==
			schema56LiveHostAgentDeferredCompletionOptIn {
			selector.generation = 43
		}
		credentials, canonicalErr := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalCredentialsCandidate(
			schema56LiveHostAgentCredentialsCandidate(),
		)
		if canonicalErr != nil {
			t.Fatal(canonicalErr)
		}
		selector.credentialSetSHA256 = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialSetSHA256Candidate(credentials)
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWipeCredentialsCandidate(credentials)
		selector.hbaPolicySHA256 = sha256.Sum256(schema56LiveHostAgentClosedHBAPolicyCandidate())
		selector.hbaPolicyVersion = 8
	}
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		t.Fatal(err)
	}
	selectorTemporary := schema56MigrationControlSessionLiveSelector + ".tmp"
	if err := os.WriteFile(selectorTemporary, selectorRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(selectorTemporary, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(selectorTemporary, schema56MigrationControlSessionLiveSelector); err != nil {
		t.Fatal(err)
	}
	if liveHostAgentEffects {
		for {
			raw, readErr := os.ReadFile(schema56MigrationControlSessionLivePrepared)
			if readErr == nil && string(raw) == "ready\n" {
				finalRaw, finalReadErr := os.ReadFile(schema56MigrationControlSessionLiveSelector)
				if finalReadErr != nil {
					t.Fatal(finalReadErr)
				}
				finalSelector, decodeErr := schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(finalRaw)
				if decodeErr != nil || finalSelector.clusterSystemID != selector.clusterSystemID ||
					finalSelector.targetDatabaseOID != selector.targetDatabaseOID ||
					finalSelector.targetDatabaseName != selector.targetDatabaseName ||
					finalSelector.controlSessionsSHA256 != selector.controlSessionsSHA256 ||
					finalSelector.credentialSetSHA256 != selector.credentialSetSHA256 ||
					finalSelector.hbaPolicySHA256 != selector.hbaPolicySHA256 ||
					finalSelector.hbaPolicyVersion != selector.hbaPolicyVersion {
					t.Fatal("prepared live host-agent selector refused")
				}
				selector = finalSelector
				break
			}
			if readErr != nil && !os.IsNotExist(readErr) {
				t.Fatal(readErr)
			}
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(25 * time.Millisecond):
			}
		}
	}

	deferredLiveEffects := liveHostAgentEffects &&
		os.Getenv("W2CPAY_SCHEMA56_LIVE_HOST_AGENT_DEFER_COMPLETION") ==
			schema56LiveHostAgentDeferredCompletionOptIn
	waitForFile := func(waitContext context.Context, path, expected string) error {
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for {
			raw, readErr := os.ReadFile(path)
			if readErr == nil && string(raw) == expected {
				return nil
			}
			if readErr != nil && !os.IsNotExist(readErr) {
				return readErr
			}
			select {
			case <-waitContext.Done():
				return waitContext.Err()
			case <-ticker.C:
			}
		}
	}
	completionPath := schema56MigrationControlSessionLiveClientOK
	expectedCompletion := "ok\n"
	if liveHostAgentEffects {
		completionPath = schema56MigrationControlSessionLiveEffectsOK
		expectedCompletion = "effects-ok\n"
	}
	if deferredLiveEffects {
		err = plane.withCurrentControlSessionAttestorCandidate(
			protectedCtx,
			selector,
			func(operationCtx context.Context) error {
				if writeErr := os.WriteFile(
					schema56MigrationControlSessionLiveReady,
					[]byte("ready\n"),
					0o600,
				); writeErr != nil {
					return writeErr
				}
				if waitErr := waitForFile(
					operationCtx,
					schema56MigrationControlSessionLivePhaseOneOK,
					"phase-one-ok\n",
				); waitErr != nil {
					return waitErr
				}
				for {
					allSourceRequestsReady := true
					for _, requestFile := range []string{
						schema56ProcessDeathSourceRequestFile,
						schema56ProcessDeathSourceDirtyRequestFile,
						schema56ProcessDeathSourceCleanRequestFile,
					} {
						if _, statErr := os.Stat(requestFile); os.IsNotExist(statErr) {
							allSourceRequestsReady = false
							break
						} else if statErr != nil {
							return statErr
						}
					}
					if allSourceRequestsReady {
						break
					}
					select {
					case <-operationCtx.Done():
						return operationCtx.Err()
					case <-time.After(25 * time.Millisecond):
					}
				}
				schema56ObserveProcessDeathSourceWithExistingPlaneCandidate(
					t,
					operationCtx,
					targetURL,
					plane,
				)
				if writeErr := os.WriteFile(
					schema56MigrationControlSessionSourceReady,
					[]byte("ready\n"),
					0o600,
				); writeErr != nil {
					return writeErr
				}
				return waitForFile(
					operationCtx,
					schema56MigrationControlSessionLiveEffectsOK,
					"effects-ok\n",
				)
			},
		)
	} else {
		err = plane.withCurrentControlSessionAttestorCandidate(
			protectedCtx,
			selector,
			func(operationCtx context.Context) error {
				if writeErr := os.WriteFile(
					schema56MigrationControlSessionLiveReady,
					[]byte("ready\n"),
					0o600,
				); writeErr != nil {
					return writeErr
				}
				return waitForFile(operationCtx, completionPath, expectedCompletion)
			},
		)
	}
	if err != nil {
		t.Fatal(err)
	}
	if liveHostAgentEffects {
		fmt.Println("SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_HOST_AGENT_EFFECTS_SERVER_OK|1")
	}
	fmt.Println("SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_FIVE_SESSION_SERVER_OK|1")
}

func TestSchema56RootControlSessionAttestorLiveClientProbe(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_ROOT_CONTROL_SESSION_LIVE_CLIENT") !=
		schema56RootControlSessionLiveClientOptIn {
		t.Skip("disposable root live control-session client opt-in absent")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root live control-session client must run as UID 0")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var selector schema56PostgresExternalAdminPlaneSelector
	for {
		raw, err := os.ReadFile(schema56MigrationControlSessionLiveSelector)
		if err == nil {
			selector, err = schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(raw)
			if err != nil {
				t.Fatal(err)
			}
			break
		}
		if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
	client, err := newSchema56PostgresExternalAdminPlaneProtocolControllerLinuxHostAgentControlSessionChannelClientCandidate(
		65532,
	)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := client.attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
		ctx,
		selector,
	)
	if err != nil || digest != selector.controlSessionsSHA256 {
		t.Fatalf("root live five-session attestation refused: %v", err)
	}
	if err := os.WriteFile(
		schema56MigrationControlSessionLiveClientOK,
		[]byte("ok\n"),
		0o644,
	); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(schema56MigrationControlSessionLiveClientOK, 0o644); err != nil {
		t.Fatal(err)
	}
	fmt.Println("SCHEMA56_ROOT_CONTROL_SESSION_LIVE_FIVE_SESSION_CLIENT_OK|1")
}

func TestSchema56ControllerLiveHostAgentEffectsProbe(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_LIVE_HOST_AGENT_EFFECTS") != schema56LiveHostAgentEffectsOptIn {
		t.Skip("disposable live host-agent effects probe opt-in absent")
	}
	if os.Geteuid() != 65532 {
		t.Fatal("live host-agent effects probe must run as UID 65532")
	}
	remoteEffects := os.Getenv("W2CPAY_SCHEMA56_LIVE_HOST_AGENT_REMOTE_EFFECTS") ==
		schema56LiveHostAgentRemoteEffectsOptIn
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	var selector schema56PostgresExternalAdminPlaneSelector
	for {
		raw, err := os.ReadFile(schema56MigrationControlSessionLiveSelector)
		if err == nil {
			selector, err = schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(raw)
			if err != nil {
				t.Fatal(err)
			}
			break
		}
		if !os.IsNotExist(err) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
	var root *schema56PostgresExternalAdminPlaneProtocolRootCandidate
	var err error
	var localTransport *schema56LiveHostAgentEffectsProtocolTransportCandidate
	var localEvidence schema56PostgresExternalAdminPlaneLeaseEvidence
	if remoteEffects {
		const controllerSecrets = "/controller-secrets"
		authorityRaw, readErr := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
			controllerSecrets+"/schema56_controller_external_authority_sha256", 65532, 66,
		)
		if readErr != nil {
			t.Fatal("actual controller authority input refused")
		}
		defer schema56PostgresExternalAdminPlaneWipeBytes(authorityRaw)
		authority, parseErr := schema56PostgresExternalAdminPlaneParseRuntimeDigest(authorityRaw)
		if parseErr != nil {
			t.Fatal("actual controller authority digest refused")
		}
		config, configErr := loadSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate(
			schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesCandidate{
				manifestFile:             controllerSecrets + "/schema56_controller_probe_manifest",
				serverCAFile:             controllerSecrets + "/schema56_controller_remote_server_ca",
				clientCertificateFile:    controllerSecrets + "/schema56_controller_remote_client_certificate",
				clientPrivateKeyFile:     controllerSecrets + "/schema56_controller_remote_client_private_key",
				serverLeafSPKISHA256File: controllerSecrets + "/schema56_controller_probe_server_leaf_spki_sha256",
			},
			65532,
			authority,
		)
		if configErr != nil {
			t.Fatal("actual controller client config refused")
		}
		client, clientErr := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(config.clientConfig)
		if clientErr != nil {
			t.Fatal("actual controller client refused")
		}
		defer func() {
			closeContext, closeCancel := context.WithTimeout(context.Background(), time.Second)
			defer closeCancel()
			if closeErr := client.close(closeContext); closeErr != nil {
				t.Error("actual controller client close refused")
			}
		}()
		transport, transportErr := schema56PostgresExternalAdminPlaneProtocolNewHTTPTransportCandidate(
			client, config.resolveTimeout, config.resolveAttempts,
		)
		if transportErr != nil {
			t.Fatal("actual controller transport refused")
		}
		root, err = newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(transport)
		if err != nil {
			t.Fatal("actual controller protocol root refused")
		}
	} else {
		actuator, actuatorErr := newSchema56PostgresExternalAdminPlaneProtocolControllerLinuxHostAgentActuatorCandidate()
		if actuatorErr != nil {
			t.Fatal(actuatorErr)
		}
		localEvidence, err = schema56PostgresExternalAdminPlaneNewLeaseEvidence(
			selector,
			sha256.Sum256([]byte("w2cpay/schema56/live-host-agent-effects/lease/v1")),
		)
		if err != nil {
			t.Fatal(err)
		}
		localEvidence.lifetime = schema56PostgresExternalAdminPlaneNewLeaseLifetime()
		localTransport = &schema56LiveHostAgentEffectsProtocolTransportCandidate{
			identity: sha256.Sum256([]byte("w2cpay/schema56/live-host-agent-effects/external-authority/v1")),
			selector: selector,
			evidence: localEvidence,
			actuator: actuator,
		}
		root, err = newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(localTransport)
		if err != nil {
			t.Fatal(err)
		}
	}

	targetURL := os.Getenv("W2CPAY_SCHEMA56_LIVE_CONTROL_SESSION_TARGET_DATABASE_URL")
	databaseConfig, err := pgx.ParseConfig(targetURL)
	if err != nil {
		t.Fatal(err)
	}
	connection, err := pgx.ConnectConfig(ctx, databaseConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	credentialRoles := schema56LiveHostAgentCredentialsCandidate()
	defer schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWipeCredentialsCandidate(credentialRoles)
	roleNames := schema56LiveRoleACLRoleNamesCandidate()
	createdRoles := make([]string, 0, len(roleNames))
	defer func() {
		for _, role := range createdRoles {
			if _, cleanupErr := connection.Exec(
				context.Background(),
				"DROP ROLE IF EXISTS "+pgx.Identifier{role}.Sanitize(),
			); cleanupErr != nil {
				t.Errorf("live password-null fixture role cleanup for %s refused: %v", role, cleanupErr)
			}
		}
	}()
	var leaseContext context.Context
	protocolErr := root.withExclusiveChangeLease(
		ctx,
		selector,
		func(callbackContext context.Context, callbackEvidence schema56PostgresExternalAdminPlaneLeaseEvidence) error {
			leaseContext = callbackContext
			credential, credentialErr := root.fenceExactCredentialSet(callbackContext, selector, callbackEvidence)
			if credentialErr != nil || schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(
				selector, callbackEvidence, credential,
			) != nil {
				return fmt.Errorf("live host-agent credential fence refused: %w", credentialErr)
			}
			for _, candidate := range credentialRoles {
				var canLogin bool
				var password *string
				queryErr := connection.QueryRow(
					callbackContext,
					`SELECT rolcanlogin, rolpassword FROM pg_catalog.pg_authid WHERE rolname = $1`,
					candidate.role,
				).Scan(&canLogin, &password)
				if queryErr != nil || canLogin || password == nil || len(*password) < 32 {
					return fmt.Errorf("credential role %s was not durably fenced: %w", candidate.role, queryErr)
				}
			}
			fmt.Println("SCHEMA56_ROOT_HOST_AGENT_LIVE_CREDENTIAL_FENCE_PG16_OK|1")

			for _, role := range roleNames {
				var exists bool
				if queryErr := connection.QueryRow(
					callbackContext,
					`SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = $1)`,
					role,
				).Scan(&exists); queryErr != nil {
					return fmt.Errorf("live password-null fixture role %s discovery refused: %w", role, queryErr)
				}
				if exists {
					continue
				}
				if _, createErr := connection.Exec(
					callbackContext,
					"CREATE ROLE "+pgx.Identifier{role}.Sanitize()+" NOLOGIN PASSWORD NULL",
				); createErr != nil {
					return fmt.Errorf("live password-null fixture role %s refused: %w", role, createErr)
				}
				createdRoles = append(createdRoles, role)
			}

			hba, hbaErr := root.closeExactHostAdmission(callbackContext, selector, callbackEvidence, credential)
			if hbaErr != nil || schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(
				callbackEvidence, credential, hba,
			) != nil {
				return fmt.Errorf("live host-agent HBA fence refused: %w", hbaErr)
			}
			fmt.Println("SCHEMA56_ROOT_HOST_AGENT_LIVE_HBA_RELOAD_FIVE_SESSION_OK|1")

			roles := make([]schema56PostgresRoleACLFenceRoleBinding, 0, len(roleNames))
			for _, role := range roleNames {
				var oid uint32
				queryErr := connection.QueryRow(
					callbackContext,
					`SELECT oid::bigint FROM pg_catalog.pg_roles WHERE rolname = $1`,
					role,
				).Scan(&oid)
				if queryErr != nil || oid == 0 {
					return fmt.Errorf("live password-null role %s identity refused: %w", role, queryErr)
				}
				roles = append(roles, schema56PostgresRoleACLFenceRoleBinding{Name: role, OID: oid})
				statement := "ALTER ROLE " + pgx.Identifier{role}.Sanitize() + " PASSWORD NULL"
				if _, alterErr := connection.Exec(callbackContext, statement); alterErr != nil {
					return fmt.Errorf("live password-null mutation for %s refused: %w", role, alterErr)
				}
			}
			roleACLReceipt, receiptErr := schema56LiveRoleACLReceiptCandidate(t, selector, roles)
			if receiptErr != nil {
				return fmt.Errorf("live validated role/ACL receipt refused: %w", receiptErr)
			}
			proofRequest, requestErr := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
				selector, "", roleACLReceipt,
			)
			if requestErr != nil {
				return fmt.Errorf("live exact password-null request derivation refused: %w", requestErr)
			}
			attestation, attestationErr := root.attestExactRolePasswordsNull(
				callbackContext, selector, callbackEvidence, roleACLReceipt,
			)
			if attestationErr != nil || schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
				proofRequest, attestation,
			) != nil {
				return fmt.Errorf("live host-agent password-null attestation refused: %w", attestationErr)
			}
			return nil
		},
	)
	if protocolErr != nil {
		t.Fatalf("live protocol-root effects change refused: %v", protocolErr)
	}
	if leaseContext == nil || leaseContext.Err() == nil {
		t.Fatal("live protocol-root effects change did not use exactly one normal closed-admission release")
	}
	if !remoteEffects && (localTransport.session == nil || localTransport.session.normalReleases != 1 ||
		localTransport.session.failStops != 0 || localEvidence.lifetime.isOpen()) {
		t.Fatal("local live protocol-root effects change did not use exactly one normal closed-admission release")
	}
	for _, role := range createdRoles {
		if _, err := connection.Exec(ctx, "DROP ROLE "+pgx.Identifier{role}.Sanitize()); err != nil {
			t.Fatalf("live password-null fixture role cleanup for %s refused: %v", role, err)
		}
	}
	createdRoles = nil
	deferCompletion := os.Getenv("W2CPAY_SCHEMA56_LIVE_HOST_AGENT_DEFER_COMPLETION") ==
		schema56LiveHostAgentDeferredCompletionOptIn
	if remoteEffects || !deferCompletion {
		if err := os.WriteFile(schema56MigrationControlSessionLiveEffectsOK, []byte("effects-ok\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	} else {
		if err := os.WriteFile(schema56MigrationControlSessionLivePhaseOneOK, []byte("phase-one-ok\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Println("SCHEMA56_ROOT_HOST_AGENT_LIVE_PASSWORD_NULL_ATTESTATION_PG16_OK|1")
	fmt.Println("SCHEMA56_VALIDATED_TEST_BUILT_ROLE_ACL_RECEIPT_EXACT_HANDOFF_OK|1")
	if remoteEffects {
		fmt.Println("SCHEMA56_ACTUAL_CONTROLLER_COORDINATOR_LIVE_EFFECTS_NORMAL_RELEASE_OK|1")
	} else {
		fmt.Println("SCHEMA56_PROTOCOL_ROOT_LIVE_EFFECTS_NORMAL_RELEASE_OK|1")
	}
	fmt.Println("SCHEMA56_ROOT_HOST_AGENT_LIVE_EFFECTS_CHAIN_OK|1")
}

func TestSchema56ControllerCommandRemoteResolveProbe(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_PROBE_CONTROLLER_REMOTE_RESOLVE") !=
		"I_UNDERSTAND_THIS_SENDS_ONE_READ_ONLY_NOT_COMMITTED_RESOLVE" {
		t.Skip("controller remote resolve probe opt-in absent")
	}
	if os.Geteuid() != 65532 {
		t.Fatal("controller remote resolve probe must run as UID 65532")
	}
	environment := os.Environ()
	files, err := schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesFromEnvironmentCandidate(environment)
	if err != nil {
		t.Fatal("controller remote files refused")
	}
	authorityRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		"/run/secrets/schema56_controller_external_authority_sha256", 65532, 66,
	)
	if err != nil {
		t.Fatal("controller external authority file refused")
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(authorityRaw)
	authority, err := schema56PostgresExternalAdminPlaneParseRuntimeDigest(authorityRaw)
	if err != nil {
		t.Fatal("controller external authority digest refused")
	}
	config, err := loadSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate(
		files, 65532, authority,
	)
	if err != nil {
		t.Fatal("controller remote config refused")
	}
	client, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(config.clientConfig)
	if err != nil {
		t.Fatal("controller remote client refused")
	}
	defer func() {
		closeContext, closeCancel := context.WithTimeout(context.Background(), time.Second)
		defer closeCancel()
		if err := client.close(closeContext); err != nil {
			t.Error("controller remote client close refused")
		}
	}()
	requestID := sha256.Sum256([]byte("w2cpay/schema56/command-remote-resolve/request/v1"))
	resolvedID := sha256.Sum256([]byte("w2cpay/schema56/command-remote-resolve/target/v1"))
	resolvedRequest := sha256.Sum256([]byte("w2cpay/schema56/command-remote-resolve/not-committed/v1"))
	request := schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
		Schema:               schema56PostgresExternalAdminPlaneProtocolWireSchema,
		Operation:            schema56PostgresExternalAdminPlaneProtocolWireResolve,
		RequestID:            hex.EncodeToString(requestID[:]),
		ResolveOperation:     schema56PostgresExternalAdminPlaneProtocolWireAcquireChange,
		ResolveRequestID:     hex.EncodeToString(resolvedID[:]),
		ResolveRequestSHA256: hex.EncodeToString(resolvedRequest[:]),
	}
	requestRaw, err := schema56PostgresExternalAdminPlaneProtocolWireMarshalRequest(request)
	if err != nil {
		t.Fatal("controller remote resolve request refused")
	}
	probeContext, probeCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer probeCancel()
	responseRaw, err := client.postCanonical(
		probeContext, schema56PostgresExternalAdminPlaneProtocolHTTPResolvePath, requestRaw,
	)
	if err != nil {
		t.Fatal("controller remote resolve transport refused")
	}
	response, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeResponse(responseRaw)
	if err != nil || response.Operation != schema56PostgresExternalAdminPlaneProtocolWireResolve ||
		response.RequestID != request.RequestID ||
		response.Disposition != schema56PostgresExternalAdminPlaneProtocolWireNotCommitted {
		t.Fatal("controller remote resolve response refused")
	}
	fmt.Println("SCHEMA56_CONTROLLER_COMMAND_REMOTE_COORDINATOR_RESOLVE_NOT_COMMITTED_OK|1")
}

func TestSchema56ControllerCommandAcquireFailStopProbe(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_PROBE_CONTROLLER_ACQUIRE_FAIL_STOP") !=
		"I_UNDERSTAND_THIS_CREATES_AND_FAIL_STOPS_ONE_DISPOSABLE_CHANGE_SESSION" {
		t.Skip("controller acquire/fail-stop probe opt-in absent")
	}
	if os.Geteuid() != 65532 {
		t.Fatal("controller acquire/fail-stop probe must run as UID 65532")
	}
	files, err := schema56PostgresExternalAdminPlaneProtocolControllerRemoteFilesFromEnvironmentCandidate(os.Environ())
	if err != nil {
		t.Fatal("controller probe files refused")
	}
	authorityRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		"/run/secrets/schema56_controller_external_authority_sha256", 65532, 66,
	)
	if err != nil {
		t.Fatal("controller probe authority file refused")
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(authorityRaw)
	authority, err := schema56PostgresExternalAdminPlaneParseRuntimeDigest(authorityRaw)
	if err != nil {
		t.Fatal("controller probe authority digest refused")
	}
	config, err := loadSchema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate(
		files, 65532, authority,
	)
	if err != nil {
		t.Fatal("controller probe config refused")
	}
	client, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(config.clientConfig)
	if err != nil {
		t.Fatal("controller probe client refused")
	}
	defer func() {
		closeContext, closeCancel := context.WithTimeout(context.Background(), time.Second)
		defer closeCancel()
		if err := client.close(closeContext); err != nil {
			t.Error("controller probe client close refused")
		}
	}()
	transport, err := schema56PostgresExternalAdminPlaneProtocolNewHTTPTransportCandidate(client, 10*time.Second, 3)
	if err != nil {
		t.Fatal("controller probe transport refused")
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	probeContext, probeCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer probeCancel()
	leaseContext, session, err := transport.acquireChangeLease(probeContext, selector)
	if err != nil || leaseContext == nil || session == nil {
		t.Fatal("controller probe change acquire refused")
	}
	evidence, err := session.leaseEvidence()
	if err != nil || schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		t.Fatal("controller probe lease evidence refused")
	}
	if err := session.failStop(probeContext); err != nil {
		t.Fatal("controller probe change fail-stop refused")
	}
	if leaseContext.Err() == nil || evidence.lifetime.isOpen() {
		t.Fatal("controller probe fail-stopped lease remained live")
	}
	fmt.Println("SCHEMA56_CONTROLLER_COMMAND_CHANGE_ACQUIRE_FAIL_STOP_OK|1")
}

func TestSchema56MigrationRuntimeAcquireFailStopProbe(t *testing.T) {
	if os.Getenv("W2CPAY_SCHEMA56_PROBE_MIGRATION_RUNTIME_ACQUIRE_FAIL_STOP") !=
		"I_UNDERSTAND_THIS_LOADS_THE_REAL_MIGRATION_RUNTIME_AND_FAIL_STOPS_ONE_DISPOSABLE_CHANGE_SESSION" {
		t.Skip("migration runtime acquire/fail-stop probe opt-in absent")
	}
	if os.Geteuid() != 65532 {
		t.Fatal("migration runtime acquire/fail-stop probe must run as UID 65532")
	}
	targetDatabaseRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerReadProtectedFileCandidate(
		schema56PostgresAdminPlaneMigrationCommandDatabaseURLSecretPathCandidate,
		65532,
		4096,
	)
	if err != nil {
		t.Fatal("migration runtime target database URL refused")
	}
	defer schema56PostgresExternalAdminPlaneWipeBytes(targetDatabaseRaw)
	probeContext, probeCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer probeCancel()
	runtime, err := newSchema56PostgresExternalAdminPlaneCurrentMigrationRuntimeCandidate(
		probeContext,
		string(targetDatabaseRaw),
	)
	if err != nil {
		t.Fatal("migration runtime construction refused")
	}
	closed := false
	defer func() {
		if !closed {
			_ = runtime.Close()
		}
	}()
	var callbackCalled bool
	var leaseContext context.Context
	var evidence schema56PostgresExternalAdminPlaneLeaseEvidence
	err = runtime.root.withExclusiveChangeLease(
		probeContext,
		runtime.selector,
		func(
			callbackContext context.Context,
			callbackEvidence schema56PostgresExternalAdminPlaneLeaseEvidence,
		) error {
			if callbackCalled || callbackContext == nil || callbackContext.Err() != nil ||
				schema56PostgresExternalAdminPlaneValidateLeaseEvidence(
					runtime.selector,
					callbackEvidence,
				) != nil {
				t.Fatal("migration runtime lease callback evidence refused")
			}
			callbackCalled = true
			leaseContext = callbackContext
			evidence = callbackEvidence
			return errSchema56PostgresExternalAdminPlaneMigrationRuntimeCandidate
		},
	)
	if err == nil || !callbackCalled || leaseContext == nil ||
		leaseContext.Err() == nil || evidence.lifetime == nil || evidence.lifetime.isOpen() {
		t.Fatal("migration runtime did not fail-stop the incomplete change lease")
	}
	if err := runtime.Close(); err != nil {
		t.Fatal("migration runtime close after fail-stop refused")
	}
	closed = true
	fmt.Println("SCHEMA56_MIGRATION_RUNTIME_CHANGE_ACQUIRE_FAIL_STOP_OK|1")
}

func writeSchema56HostAgentCommandFixtureFile(t *testing.T, path string, raw []byte) {
	t.Helper()
	writeSchema56CommandFixtureFile(t, path, raw, 0)
}

func writeSchema56CommandFixtureFile(t *testing.T, path string, raw []byte, ownerUID int) {
	t.Helper()
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, ownerUID, ownerUID); err != nil {
		t.Fatal(err)
	}
}
