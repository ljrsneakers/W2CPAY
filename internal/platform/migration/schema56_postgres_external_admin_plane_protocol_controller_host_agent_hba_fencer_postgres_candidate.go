package migration

import (
	"context"
	"crypto/sha256"
	"sync"

	"github.com/jackc/pgx/v5"
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAReplaceCandidate func(
	string,
	[]byte,
	uint32,
) ([sha256.Size]byte, error)

// pg_stat_activity cannot expose another backend's current_user. The host
// agent therefore cannot manufacture the complete five-session identity from
// a catalog snapshot. The source must synchronously reattest each
// already-pinned control session through its owning connection/capability. A
// production root service must reach that source through a separately
// authenticated cooperative channel.
type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorCandidate interface {
	attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
	) ([sha256.Size]byte, error)
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAFencerPostgresCandidate struct {
	databaseConfig  *pgx.ConnConfig
	selector        schema56PostgresExternalAdminPlaneSelector
	hbaFile         string
	hbaPolicy       []byte
	postgresUID     uint32
	replace         schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAReplaceCandidate
	controlSessions schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorCandidate
}

var _ schema56PostgresExternalAdminPlaneHBAFencer = (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAFencerPostgresCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAFencerPostgresCandidate(
	config schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate,
	replace schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAReplaceCandidate,
	controlSessions schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAFencerPostgresCandidate, error) {
	if config.databaseConfig == nil || config.manifest.HBAFile == "" || config.manifest.PostgresUID == 0 ||
		len(config.hbaPolicy) == 0 || sha256.Sum256(config.hbaPolicy) != config.selector.hbaPolicySHA256 || replace == nil ||
		schema56PostgresExternalAdminPlaneNilInterface(controlSessions) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAFencerPostgresCandidate{
		databaseConfig:  config.databaseConfig.Copy(),
		selector:        config.selector,
		hbaFile:         config.manifest.HBAFile,
		hbaPolicy:       append([]byte(nil), config.hbaPolicy...),
		postgresUID:     config.manifest.PostgresUID,
		replace:         replace,
		controlSessions: controlSessions,
	}, nil
}

func (fencer *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAFencerPostgresCandidate) closeExactHostAdmission(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	if fencer == nil || fencer.databaseConfig == nil || fencer.replace == nil || ctx == nil || ctx.Err() != nil ||
		selector != fencer.selector || schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil ||
		schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, credential) != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	connection, err := pgx.ConnectConfig(ctx, fencer.databaseConfig.Copy())
	if err != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer connection.Close(context.Background())
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestCredentialConnectionCandidate(
		ctx, connection, selector, fencer.databaseConfig.User,
	) != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	before, err := fencer.controlSessions.attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
		ctx, selector,
	)
	if err != nil || before != selector.controlSessionsSHA256 {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	replacedSHA256, err := fencer.replace(fencer.hbaFile, fencer.hbaPolicy, fencer.postgresUID)
	if err != nil || replacedSHA256 != selector.hbaPolicySHA256 {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReloadHBAAndObservePostgresCandidate(
		ctx, connection, selector, replacedSHA256, fencer.hbaFile,
	) != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	after, err := fencer.controlSessions.attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
		ctx, selector,
	)
	if err != nil || after != before || after != selector.controlSessionsSHA256 {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	receipt := schema56PostgresExternalAdminPlaneHBAFenceReceipt{
		credentialFenceSHA256: credential.factsSHA256,
		exactRosterSHA256:     evidence.exactRosterSHA256,
		hbaPolicySHA256:       evidence.hbaPolicySHA256,
		hbaPolicyVersion:      evidence.hbaPolicyVersion,
		hbaReloadSHA256:       evidence.hbaReloadSHA256,
		controlSessionsSHA256: evidence.controlSessionsSHA256,
		renewalSequence:       evidence.renewalSequence,
		admissionClosed:       true,
	}
	receipt.factsSHA256 = schema56PostgresExternalAdminPlaneHBAFenceReceiptSHA256(receipt)
	if schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(evidence, credential, receipt) != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return receipt, nil
}

type schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate struct {
	credential    *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFencerPostgresCandidate
	hba           *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAFencerPostgresCandidate
	expectedAdmin string

	adminMu             sync.Mutex
	adminConnection     *pgx.Conn
	adminSelector       schema56PostgresExternalAdminPlaneSelector
	adminLeaseFactsHash [sha256.Size]byte
}

const schema56PostgresExternalAdminPlaneProtocolControllerHostAdminControlSessionNameCandidate postgresControlSessionName = "host_admin"

var _ schema56PostgresExternalAdminPlaneProtocolControllerHostActuatorCandidate = (*schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate(
	config schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate,
	controlSessions schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate, error) {
	credential, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCredentialFencerPostgresCandidate(
		config.databaseConfig, config.credentialSource,
	)
	if err != nil {
		return nil, err
	}
	hba, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAFencerPostgresCandidate(
		config,
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReplaceHBALinuxCandidate,
		controlSessions,
	)
	if err != nil {
		return nil, err
	}
	if config.manifest.DatabaseAdminRole == "" || config.databaseConfig == nil ||
		config.databaseConfig.User != config.manifest.DatabaseAdminRole {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate{
		credential: credential, hba: hba, expectedAdmin: config.manifest.DatabaseAdminRole,
	}, nil
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate) fenceExactCredentialSet(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	if actuator == nil || actuator.credential == nil || ctx == nil || ctx.Err() != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	actuator.adminMu.Lock()
	defer actuator.adminMu.Unlock()
	if actuator.adminConnection != nil || actuator.expectedAdmin == "" ||
		actuator.credential.databaseConfig == nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		_ = actuator.closePinnedAdminSessionLockedCandidate()
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	connection, err := pgx.ConnectConfig(ctx, actuator.credential.databaseConfig.Copy())
	if err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	receipt, err := actuator.credential.fenceExactCredentialSetOnConnectionCandidate(
		ctx, selector, evidence, connection,
	)
	if err != nil || connection.IsClosed() {
		_ = connection.Close(context.Background())
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	actuator.adminConnection = connection
	actuator.adminSelector = selector
	actuator.adminLeaseFactsHash = evidence.factsSHA256
	identity, identityErr := actuator.pinnedAdminSessionIdentityLockedCandidate(ctx, selector, evidence)
	if identityErr != nil {
		_ = actuator.closePinnedAdminSessionLockedCandidate()
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	receipt.adminControlSession = identity
	receipt.adminSessionSHA256 = schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(identity)
	receipt.factsSHA256 = schema56PostgresExternalAdminPlaneCredentialFenceReceiptSHA256(receipt)
	if schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, receipt) != nil {
		_ = actuator.closePinnedAdminSessionLockedCandidate()
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return receipt, nil
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate) closeExactHostAdmission(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	if actuator == nil || actuator.hba == nil || ctx == nil || ctx.Err() != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	actuator.adminMu.Lock()
	defer actuator.adminMu.Unlock()
	if !actuator.hasPinnedAdminSessionCandidate(selector, evidence) ||
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestCredentialConnectionCandidate(
			ctx, actuator.adminConnection, selector, actuator.expectedAdmin,
		) != nil {
		_ = actuator.closePinnedAdminSessionLockedCandidate()
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	receipt, err := actuator.hba.closeExactHostAdmission(ctx, selector, evidence, credential)
	if err != nil {
		_ = actuator.closePinnedAdminSessionLockedCandidate()
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return receipt, nil
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate) attestRolePasswordsNullCandidate(
	ctx context.Context,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	if actuator == nil || ctx == nil || ctx.Err() != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	actuator.adminMu.Lock()
	defer actuator.adminMu.Unlock()
	if !actuator.hasPinnedAdminSessionCandidate(request.selector, evidence) ||
		(request.expectedAdminRole != "" && request.expectedAdminRole != actuator.expectedAdmin) ||
		evidence.phase != schema56PostgresAdminPlaneChanging || !evidence.admissionClosed {
		_ = actuator.closePinnedAdminSessionLockedCandidate()
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	connection := actuator.adminConnection
	request.expectedAdminRole = actuator.expectedAdmin
	attestation, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestRolePasswordsNullPostgresCandidate(
		ctx, connection, request,
	)
	if err != nil {
		_ = actuator.closePinnedAdminSessionLockedCandidate()
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return attestation, nil
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate) hasPinnedAdminSessionCandidate(
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) bool {
	return actuator != nil && actuator.adminConnection != nil && !actuator.adminConnection.IsClosed() &&
		actuator.adminSelector == selector &&
		actuator.adminLeaseFactsHash == evidence.factsSHA256 &&
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) == nil
}

// pinnedAdminSessionIdentityCandidate returns the exact live identity which a
// future stop-chain composition must add to the cluster-drain allowlist. It is
// deliberately available only while the root actuator owns the retained
// connection and reattests through that same connection; pg_stat_activity from
// another backend cannot prove current_user.
func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate) pinnedAdminSessionIdentityCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (postgresControlSessionIdentity, error) {
	if actuator == nil || ctx == nil || ctx.Err() != nil {
		return postgresControlSessionIdentity{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	actuator.adminMu.Lock()
	defer actuator.adminMu.Unlock()
	if !actuator.hasPinnedAdminSessionCandidate(selector, evidence) {
		return postgresControlSessionIdentity{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return actuator.pinnedAdminSessionIdentityLockedCandidate(ctx, selector, evidence)
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate) pinnedAdminSessionIdentityLockedCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (postgresControlSessionIdentity, error) {
	if actuator == nil || ctx == nil || ctx.Err() != nil ||
		!actuator.hasPinnedAdminSessionCandidate(selector, evidence) {
		return postgresControlSessionIdentity{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return actuator.pinnedAdminSessionIdentityForSelectorLockedCandidate(ctx, selector)
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate) pinnedAdminSessionIdentityForSelectorLockedCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
) (postgresControlSessionIdentity, error) {
	if actuator == nil || ctx == nil || ctx.Err() != nil ||
		actuator.adminConnection == nil || actuator.adminConnection.IsClosed() ||
		actuator.adminSelector != selector {
		return postgresControlSessionIdentity{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	identity := postgresControlSessionIdentity{
		Name: schema56PostgresExternalAdminPlaneProtocolControllerHostAdminControlSessionNameCandidate,
	}
	if actuator.adminConnection.QueryRow(ctx, `
WITH snapshot AS MATERIALIZED (
	SELECT pg_catalog.pg_stat_clear_snapshot()
), self AS MATERIALIZED (
	SELECT activity.pid, activity.backend_start, activity.application_name,
		activity.datid, activity.datname
	FROM pg_catalog.pg_stat_activity AS activity
	CROSS JOIN snapshot
	WHERE activity.pid = pg_catalog.pg_backend_pid()
	  AND activity.backend_type = 'client backend'
)
SELECT self.pid::integer, self.backend_start, self.application_name::text,
	session_user::text, current_user::text, self.datid::bigint,
	self.datname::text, control.system_identifier::text
FROM self
CROSS JOIN pg_catalog.pg_control_system() AS control
`).Scan(
		&identity.PID,
		&identity.BackendStart,
		&identity.ApplicationName,
		&identity.SessionUser,
		&identity.CurrentUser,
		&identity.DatabaseOID,
		&identity.DatabaseName,
		&identity.ClusterSystemIdentifier,
	) != nil || identity.PID <= 0 || identity.BackendStart.IsZero() ||
		identity.ApplicationName != "w2cpay/schema56-host-agent-credential-candidate" ||
		identity.SessionUser != actuator.expectedAdmin || identity.CurrentUser != actuator.expectedAdmin ||
		identity.DatabaseOID != selector.targetDatabaseOID || identity.DatabaseName != selector.targetDatabaseName ||
		identity.ClusterSystemIdentifier != selector.clusterSystemID {
		_ = actuator.closePinnedAdminSessionLockedCandidate()
		return postgresControlSessionIdentity{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	identity.BackendStart = identity.BackendStart.UTC()
	return identity, nil
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate) closePinnedAdminSessionCandidate() error {
	if actuator == nil {
		return nil
	}
	actuator.adminMu.Lock()
	defer actuator.adminMu.Unlock()
	if actuator.adminConnection == nil {
		return nil
	}
	return actuator.closePinnedAdminSessionLockedCandidate()
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate) closePinnedAdminSessionForLeaseCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) error {
	if actuator == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	actuator.adminMu.Lock()
	defer actuator.adminMu.Unlock()
	if actuator.adminConnection == nil {
		return nil
	}
	if actuator.adminSelector != selector || actuator.adminLeaseFactsHash != evidence.factsSHA256 {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return actuator.closePinnedAdminSessionLockedCandidate()
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerRootHostActuatorCandidate) closePinnedAdminSessionLockedCandidate() error {
	if actuator == nil || actuator.adminConnection == nil {
		return nil
	}
	err := actuator.adminConnection.Close(context.Background())
	actuator.adminConnection = nil
	actuator.adminSelector = schema56PostgresExternalAdminPlaneSelector{}
	actuator.adminLeaseFactsHash = [sha256.Size]byte{}
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return nil
}
