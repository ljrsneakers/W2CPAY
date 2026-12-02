package migration

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"sort"

	"github.com/jackc/pgx/v5"
)

const schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullDomainCandidate = "w2cpay:schema56:host-agent-role-password-null-attestation:v1\x00"

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullQueryerCandidate interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestorCandidate interface {
	attestRolePasswordsNullCandidate(
		context.Context,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
	) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error)
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate struct {
	selector           schema56PostgresExternalAdminPlaneSelector
	expectedAdminRole  string
	roleACLFenceSHA256 [sha256.Size]byte
	roles              []schema56PostgresRoleACLFenceRoleBinding
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate struct {
	selectorSHA256     [sha256.Size]byte
	clusterSystemID    string
	targetDatabaseOID  uint32
	targetDatabaseName string
	adminRole          string
	roleACLFenceSHA256 [sha256.Size]byte
	roleSetSHA256      [sha256.Size]byte
	roleCount          uint32
	factsSHA256        [sha256.Size]byte
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullPostgresAttestorCandidate struct {
	databaseConfig    *pgx.ConnConfig
	selector          schema56PostgresExternalAdminPlaneSelector
	expectedAdminRole string
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullPostgresAttestorCandidate(
	config schema56PostgresExternalAdminPlaneProtocolControllerHostAgentConfigCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullPostgresAttestorCandidate, error) {
	if config.databaseConfig == nil || config.databaseConfig.User == "" ||
		config.databaseConfig.User != config.manifest.DatabaseAdminRole ||
		schema56PostgresExternalAdminPlaneValidateSelector(config.selector) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullPostgresAttestorCandidate{
		databaseConfig: config.databaseConfig.Copy(), selector: config.selector,
		expectedAdminRole: config.manifest.DatabaseAdminRole,
	}, nil
}

func (attestor *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullPostgresAttestorCandidate) attestRolePasswordsNullCandidate(
	ctx context.Context,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	refused := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}
	if attestor == nil || attestor.databaseConfig == nil || ctx == nil || ctx.Err() != nil ||
		request.selector != attestor.selector ||
		(request.expectedAdminRole != "" && request.expectedAdminRole != attestor.expectedAdminRole) ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(request.selector, evidence) != nil ||
		evidence.phase != schema56PostgresAdminPlaneChanging || !evidence.admissionClosed {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	request.expectedAdminRole = attestor.expectedAdminRole
	connection, err := pgx.ConnectConfig(ctx, attestor.databaseConfig.Copy())
	if err != nil {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer connection.Close(context.Background())
	return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestRolePasswordsNullPostgresCandidate(
		ctx, connection, request,
	)
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
	selector schema56PostgresExternalAdminPlaneSelector,
	expectedAdminRole string,
	receipt schema56PostgresRoleACLFenceReceipt,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate, error) {
	refused := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate{}
	if schema56PostgresRoleACLFenceValidateReceipt(receipt) != nil ||
		schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		receipt.clusterSystemIdentifier != selector.clusterSystemID ||
		receipt.targetDatabaseOID != selector.targetDatabaseOID ||
		receipt.targetDatabaseName != selector.targetDatabaseName {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	roles := make([]schema56PostgresRoleACLFenceRoleBinding, 0, len(receipt.roleTruthRows))
	for _, row := range receipt.roleTruthRows {
		if row.ExpectedName == "" || row.ExpectedOID == 0 || row.MatchCount != 1 ||
			row.RoleName != row.ExpectedName || row.RoleOID != row.ExpectedOID {
			return refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		roles = append(roles, schema56PostgresRoleACLFenceRoleBinding{Name: row.ExpectedName, OID: row.ExpectedOID})
	}
	request := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate{
		selector: selector, expectedAdminRole: expectedAdminRole,
		roleACLFenceSHA256: receipt.factsSHA256, roles: roles,
	}
	canonical, _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalPasswordNullRolesCandidate(request)
	if err != nil {
		return refused, err
	}
	request.roles = canonical
	return request, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewPasswordNullRequestCandidate(
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	expectedAdminRole string,
	receipt schema56PostgresRoleACLFenceReceipt,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate,
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate, error) {
	refused := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate{}
	proofRequest, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestFromRoleACLReceiptCandidate(
		selector, expectedAdminRole, receipt,
	)
	if err != nil || schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return refused, proofRequest, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewPasswordNullRequestFromProofCandidate(
		evidence, proofRequest,
	)
	return request, proofRequest, err
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewPasswordNullRequestFromProofCandidate(
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	proofRequest schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate, error) {
	refused := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate{}
	if schema56PostgresExternalAdminPlaneValidateLeaseEvidence(proofRequest.selector, evidence) != nil {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	canonical, _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalPasswordNullRolesCandidate(proofRequest)
	if err != nil || !schema56PostgresRoleACLFenceBindingsEqual(proofRequest.roles, canonical) {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewBaseRequestCandidate(
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestPasswordNullCandidate,
		proofRequest.selector, evidence,
	)
	if err != nil {
		return refused, err
	}
	request.ExpectedAdminRole = proofRequest.expectedAdminRole
	request.RoleACLFenceSHA256 = hex.EncodeToString(proofRequest.roleACLFenceSHA256[:])
	request.Roles = make([]schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRoleCandidate, len(proofRequest.roles))
	for index, role := range proofRequest.roles {
		request.Roles[index] = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRoleCandidate{
			Name: role.Name, OID: role.OID,
		}
	}
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidateRequestCandidate(request) != nil {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return request, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullProofRequestCandidate(
	selector schema56PostgresExternalAdminPlaneSelector,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate, error) {
	refused := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate{}
	digest, err := hex.DecodeString(request.RoleACLFenceSHA256)
	if err != nil || len(digest) != sha256.Size {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	proofRequest := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate{
		selector: selector, expectedAdminRole: request.ExpectedAdminRole,
		roles: make([]schema56PostgresRoleACLFenceRoleBinding, len(request.Roles)),
	}
	copy(proofRequest.roleACLFenceSHA256[:], digest)
	for index, role := range request.Roles {
		proofRequest.roles[index] = schema56PostgresRoleACLFenceRoleBinding{Name: role.Name, OID: role.OID}
	}
	canonical, _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalPasswordNullRolesCandidate(proofRequest)
	if err != nil || !schema56PostgresRoleACLFenceBindingsEqual(proofRequest.roles, canonical) {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return proofRequest, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullWireRequestCandidate(
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate,
) error {
	selectorRaw, err := hex.DecodeString(request.SelectorHex)
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	selector, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(selectorRaw)
	if err != nil {
		return err
	}
	_, err = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullProofRequestCandidate(selector, request)
	return err
}

const schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullWireDomainCandidate = "w2cpay:schema56:host-agent-role-password-null-wire:v1"

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEncodePasswordNullAttestationCandidate(
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
	attestation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate,
) ([]byte, error) {
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(request, attestation) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	w := &schema56PostgresExternalAdminPlaneProtocolWireFactWriter{}
	w.domain(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullWireDomainCandidate)
	w.digest(attestation.selectorSHA256)
	w.stringValue(attestation.clusterSystemID)
	w.uint32Value(attestation.targetDatabaseOID)
	w.stringValue(attestation.targetDatabaseName)
	w.stringValue(attestation.adminRole)
	w.digest(attestation.roleACLFenceSHA256)
	w.digest(attestation.roleSetSHA256)
	w.uint32Value(attestation.roleCount)
	w.digest(attestation.factsSHA256)
	return w.seal(), nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentDecodePasswordNullAttestationCandidate(
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
	raw []byte,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	var attestation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate
	r, err := schema56PostgresExternalAdminPlaneProtocolWireNewFactReader(raw)
	if err != nil || r.domain(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullWireDomainCandidate) != nil {
		return attestation, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	if attestation.selectorSHA256, err = r.digest(); err != nil {
		return attestation, err
	}
	if attestation.clusterSystemID, err = r.stringValue(); err != nil {
		return attestation, err
	}
	if attestation.targetDatabaseOID, err = r.uint32Value(); err != nil {
		return attestation, err
	}
	if attestation.targetDatabaseName, err = r.stringValue(); err != nil {
		return attestation, err
	}
	if attestation.adminRole, err = r.stringValue(); err != nil {
		return attestation, err
	}
	if attestation.roleACLFenceSHA256, err = r.digest(); err != nil {
		return attestation, err
	}
	if attestation.roleSetSHA256, err = r.digest(); err != nil {
		return attestation, err
	}
	if attestation.roleCount, err = r.uint32Value(); err != nil {
		return attestation, err
	}
	if attestation.factsSHA256, err = r.digest(); err != nil {
		return attestation, err
	}
	if r.finish() != nil ||
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(request, attestation) != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return attestation, nil
}

// This is a read-only privileged primitive for the separately operated host
// agent. It deliberately cannot be satisfied by pg_roles: only exact pg_authid
// NULLs observed through the independently configured PostgreSQL administrator
// become evidence. It performs no role mutation and grants no migration or
// re-admission authority.
func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestRolePasswordsNullPostgresCandidate(
	ctx context.Context,
	queryer schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullQueryerCandidate,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	refused := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}
	roles, roleSetSHA256, err :=
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalPasswordNullRolesCandidate(request)
	if err != nil || ctx == nil || ctx.Err() != nil || queryer == nil {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	var clusterSystemID, databaseName, sessionUser, currentUser string
	var databaseOID uint32
	var serverVersion int
	var superuser, createRole, recovery, readOnly bool
	if queryer.QueryRow(ctx, `
SELECT control.system_identifier::text,
       database.oid::bigint,
       pg_catalog.current_database(),
       session_user::text,
       current_user::text,
       role_state.rolsuper,
       role_state.rolcreaterole,
       pg_catalog.pg_is_in_recovery(),
       pg_catalog.current_setting('transaction_read_only', false)::boolean,
       pg_catalog.current_setting('server_version_num', false)::integer
FROM pg_catalog.pg_control_system() AS control
JOIN pg_catalog.pg_database AS database
  ON database.datname = pg_catalog.current_database()
JOIN pg_catalog.pg_roles AS role_state
  ON role_state.rolname = session_user
`).Scan(
		&clusterSystemID, &databaseOID, &databaseName, &sessionUser, &currentUser,
		&superuser, &createRole, &recovery, &readOnly, &serverVersion,
	) != nil || clusterSystemID != request.selector.clusterSystemID ||
		databaseOID != request.selector.targetDatabaseOID ||
		databaseName != request.selector.targetDatabaseName ||
		sessionUser != request.expectedAdminRole || currentUser != request.expectedAdminRole ||
		!superuser || !createRole || recovery || readOnly || serverVersion/10_000 != 16 {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	names := make([]string, len(roles))
	oids := make([]int64, len(roles))
	for index, role := range roles {
		names[index] = role.Name
		oids[index] = int64(role.OID)
	}
	var expectedCount, identityCount, passwordNullCount int64
	if queryer.QueryRow(ctx, `
WITH expected(role_name, role_oid) AS (
  SELECT names.role_name, oids.role_oid
  FROM pg_catalog.unnest($1::text[]) WITH ORDINALITY
       AS names(role_name, position)
  JOIN pg_catalog.unnest($2::bigint[]) WITH ORDINALITY
       AS oids(role_oid, position)
    USING (position)
)
SELECT pg_catalog.count(*)::bigint,
       pg_catalog.count(*) FILTER (
         WHERE role_state.oid::bigint = expected.role_oid
       )::bigint,
       pg_catalog.count(*) FILTER (
         WHERE role_state.oid::bigint = expected.role_oid
           AND auth.rolpassword IS NULL
       )::bigint
FROM expected
LEFT JOIN pg_catalog.pg_roles AS role_state
  ON role_state.rolname = expected.role_name
LEFT JOIN pg_catalog.pg_authid AS auth
  ON auth.oid = role_state.oid
`, names, oids).Scan(&expectedCount, &identityCount, &passwordNullCount) != nil ||
		expectedCount != int64(len(roles)) || identityCount != expectedCount ||
		passwordNullCount != expectedCount {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	attestation := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{
		selectorSHA256:     schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullSelectorSHA256Candidate(request.selector),
		clusterSystemID:    clusterSystemID,
		targetDatabaseOID:  databaseOID,
		targetDatabaseName: databaseName,
		adminRole:          request.expectedAdminRole,
		roleACLFenceSHA256: request.roleACLFenceSHA256,
		roleSetSHA256:      roleSetSHA256,
		roleCount:          uint32(len(roles)),
	}
	attestation.factsSHA256 =
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationSHA256Candidate(attestation)
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
		request, attestation,
	) != nil {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return attestation, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalPasswordNullRolesCandidate(
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) ([]schema56PostgresRoleACLFenceRoleBinding, [sha256.Size]byte, error) {
	refused := [sha256.Size]byte{}
	minimumRoles := 1 + 2 + 19 + len(schema56FixedWriterLoginInventory())
	if schema56PostgresExternalAdminPlaneValidateSelector(request.selector) != nil ||
		(request.expectedAdminRole != "" &&
			!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(request.expectedAdminRole)) ||
		request.roleACLFenceSHA256 == ([sha256.Size]byte{}) ||
		len(request.roles) < minimumRoles || len(request.roles) > 128 {
		return nil, refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	roles := append([]schema56PostgresRoleACLFenceRoleBinding(nil), request.roles...)
	sort.Slice(roles, func(i, j int) bool {
		if roles[i].Name != roles[j].Name {
			return roles[i].Name < roles[j].Name
		}
		return roles[i].OID < roles[j].OID
	})
	seenOID := make(map[uint32]struct{}, len(roles))
	migrationOwnerSeen := false
	digest := sha256.New()
	_, _ = digest.Write([]byte("w2cpay:schema56:host-agent-role-password-null-role-set:v1\x00"))
	for index, role := range roles {
		if role.Name == "" || role.OID == 0 ||
			!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(role.Name) ||
			(request.expectedAdminRole != "" && role.Name == request.expectedAdminRole) ||
			(index > 0 && roles[index-1].Name == role.Name) {
			return nil, refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		if _, duplicate := seenOID[role.OID]; duplicate {
			return nil, refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		seenOID[role.OID] = struct{}{}
		migrationOwnerSeen = migrationOwnerSeen || role.Name == schema56PostgresExpectedMigrationRole
		schema56PostgresExternalAdminPlaneWriteString(digest, role.Name)
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullWriteUint32Candidate(digest, role.OID)
	}
	if !migrationOwnerSeen {
		return nil, refused, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullWriteUint32Candidate(digest, uint32(len(roles)))
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return roles, result, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullAttestationCandidate(
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
	attestation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate,
) error {
	roles, roleSetSHA256, err :=
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalPasswordNullRolesCandidate(request)
	if err != nil || attestation.clusterSystemID != request.selector.clusterSystemID ||
		attestation.selectorSHA256 != schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullSelectorSHA256Candidate(request.selector) ||
		attestation.targetDatabaseOID != request.selector.targetDatabaseOID ||
		attestation.targetDatabaseName != request.selector.targetDatabaseName ||
		attestation.adminRole == "" ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(attestation.adminRole) ||
		(request.expectedAdminRole != "" && attestation.adminRole != request.expectedAdminRole) ||
		attestation.roleACLFenceSHA256 != request.roleACLFenceSHA256 ||
		attestation.roleSetSHA256 != roleSetSHA256 ||
		attestation.roleCount != uint32(len(roles)) ||
		attestation.factsSHA256 == ([sha256.Size]byte{}) ||
		attestation.factsSHA256 !=
			schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationSHA256Candidate(attestation) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationSHA256Candidate(
	attestation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate,
) [sha256.Size]byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullDomainCandidate))
	_, _ = digest.Write(attestation.selectorSHA256[:])
	schema56PostgresExternalAdminPlaneWriteString(digest, attestation.clusterSystemID)
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullWriteUint32Candidate(digest, attestation.targetDatabaseOID)
	schema56PostgresExternalAdminPlaneWriteString(digest, attestation.targetDatabaseName)
	schema56PostgresExternalAdminPlaneWriteString(digest, attestation.adminRole)
	_, _ = digest.Write(attestation.roleACLFenceSHA256[:])
	_, _ = digest.Write(attestation.roleSetSHA256[:])
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullWriteUint32Candidate(digest, attestation.roleCount)
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullSelectorSHA256Candidate(
	selector schema56PostgresExternalAdminPlaneSelector,
) [sha256.Size]byte {
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		return [sha256.Size]byte{}
	}
	return sha256.Sum256(raw)
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullWriteUint32Candidate(
	digest hash.Hash,
	value uint32,
) {
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], value)
	_, _ = digest.Write(raw[:])
}
