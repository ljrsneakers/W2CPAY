package migration

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

var errSchema56PostgresExternalAdminPlaneCredentialHBA = errors.New(
	"schema56 PostgreSQL external credential and HBA fence is unresolved",
)

// schema56PostgresExternalAdminPlaneCredentialFenceReceipt is comparison-only
// evidence returned by the credential authority while the external lease is
// held. It grants no PostgreSQL, migration or re-admission capability.
type schema56PostgresExternalAdminPlaneCredentialFenceReceipt struct {
	deploymentRootSHA256 [sha256.Size]byte
	clusterSystemID      string
	targetDatabaseOID    uint32
	targetDatabaseName   string
	generation           uint64
	leaseID              [sha256.Size]byte
	controllerSHA256     [sha256.Size]byte
	issuerSHA256         [sha256.Size]byte
	credentialSetSHA256  [sha256.Size]byte
	aclWriterSetSHA256   [sha256.Size]byte
	adminControlSession  postgresControlSessionIdentity
	adminSessionSHA256   [sha256.Size]byte
	renewalSequence      uint64
	factsSHA256          [sha256.Size]byte
}

// schema56PostgresExternalAdminPlaneHBAFenceReceipt proves only that the exact
// closed-admission policy and reload observation were applied after the exact
// credential fence. There is intentionally no open-admission operation.
type schema56PostgresExternalAdminPlaneHBAFenceReceipt struct {
	credentialFenceSHA256 [sha256.Size]byte
	exactRosterSHA256     [sha256.Size]byte
	hbaPolicySHA256       [sha256.Size]byte
	hbaPolicyVersion      uint64
	hbaReloadSHA256       [sha256.Size]byte
	controlSessionsSHA256 [sha256.Size]byte
	renewalSequence       uint64
	admissionClosed       bool
	factsSHA256           [sha256.Size]byte
}

// schema56PostgresExternalAdminPlaneCredentialHBAReceipt binds the two fixed
// stages to the provider's independently supplied lease evidence. It is not a
// reusable lease, a migration receipt, or a re-admission token.
type schema56PostgresExternalAdminPlaneCredentialHBAReceipt struct {
	externalEvidenceSHA256 [sha256.Size]byte
	credentialFenceSHA256  [sha256.Size]byte
	hbaFenceSHA256         [sha256.Size]byte
	adminControlSession    postgresControlSessionIdentity
	adminSessionSHA256     [sha256.Size]byte
	factsSHA256            [sha256.Size]byte
}

type schema56PostgresExternalAdminPlaneCredentialFencer interface {
	fenceExactCredentialSet(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
	) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error)
}

type schema56PostgresExternalAdminPlaneHBAFencer interface {
	closeExactHostAdmission(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
	) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error)
}

// schema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate is an
// unregistered fixed-order contract. It can only be invoked inside the
// existing exclusive external-lease callback. Any uncertain stage returns no
// receipt; callers must remain fail stopped and must never compensate by
// restoring credentials or opening host admission.
type schema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate struct {
	credentialFencer schema56PostgresExternalAdminPlaneCredentialFencer
	hbaFencer        schema56PostgresExternalAdminPlaneHBAFencer
}

func newSchema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate(
	credentialFencer schema56PostgresExternalAdminPlaneCredentialFencer,
	hbaFencer schema56PostgresExternalAdminPlaneHBAFencer,
) (*schema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate, error) {
	if schema56PostgresExternalAdminPlaneNilInterface(credentialFencer) ||
		schema56PostgresExternalAdminPlaneNilInterface(hbaFencer) {
		return nil, errSchema56PostgresExternalAdminPlaneCredentialHBA
	}
	return &schema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate{
		credentialFencer: credentialFencer,
		hbaFencer:        hbaFencer,
	}, nil
}

func (executor *schema56PostgresExternalAdminPlaneCredentialHBAExecutorCandidate) execute(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialHBAReceipt, error) {
	if executor == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(executor.credentialFencer) ||
		schema56PostgresExternalAdminPlaneNilInterface(executor.hbaFencer) {
		return schema56PostgresExternalAdminPlaneCredentialHBAReceipt{},
			errSchema56PostgresExternalAdminPlaneCredentialHBA
	}

	credentialReceipt, err := executor.credentialFencer.fenceExactCredentialSet(
		ctx,
		selector,
		evidence,
	)
	if err != nil || schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(
		selector,
		evidence,
		credentialReceipt,
	) != nil {
		return schema56PostgresExternalAdminPlaneCredentialHBAReceipt{},
			errSchema56PostgresExternalAdminPlaneCredentialHBA
	}

	hbaReceipt, err := executor.hbaFencer.closeExactHostAdmission(
		ctx,
		selector,
		evidence,
		credentialReceipt,
	)
	if err != nil || schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(
		evidence,
		credentialReceipt,
		hbaReceipt,
	) != nil {
		return schema56PostgresExternalAdminPlaneCredentialHBAReceipt{},
			errSchema56PostgresExternalAdminPlaneCredentialHBA
	}

	receipt := schema56PostgresExternalAdminPlaneCredentialHBAReceipt{
		externalEvidenceSHA256: evidence.factsSHA256,
		credentialFenceSHA256:  credentialReceipt.factsSHA256,
		hbaFenceSHA256:         hbaReceipt.factsSHA256,
		adminControlSession:    credentialReceipt.adminControlSession,
		adminSessionSHA256:     credentialReceipt.adminSessionSHA256,
	}
	receipt.factsSHA256 = schema56PostgresExternalAdminPlaneCredentialHBAReceiptSHA256(receipt)
	if schema56PostgresExternalAdminPlaneValidateCredentialHBAReceipt(
		evidence,
		receipt,
	) != nil {
		return schema56PostgresExternalAdminPlaneCredentialHBAReceipt{},
			errSchema56PostgresExternalAdminPlaneCredentialHBA
	}
	return receipt, nil
}

func schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	receipt schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) error {
	if schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil ||
		receipt.clusterSystemID != evidence.clusterSystemID ||
		receipt.targetDatabaseOID != evidence.targetDatabaseOID ||
		receipt.targetDatabaseName != evidence.targetDatabaseName ||
		receipt.generation != evidence.generation ||
		receipt.renewalSequence != evidence.renewalSequence ||
		!schema56PostgresExternalAdminPlaneDigestEqual(receipt.deploymentRootSHA256, evidence.deploymentRootSHA256) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(receipt.leaseID, evidence.leaseID) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(receipt.controllerSHA256, evidence.controllerSHA256) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(receipt.issuerSHA256, evidence.issuerSHA256) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(receipt.credentialSetSHA256, evidence.credentialSetSHA256) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(receipt.aclWriterSetSHA256, evidence.aclWriterSetSHA256) ||
		schema56PostgresExternalAdminPlaneValidateOptionalHostAdminSessionCandidate(
			receipt.adminControlSession,
			receipt.adminSessionSHA256,
			evidence.clusterSystemID,
			evidence.targetDatabaseOID,
			evidence.targetDatabaseName,
		) != nil ||
		receipt.factsSHA256 != schema56PostgresExternalAdminPlaneCredentialFenceReceiptSHA256(receipt) {
		return errSchema56PostgresExternalAdminPlaneCredentialHBA
	}
	return nil
}

func schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credentialReceipt schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
	receipt schema56PostgresExternalAdminPlaneHBAFenceReceipt,
) error {
	if receipt.hbaPolicyVersion == 0 || !receipt.admissionClosed ||
		receipt.renewalSequence != evidence.renewalSequence ||
		!schema56PostgresExternalAdminPlaneDigestEqual(receipt.credentialFenceSHA256, credentialReceipt.factsSHA256) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(receipt.exactRosterSHA256, evidence.exactRosterSHA256) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(receipt.hbaPolicySHA256, evidence.hbaPolicySHA256) ||
		receipt.hbaPolicyVersion != evidence.hbaPolicyVersion ||
		!schema56PostgresExternalAdminPlaneDigestEqual(receipt.hbaReloadSHA256, evidence.hbaReloadSHA256) ||
		!schema56PostgresExternalAdminPlaneDigestEqual(receipt.controlSessionsSHA256, evidence.controlSessionsSHA256) ||
		receipt.factsSHA256 != schema56PostgresExternalAdminPlaneHBAFenceReceiptSHA256(receipt) {
		return errSchema56PostgresExternalAdminPlaneCredentialHBA
	}
	return nil
}

func schema56PostgresExternalAdminPlaneValidateCredentialHBAReceipt(
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	receipt schema56PostgresExternalAdminPlaneCredentialHBAReceipt,
) error {
	if !schema56PostgresExternalAdminPlaneDigestEqual(receipt.externalEvidenceSHA256, evidence.factsSHA256) ||
		receipt.credentialFenceSHA256 == ([sha256.Size]byte{}) ||
		receipt.hbaFenceSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateOptionalHostAdminSessionCandidate(
			receipt.adminControlSession,
			receipt.adminSessionSHA256,
			evidence.clusterSystemID,
			evidence.targetDatabaseOID,
			evidence.targetDatabaseName,
		) != nil ||
		receipt.factsSHA256 != schema56PostgresExternalAdminPlaneCredentialHBAReceiptSHA256(receipt) {
		return errSchema56PostgresExternalAdminPlaneCredentialHBA
	}
	return nil
}

func schema56PostgresExternalAdminPlaneCredentialFenceReceiptSHA256(
	receipt schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) [sha256.Size]byte {
	hash := sha256.New()
	var number [8]byte
	_, _ = hash.Write([]byte("w2cpay:schema56:external-admin-plane-credential-fence:v1\x00"))
	_, _ = hash.Write(receipt.deploymentRootSHA256[:])
	schema56PostgresExternalAdminPlaneWriteString(hash, receipt.clusterSystemID)
	binary.BigEndian.PutUint64(number[:], uint64(receipt.targetDatabaseOID))
	_, _ = hash.Write(number[:])
	schema56PostgresExternalAdminPlaneWriteString(hash, receipt.targetDatabaseName)
	binary.BigEndian.PutUint64(number[:], receipt.generation)
	_, _ = hash.Write(number[:])
	_, _ = hash.Write(receipt.leaseID[:])
	_, _ = hash.Write(receipt.controllerSHA256[:])
	_, _ = hash.Write(receipt.issuerSHA256[:])
	_, _ = hash.Write(receipt.credentialSetSHA256[:])
	_, _ = hash.Write(receipt.aclWriterSetSHA256[:])
	if receipt.adminSessionSHA256 != ([sha256.Size]byte{}) {
		schema56DatabaseConnectionFenceHashIdentity(
			func(value string) { schema56PostgresExternalAdminPlaneWriteString(hash, value) },
			func(value uint64) {
				binary.BigEndian.PutUint64(number[:], value)
				_, _ = hash.Write(number[:])
			},
			receipt.adminControlSession,
		)
		_, _ = hash.Write(receipt.adminSessionSHA256[:])
	}
	binary.BigEndian.PutUint64(number[:], receipt.renewalSequence)
	_, _ = hash.Write(number[:])
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

func schema56PostgresExternalAdminPlaneHBAFenceReceiptSHA256(
	receipt schema56PostgresExternalAdminPlaneHBAFenceReceipt,
) [sha256.Size]byte {
	hash := sha256.New()
	var number [8]byte
	_, _ = hash.Write([]byte("w2cpay:schema56:external-admin-plane-hba-fence:v1\x00"))
	_, _ = hash.Write(receipt.credentialFenceSHA256[:])
	_, _ = hash.Write(receipt.exactRosterSHA256[:])
	_, _ = hash.Write(receipt.hbaPolicySHA256[:])
	binary.BigEndian.PutUint64(number[:], receipt.hbaPolicyVersion)
	_, _ = hash.Write(number[:])
	_, _ = hash.Write(receipt.hbaReloadSHA256[:])
	_, _ = hash.Write(receipt.controlSessionsSHA256[:])
	binary.BigEndian.PutUint64(number[:], receipt.renewalSequence)
	_, _ = hash.Write(number[:])
	if receipt.admissionClosed {
		_, _ = hash.Write([]byte{1})
	} else {
		_, _ = hash.Write([]byte{0})
	}
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

func schema56PostgresExternalAdminPlaneCredentialHBAReceiptSHA256(
	receipt schema56PostgresExternalAdminPlaneCredentialHBAReceipt,
) [sha256.Size]byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte("w2cpay:schema56:external-admin-plane-credential-hba:v1\x00"))
	_, _ = hash.Write(receipt.externalEvidenceSHA256[:])
	_, _ = hash.Write(receipt.credentialFenceSHA256[:])
	_, _ = hash.Write(receipt.hbaFenceSHA256[:])
	if receipt.adminSessionSHA256 != ([sha256.Size]byte{}) {
		var number [8]byte
		schema56DatabaseConnectionFenceHashIdentity(
			func(value string) { schema56PostgresExternalAdminPlaneWriteString(hash, value) },
			func(value uint64) {
				binary.BigEndian.PutUint64(number[:], value)
				_, _ = hash.Write(number[:])
			},
			receipt.adminControlSession,
		)
		_, _ = hash.Write(receipt.adminSessionSHA256[:])
	}
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

func schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(
	identity postgresControlSessionIdentity,
) [sha256.Size]byte {
	hash := sha256.New()
	var number [8]byte
	_, _ = hash.Write([]byte("w2cpay:schema56:external-admin-plane-host-admin-session:v1\x00"))
	schema56DatabaseConnectionFenceHashIdentity(
		func(value string) { schema56PostgresExternalAdminPlaneWriteString(hash, value) },
		func(value uint64) {
			binary.BigEndian.PutUint64(number[:], value)
			_, _ = hash.Write(number[:])
		},
		identity,
	)
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

func schema56PostgresExternalAdminPlaneValidateOptionalHostAdminSessionCandidate(
	identity postgresControlSessionIdentity,
	digest [sha256.Size]byte,
	clusterSystemID string,
	targetDatabaseOID uint32,
	targetDatabaseName string,
) error {
	emptyIdentity := identity == (postgresControlSessionIdentity{})
	if emptyIdentity && digest == ([sha256.Size]byte{}) {
		return nil
	}
	if emptyIdentity || digest == ([sha256.Size]byte{}) ||
		identity.Name != schema56PostgresExternalAdminPlaneProtocolControllerHostAdminControlSessionNameCandidate ||
		identity.PID <= 0 || identity.BackendStart.IsZero() ||
		identity.ApplicationName != "w2cpay/schema56-host-agent-credential-candidate" ||
		identity.SessionUser == "" || identity.CurrentUser != identity.SessionUser ||
		!schema56DatabaseConnectionFenceIdentifierPattern.MatchString(identity.SessionUser) ||
		identity.DatabaseOID != targetDatabaseOID || identity.DatabaseName != targetDatabaseName ||
		identity.ClusterSystemIdentifier != clusterSystemID ||
		digest != schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(identity) {
		return errSchema56PostgresExternalAdminPlaneCredentialHBA
	}
	return nil
}
