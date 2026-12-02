package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"
)

const schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationMaxTTL = 2 * time.Minute

const (
	schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutySecurity uint8 = iota + 1
	schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutyOperations
)

var errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorization = errors.New(
	"schema56 PostgreSQL admin-plane process-death SQL action authorization refused",
)

type schema56PostgresAdminPlaneProcessDeathSQLAction uint8

const (
	schema56PostgresAdminPlaneProcessDeathSQLActionRunFromStopped55 schema56PostgresAdminPlaneProcessDeathSQLAction = iota + 1
	schema56PostgresAdminPlaneProcessDeathSQLActionReplayFromDirty56Absent
	schema56PostgresAdminPlaneProcessDeathSQLActionRepairCleanMarkerFromDirty56Exact
)

type schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest struct {
	selectorSHA256           [sha256.Size]byte
	stoppedReceiptSHA256     [sha256.Size]byte
	manifestSHA256           [sha256.Size]byte
	observationSHA256        [sha256.Size]byte
	action                   schema56PostgresAdminPlaneProcessDeathSQLAction
	requestID                [sha256.Size]byte
	nonce                    [sha256.Size]byte
	requesterPrincipalSHA256 [sha256.Size]byte
	requestedAtUnix          uint64
	expiresAtUnix            uint64
	factsSHA256              [sha256.Size]byte
}

type schema56PostgresAdminPlaneProcessDeathSQLActionApproval struct {
	duty                    uint8
	requestFactsSHA256      [sha256.Size]byte
	approverPrincipalSHA256 [sha256.Size]byte
	approvalEvidenceSHA256  [sha256.Size]byte
	approvedAtUnix          uint64
	expiresAtUnix           uint64
	factsSHA256             [sha256.Size]byte
}

type schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence struct {
	requestFactsSHA256       [sha256.Size]byte
	observationSHA256        [sha256.Size]byte
	action                   schema56PostgresAdminPlaneProcessDeathSQLAction
	authorizationID          [sha256.Size]byte
	requesterPrincipalSHA256 [sha256.Size]byte
	consumerPrincipalSHA256  [sha256.Size]byte
	securityApproval         schema56PostgresAdminPlaneProcessDeathSQLActionApproval
	operationsApproval       schema56PostgresAdminPlaneProcessDeathSQLActionApproval
	operatorSetSHA256        [sha256.Size]byte
	externalAuthoritySHA     [sha256.Size]byte
	consumedAtUnix           uint64
	expiresAtUnix            uint64
	admissionClosed          bool
	factsSHA256              [sha256.Size]byte
}

// Implementations must durably consume the exact request before invoking the
// callback. This authority is deliberately distinct from observation and
// control-session termination authority.
type schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationAuthority interface {
	withAuthorizedProcessDeathSQLAction(
		context.Context,
		schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
		func(context.Context, schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence) error,
	) error
}

func schema56PostgresAdminPlaneProcessDeathSQLActionForObservation(
	observation schema56PostgresAdminPlaneProcessDeathObservation,
) (schema56PostgresAdminPlaneProcessDeathSQLAction, error) {
	switch observation.recoveryHold {
	case schema56PostgresAdminPlaneProcessDeathHoldRetrySchema56FromStopped55RequiresNewAuthorization:
		return schema56PostgresAdminPlaneProcessDeathSQLActionRunFromStopped55, nil
	case schema56PostgresAdminPlaneProcessDeathHoldReplaySchema56SQLRequiresNewAuthorization:
		return schema56PostgresAdminPlaneProcessDeathSQLActionReplayFromDirty56Absent, nil
	case schema56PostgresAdminPlaneProcessDeathHoldRepairClean56MarkerRequiresNewAuthorization:
		return schema56PostgresAdminPlaneProcessDeathSQLActionRepairCleanMarkerFromDirty56Exact, nil
	default:
		return 0, errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorization
	}
}

func newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest(
	selector schema56PostgresExternalAdminPlaneSelector,
	manifest schema56PostgresAdminPlaneCrashManifest,
	observation schema56PostgresAdminPlaneProcessDeathObservation,
	action schema56PostgresAdminPlaneProcessDeathSQLAction,
	requestID [sha256.Size]byte,
	nonce [sha256.Size]byte,
	requesterPrincipalSHA256 [sha256.Size]byte,
	requestedAt time.Time,
	expiresAt time.Time,
) (schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest, error) {
	requestedUnix, expiresUnix := requestedAt.Unix(), expiresAt.Unix()
	wantAction, actionErr := schema56PostgresAdminPlaneProcessDeathSQLActionForObservation(observation)
	if schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresAdminPlaneValidateProcessDeathObservation(observation, manifest) != nil ||
		observation.key.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(selector) ||
		observation.key.manifestSHA256 != manifest.factsSHA256 ||
		actionErr != nil || action != wantAction || requestID == ([sha256.Size]byte{}) ||
		nonce == ([sha256.Size]byte{}) || requesterPrincipalSHA256 == ([sha256.Size]byte{}) ||
		requestedUnix <= 0 || expiresUnix <= requestedUnix ||
		time.Duration(expiresUnix-requestedUnix)*time.Second >
			schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationMaxTTL {
		return schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest{},
			errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorization
	}
	request := schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest{
		selectorSHA256:       schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
		stoppedReceiptSHA256: observation.key.stoppedReceiptSHA256,
		manifestSHA256:       manifest.factsSHA256,
		observationSHA256:    schema56PostgresAdminPlaneProcessDeathSQLActionConditionSHA256(observation),
		action:               action, requestID: requestID, nonce: nonce,
		requesterPrincipalSHA256: requesterPrincipalSHA256,
		requestedAtUnix:          uint64(requestedUnix), expiresAtUnix: uint64(expiresUnix),
	}
	request.factsSHA256 = schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequestSHA256(request)
	return request, nil
}

func schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationRequest(
	request schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
	selector schema56PostgresExternalAdminPlaneSelector,
	manifest schema56PostgresAdminPlaneCrashManifest,
	observation schema56PostgresAdminPlaneProcessDeathObservation,
	now time.Time,
) error {
	wantAction, actionErr := schema56PostgresAdminPlaneProcessDeathSQLActionForObservation(observation)
	nowUnix := now.Unix()
	if nowUnix <= 0 || schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		schema56PostgresAdminPlaneValidateProcessDeathObservation(observation, manifest) != nil ||
		actionErr != nil || request.action != wantAction ||
		request.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(selector) ||
		request.stoppedReceiptSHA256 != observation.key.stoppedReceiptSHA256 ||
		request.manifestSHA256 != manifest.factsSHA256 ||
		request.observationSHA256 != schema56PostgresAdminPlaneProcessDeathSQLActionConditionSHA256(observation) ||
		request.requestID == ([sha256.Size]byte{}) || request.nonce == ([sha256.Size]byte{}) ||
		request.requesterPrincipalSHA256 == ([sha256.Size]byte{}) ||
		request.requestedAtUnix == 0 || request.expiresAtUnix <= request.requestedAtUnix ||
		request.expiresAtUnix-request.requestedAtUnix >
			uint64(schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationMaxTTL/time.Second) ||
		uint64(nowUnix) < request.requestedAtUnix || uint64(nowUnix) >= request.expiresAtUnix ||
		request.factsSHA256 != schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequestSHA256(request) {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorization
	}
	return nil
}

func newSchema56PostgresAdminPlaneProcessDeathSQLActionApproval(
	request schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
	duty uint8,
	approverPrincipalSHA256 [sha256.Size]byte,
	approvalEvidenceSHA256 [sha256.Size]byte,
	approvedAt time.Time,
	expiresAt time.Time,
) (schema56PostgresAdminPlaneProcessDeathSQLActionApproval, error) {
	approvedUnix, expiresUnix := approvedAt.Unix(), expiresAt.Unix()
	if (duty != schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutySecurity &&
		duty != schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutyOperations) ||
		request.factsSHA256 == ([sha256.Size]byte{}) ||
		approverPrincipalSHA256 == ([sha256.Size]byte{}) ||
		approvalEvidenceSHA256 == ([sha256.Size]byte{}) || approvedUnix <= 0 ||
		uint64(approvedUnix) < request.requestedAtUnix || expiresUnix <= approvedUnix ||
		uint64(expiresUnix) > request.expiresAtUnix {
		return schema56PostgresAdminPlaneProcessDeathSQLActionApproval{},
			errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorization
	}
	approval := schema56PostgresAdminPlaneProcessDeathSQLActionApproval{
		duty: duty, requestFactsSHA256: request.factsSHA256,
		approverPrincipalSHA256: approverPrincipalSHA256,
		approvalEvidenceSHA256:  approvalEvidenceSHA256,
		approvedAtUnix:          uint64(approvedUnix), expiresAtUnix: uint64(expiresUnix),
	}
	approval.factsSHA256 = schema56PostgresAdminPlaneProcessDeathSQLActionApprovalSHA256(approval)
	return approval, nil
}

func newSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence(
	request schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
	authorizationID [sha256.Size]byte,
	consumerPrincipalSHA256 [sha256.Size]byte,
	securityApproval schema56PostgresAdminPlaneProcessDeathSQLActionApproval,
	operationsApproval schema56PostgresAdminPlaneProcessDeathSQLActionApproval,
	externalAuthoritySHA [sha256.Size]byte,
	consumedAt time.Time,
	admissionClosed bool,
) (schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence, error) {
	evidence := schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence{
		requestFactsSHA256: request.factsSHA256,
		observationSHA256:  request.observationSHA256, action: request.action,
		authorizationID:          authorizationID,
		requesterPrincipalSHA256: request.requesterPrincipalSHA256,
		consumerPrincipalSHA256:  consumerPrincipalSHA256,
		securityApproval:         securityApproval, operationsApproval: operationsApproval,
		externalAuthoritySHA: externalAuthoritySHA,
		consumedAtUnix:       uint64(consumedAt.Unix()), expiresAtUnix: request.expiresAtUnix,
		admissionClosed: admissionClosed,
	}
	evidence.operatorSetSHA256 = schema56PostgresAdminPlaneProcessDeathSQLActionOperatorSetSHA256(evidence)
	evidence.factsSHA256 = schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidenceSHA256(evidence)
	if schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationEvidence(
		request, evidence, consumedAt,
	) != nil {
		return schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence{},
			errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorization
	}
	return evidence, nil
}

func schema56PostgresAdminPlaneValidateProcessDeathSQLActionAuthorizationEvidence(
	request schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
	evidence schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
	now time.Time,
) error {
	nowUnix := now.Unix()
	if nowUnix <= 0 || evidence.requestFactsSHA256 != request.factsSHA256 ||
		evidence.observationSHA256 != request.observationSHA256 || evidence.action != request.action ||
		evidence.authorizationID == ([sha256.Size]byte{}) ||
		evidence.requesterPrincipalSHA256 != request.requesterPrincipalSHA256 ||
		evidence.consumerPrincipalSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresAdminPlaneValidateProcessDeathSQLActionApproval(
			request, evidence.securityApproval,
			schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutySecurity,
			uint64(nowUnix), evidence.consumedAtUnix,
		) != nil ||
		schema56PostgresAdminPlaneValidateProcessDeathSQLActionApproval(
			request, evidence.operationsApproval,
			schema56PostgresAdminPlaneProcessDeathSQLActionApprovalDutyOperations,
			uint64(nowUnix), evidence.consumedAtUnix,
		) != nil ||
		!schema56PostgresAdminPlaneProcessDeathSQLActionPrincipalsDistinct(evidence) ||
		evidence.securityApproval.approvalEvidenceSHA256 == evidence.operationsApproval.approvalEvidenceSHA256 ||
		evidence.operatorSetSHA256 != schema56PostgresAdminPlaneProcessDeathSQLActionOperatorSetSHA256(evidence) ||
		evidence.externalAuthoritySHA == ([sha256.Size]byte{}) ||
		evidence.consumedAtUnix < request.requestedAtUnix ||
		evidence.consumedAtUnix > uint64(nowUnix) || evidence.expiresAtUnix != request.expiresAtUnix ||
		uint64(nowUnix) >= evidence.expiresAtUnix || !evidence.admissionClosed ||
		evidence.factsSHA256 != schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidenceSHA256(evidence) {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorization
	}
	return nil
}

func schema56PostgresAdminPlaneValidateProcessDeathSQLActionApproval(
	request schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
	approval schema56PostgresAdminPlaneProcessDeathSQLActionApproval,
	expectedDuty uint8,
	nowUnix uint64,
	consumedAtUnix uint64,
) error {
	if approval.duty != expectedDuty || approval.requestFactsSHA256 != request.factsSHA256 ||
		approval.approverPrincipalSHA256 == ([sha256.Size]byte{}) ||
		approval.approvalEvidenceSHA256 == ([sha256.Size]byte{}) ||
		approval.approvedAtUnix < request.requestedAtUnix || approval.approvedAtUnix > consumedAtUnix ||
		approval.expiresAtUnix > request.expiresAtUnix || approval.expiresAtUnix <= nowUnix ||
		approval.factsSHA256 != schema56PostgresAdminPlaneProcessDeathSQLActionApprovalSHA256(approval) {
		return errSchema56PostgresAdminPlaneProcessDeathSQLActionAuthorization
	}
	return nil
}

func schema56PostgresAdminPlaneProcessDeathSQLActionPrincipalsDistinct(
	evidence schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
) bool {
	requester := evidence.requesterPrincipalSHA256
	security := evidence.securityApproval.approverPrincipalSHA256
	operations := evidence.operationsApproval.approverPrincipalSHA256
	consumer := evidence.consumerPrincipalSHA256
	return requester != ([sha256.Size]byte{}) && security != ([sha256.Size]byte{}) &&
		operations != ([sha256.Size]byte{}) && consumer != ([sha256.Size]byte{}) &&
		requester != security && requester != operations && requester != consumer &&
		security != operations && security != consumer && operations != consumer
}

func schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequestSHA256(
	value schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationRequest,
) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, "w2cpay/schema56/admin-plane/process-death-sql-action-request/v1")
	_, _ = hash.Write(value.selectorSHA256[:])
	_, _ = hash.Write(value.stoppedReceiptSHA256[:])
	_, _ = hash.Write(value.manifestSHA256[:])
	_, _ = hash.Write(value.observationSHA256[:])
	_, _ = hash.Write([]byte{byte(value.action)})
	_, _ = hash.Write(value.requestID[:])
	_, _ = hash.Write(value.nonce[:])
	_, _ = hash.Write(value.requesterPrincipalSHA256[:])
	schema56PostgresAdminPlaneCrashWriteUint64(hash, value.requestedAtUnix)
	schema56PostgresAdminPlaneCrashWriteUint64(hash, value.expiresAtUnix)
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

// The SQL-action condition excludes the transient crash-owner ID and epoch so
// it can be compared after a fresh exclusive-owner acquisition. It still binds
// the external authority and every durable recovery/input fact. The coordinator
// separately validates the new owner evidence before any executor callback.
func schema56PostgresAdminPlaneProcessDeathSQLActionConditionSHA256(
	value schema56PostgresAdminPlaneProcessDeathObservation,
) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(
		hash, "w2cpay/schema56/admin-plane/process-death-sql-action-condition/v1",
	)
	_, _ = hash.Write(value.key.selectorSHA256[:])
	_, _ = hash.Write(value.key.stoppedReceiptSHA256[:])
	_, _ = hash.Write(value.key.manifestSHA256[:])
	_, _ = hash.Write([]byte{byte(value.hold), byte(value.phase)})
	schema56PostgresAdminPlaneCrashWriteUint64(hash, uint64(value.markerVersion))
	if value.markerDirty {
		_, _ = hash.Write([]byte{1})
	} else {
		_, _ = hash.Write([]byte{0})
	}
	_, _ = hash.Write(value.latestRecord.factsSHA256[:])
	_, _ = hash.Write(value.currentOwner.externalAuthoritySHA[:])
	_, _ = hash.Write([]byte{
		value.chainLength, byte(value.targetSQLState), byte(value.recoveryHold),
	})
	if value.admissionClosed {
		_, _ = hash.Write([]byte{1})
	} else {
		_, _ = hash.Write([]byte{0})
	}
	_, _ = hash.Write(value.targetCatalogSHA256[:])
	_, _ = hash.Write(value.targetAuthorizationSHA256[:])
	_, _ = hash.Write(value.targetBusinessSHA256[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresAdminPlaneProcessDeathSQLActionApprovalSHA256(
	value schema56PostgresAdminPlaneProcessDeathSQLActionApproval,
) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, "w2cpay/schema56/admin-plane/process-death-sql-action-approval/v1")
	_, _ = hash.Write([]byte{value.duty})
	_, _ = hash.Write(value.requestFactsSHA256[:])
	_, _ = hash.Write(value.approverPrincipalSHA256[:])
	_, _ = hash.Write(value.approvalEvidenceSHA256[:])
	schema56PostgresAdminPlaneCrashWriteUint64(hash, value.approvedAtUnix)
	schema56PostgresAdminPlaneCrashWriteUint64(hash, value.expiresAtUnix)
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresAdminPlaneProcessDeathSQLActionOperatorSetSHA256(
	value schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, "w2cpay/schema56/admin-plane/process-death-sql-action-operator-set/v1")
	_, _ = hash.Write(value.requestFactsSHA256[:])
	_, _ = hash.Write(value.requesterPrincipalSHA256[:])
	_, _ = hash.Write(value.securityApproval.approverPrincipalSHA256[:])
	_, _ = hash.Write(value.operationsApproval.approverPrincipalSHA256[:])
	_, _ = hash.Write(value.consumerPrincipalSHA256[:])
	_, _ = hash.Write(value.securityApproval.factsSHA256[:])
	_, _ = hash.Write(value.operationsApproval.factsSHA256[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidenceSHA256(
	value schema56PostgresAdminPlaneProcessDeathSQLActionAuthorizationEvidence,
) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, "w2cpay/schema56/admin-plane/process-death-sql-action-evidence/v1")
	_, _ = hash.Write(value.requestFactsSHA256[:])
	_, _ = hash.Write(value.observationSHA256[:])
	_, _ = hash.Write([]byte{byte(value.action)})
	_, _ = hash.Write(value.authorizationID[:])
	_, _ = hash.Write(value.requesterPrincipalSHA256[:])
	_, _ = hash.Write(value.consumerPrincipalSHA256[:])
	_, _ = hash.Write(value.securityApproval.factsSHA256[:])
	_, _ = hash.Write(value.operationsApproval.factsSHA256[:])
	_, _ = hash.Write(value.operatorSetSHA256[:])
	_, _ = hash.Write(value.externalAuthoritySHA[:])
	schema56PostgresAdminPlaneCrashWriteUint64(hash, value.consumedAtUnix)
	schema56PostgresAdminPlaneCrashWriteUint64(hash, value.expiresAtUnix)
	if value.admissionClosed {
		_, _ = hash.Write([]byte{1})
	} else {
		_, _ = hash.Write([]byte{0})
	}
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}
