package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"
)

const schema56PostgresExternalAdminPlaneProcessDeathAuthorizationMaxTTL = 5 * time.Minute

const (
	schema56PostgresProcessDeathApprovalDutySecurity uint8 = iota + 1
	schema56PostgresProcessDeathApprovalDutyOperations
)

var errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization = errors.New(
	"schema56 PostgreSQL external process-death observation authorization refused",
)

type schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest struct {
	selectorSHA256           [sha256.Size]byte
	stoppedReceiptSHA256     [sha256.Size]byte
	manifestSHA256           [sha256.Size]byte
	controlSessions          [5]postgresControlSessionIdentity
	terminateControlSessions bool
	requestID                [sha256.Size]byte
	nonce                    [sha256.Size]byte
	requesterPrincipalSHA256 [sha256.Size]byte
	requestedAtUnix          uint64
	expiresAtUnix            uint64
	factsSHA256              [sha256.Size]byte
}

type schema56PostgresExternalAdminPlaneProcessDeathApproval struct {
	duty                    uint8
	requestFactsSHA256      [sha256.Size]byte
	approverPrincipalSHA256 [sha256.Size]byte
	approvalEvidenceSHA256  [sha256.Size]byte
	approvedAtUnix          uint64
	expiresAtUnix           uint64
	factsSHA256             [sha256.Size]byte
}

// Evidence is callback-scoped proof that the external root atomically
// consumed one exact operator request. The root must persist consumption before
// invoking the callback and must never invoke it again for the same requestID.
type schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence struct {
	requestFactsSHA256       [sha256.Size]byte
	authorizationID          [sha256.Size]byte
	requesterPrincipalSHA256 [sha256.Size]byte
	consumerPrincipalSHA256  [sha256.Size]byte
	securityApproval         schema56PostgresExternalAdminPlaneProcessDeathApproval
	operationsApproval       schema56PostgresExternalAdminPlaneProcessDeathApproval
	operatorSetSHA256        [sha256.Size]byte
	externalAuthoritySHA     [sha256.Size]byte
	consumedAtUnix           uint64
	expiresAtUnix            uint64
	admissionClosed          bool
	factsSHA256              [sha256.Size]byte
}

type schema56PostgresExternalAdminPlaneProcessDeathAuthorizationAuthority interface {
	withAuthorizedProcessDeathObservation(
		context.Context,
		schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
		func(context.Context, schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence) error,
	) error
}

func newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest(
	selector schema56PostgresExternalAdminPlaneSelector,
	stoppedReceiptSHA256 [sha256.Size]byte,
	manifest schema56PostgresAdminPlaneCrashManifest,
	requestID [sha256.Size]byte,
	nonce [sha256.Size]byte,
	requesterPrincipalSHA256 [sha256.Size]byte,
	requestedAt time.Time,
	expiresAt time.Time,
	controlSessions ...postgresControlSessionIdentity,
) (schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest, error) {
	requestedUnix, expiresUnix := requestedAt.Unix(), expiresAt.Unix()
	if schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		stoppedReceiptSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil ||
		requestID == ([sha256.Size]byte{}) || nonce == ([sha256.Size]byte{}) ||
		requesterPrincipalSHA256 == ([sha256.Size]byte{}) ||
		requestedUnix <= 0 || expiresUnix <= requestedUnix ||
		(len(controlSessions) != 0 && len(controlSessions) != 5) ||
		time.Duration(expiresUnix-requestedUnix)*time.Second >
			schema56PostgresExternalAdminPlaneProcessDeathAuthorizationMaxTTL {
		return schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest{},
			errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization
	}
	request := schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest{
		selectorSHA256:           schema56PostgresAdminPlaneCrashSelectorSHA256(selector),
		stoppedReceiptSHA256:     stoppedReceiptSHA256,
		manifestSHA256:           manifest.factsSHA256,
		requestID:                requestID,
		nonce:                    nonce,
		requesterPrincipalSHA256: requesterPrincipalSHA256,
		requestedAtUnix:          uint64(requestedUnix),
		expiresAtUnix:            uint64(expiresUnix),
	}
	if len(controlSessions) == len(request.controlSessions) {
		if schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(
			selector, controlSessions,
		) != nil {
			return schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest{},
				errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization
		}
		copy(request.controlSessions[:], controlSessions)
		request.terminateControlSessions = true
	}
	request.factsSHA256 = schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequestSHA256(request)
	return request, nil
}

func schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationRequest(
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	selector schema56PostgresExternalAdminPlaneSelector,
	manifest schema56PostgresAdminPlaneCrashManifest,
	now time.Time,
) error {
	nowUnix := now.Unix()
	if schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil ||
		schema56PostgresAdminPlaneValidateCrashManifest(manifest) != nil || nowUnix <= 0 ||
		request.selectorSHA256 != schema56PostgresAdminPlaneCrashSelectorSHA256(selector) ||
		request.stoppedReceiptSHA256 == ([sha256.Size]byte{}) ||
		request.manifestSHA256 != manifest.factsSHA256 ||
		request.requestID == ([sha256.Size]byte{}) || request.nonce == ([sha256.Size]byte{}) ||
		request.requesterPrincipalSHA256 == ([sha256.Size]byte{}) ||
		request.requestedAtUnix == 0 || request.expiresAtUnix <= request.requestedAtUnix ||
		request.expiresAtUnix-request.requestedAtUnix >
			uint64(schema56PostgresExternalAdminPlaneProcessDeathAuthorizationMaxTTL/time.Second) ||
		(request.terminateControlSessions &&
			schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(
				selector, request.controlSessions[:],
			) != nil) ||
		(!request.terminateControlSessions && request.controlSessions !=
			([5]postgresControlSessionIdentity{})) ||
		uint64(nowUnix) < request.requestedAtUnix || uint64(nowUnix) >= request.expiresAtUnix ||
		request.factsSHA256 != schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequestSHA256(request) {
		return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization
	}
	return nil
}

// schema56PostgresExternalAdminPlaneProcessDeathTerminationRoster returns the
// exact pre-death five-session fingerprint only for a separately approved
// termination request. Observation-only authorizations deliberately carry no
// termination capability.
func schema56PostgresExternalAdminPlaneProcessDeathTerminationRoster(
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	selector schema56PostgresExternalAdminPlaneSelector,
) ([]postgresControlSessionIdentity, error) {
	if !request.terminateControlSessions ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(
			selector, request.controlSessions[:],
		) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization
	}
	return append([]postgresControlSessionIdentity(nil), request.controlSessions[:]...), nil
}

func newSchema56PostgresExternalAdminPlaneProcessDeathApproval(
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	duty uint8,
	approverPrincipalSHA256 [sha256.Size]byte,
	approvalEvidenceSHA256 [sha256.Size]byte,
	approvedAt time.Time,
	expiresAt time.Time,
) (schema56PostgresExternalAdminPlaneProcessDeathApproval, error) {
	approvedUnix, expiresUnix := approvedAt.Unix(), expiresAt.Unix()
	if (duty != schema56PostgresProcessDeathApprovalDutySecurity &&
		duty != schema56PostgresProcessDeathApprovalDutyOperations) ||
		request.factsSHA256 == ([sha256.Size]byte{}) ||
		approverPrincipalSHA256 == ([sha256.Size]byte{}) ||
		approvalEvidenceSHA256 == ([sha256.Size]byte{}) ||
		approvedUnix <= 0 || uint64(approvedUnix) < request.requestedAtUnix ||
		expiresUnix <= approvedUnix || uint64(expiresUnix) > request.expiresAtUnix {
		return schema56PostgresExternalAdminPlaneProcessDeathApproval{},
			errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization
	}
	approval := schema56PostgresExternalAdminPlaneProcessDeathApproval{
		duty:                    duty,
		requestFactsSHA256:      request.factsSHA256,
		approverPrincipalSHA256: approverPrincipalSHA256,
		approvalEvidenceSHA256:  approvalEvidenceSHA256,
		approvedAtUnix:          uint64(approvedUnix),
		expiresAtUnix:           uint64(expiresUnix),
	}
	approval.factsSHA256 = schema56PostgresExternalAdminPlaneProcessDeathApprovalSHA256(approval)
	return approval, nil
}

func newSchema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence(
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	authorizationID [sha256.Size]byte,
	consumerPrincipalSHA256 [sha256.Size]byte,
	securityApproval schema56PostgresExternalAdminPlaneProcessDeathApproval,
	operationsApproval schema56PostgresExternalAdminPlaneProcessDeathApproval,
	externalAuthoritySHA [sha256.Size]byte,
	consumedAt time.Time,
	admissionClosed bool,
) (schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence, error) {
	consumedUnix := consumedAt.Unix()
	evidence := schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence{
		requestFactsSHA256:       request.factsSHA256,
		authorizationID:          authorizationID,
		requesterPrincipalSHA256: request.requesterPrincipalSHA256,
		consumerPrincipalSHA256:  consumerPrincipalSHA256,
		securityApproval:         securityApproval,
		operationsApproval:       operationsApproval,
		externalAuthoritySHA:     externalAuthoritySHA,
		consumedAtUnix:           uint64(consumedUnix),
		expiresAtUnix:            request.expiresAtUnix,
		admissionClosed:          admissionClosed,
	}
	evidence.operatorSetSHA256 = schema56PostgresExternalAdminPlaneProcessDeathOperatorSetSHA256(evidence)
	evidence.factsSHA256 = schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidenceSHA256(evidence)
	if schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationEvidence(
		request, evidence, consumedAt,
	) != nil {
		return schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence{},
			errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization
	}
	return evidence, nil
}

func schema56PostgresExternalAdminPlaneValidateProcessDeathAuthorizationEvidence(
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	evidence schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence,
	now time.Time,
) error {
	nowUnix := now.Unix()
	if nowUnix <= 0 || evidence.requestFactsSHA256 != request.factsSHA256 ||
		evidence.authorizationID == ([sha256.Size]byte{}) ||
		evidence.requesterPrincipalSHA256 != request.requesterPrincipalSHA256 ||
		evidence.consumerPrincipalSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathApproval(
			request, evidence.securityApproval,
			schema56PostgresProcessDeathApprovalDutySecurity,
			uint64(nowUnix), evidence.consumedAtUnix,
		) != nil ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathApproval(
			request, evidence.operationsApproval,
			schema56PostgresProcessDeathApprovalDutyOperations,
			uint64(nowUnix), evidence.consumedAtUnix,
		) != nil ||
		!schema56PostgresExternalAdminPlaneProcessDeathPrincipalsDistinct(evidence) ||
		evidence.securityApproval.approvalEvidenceSHA256 ==
			evidence.operationsApproval.approvalEvidenceSHA256 ||
		evidence.operatorSetSHA256 !=
			schema56PostgresExternalAdminPlaneProcessDeathOperatorSetSHA256(evidence) ||
		evidence.externalAuthoritySHA == ([sha256.Size]byte{}) ||
		evidence.consumedAtUnix < request.requestedAtUnix ||
		evidence.consumedAtUnix > uint64(nowUnix) ||
		evidence.expiresAtUnix != request.expiresAtUnix ||
		uint64(nowUnix) >= evidence.expiresAtUnix || !evidence.admissionClosed ||
		evidence.factsSHA256 != schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidenceSHA256(evidence) {
		return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization
	}
	return nil
}

func schema56PostgresExternalAdminPlaneValidateProcessDeathApproval(
	request schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
	approval schema56PostgresExternalAdminPlaneProcessDeathApproval,
	expectedDuty uint8,
	nowUnix uint64,
	consumedAtUnix uint64,
) error {
	if approval.duty != expectedDuty || approval.requestFactsSHA256 != request.factsSHA256 ||
		approval.approverPrincipalSHA256 == ([sha256.Size]byte{}) ||
		approval.approvalEvidenceSHA256 == ([sha256.Size]byte{}) ||
		approval.approvedAtUnix < request.requestedAtUnix ||
		approval.approvedAtUnix > consumedAtUnix ||
		approval.expiresAtUnix > request.expiresAtUnix ||
		approval.expiresAtUnix <= nowUnix ||
		approval.factsSHA256 != schema56PostgresExternalAdminPlaneProcessDeathApprovalSHA256(approval) {
		return errSchema56PostgresExternalAdminPlaneProcessDeathAuthorization
	}
	return nil
}

func schema56PostgresExternalAdminPlaneProcessDeathPrincipalsDistinct(
	evidence schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence,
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

func schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequestSHA256(
	value schema56PostgresExternalAdminPlaneProcessDeathAuthorizationRequest,
) [sha256.Size]byte {
	hash := sha256.New()
	domain := "w2cpay/schema56/admin-plane/process-death-operator-request/v1"
	if value.terminateControlSessions {
		domain = "w2cpay/schema56/admin-plane/process-death-operator-request/v2-terminate-exact-controls"
	}
	schema56PostgresAdminPlaneCrashWriteString(hash, domain)
	_, _ = hash.Write(value.selectorSHA256[:])
	_, _ = hash.Write(value.stoppedReceiptSHA256[:])
	_, _ = hash.Write(value.manifestSHA256[:])
	if value.terminateControlSessions {
		controlSessionsSHA256 := schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(
			value.controlSessions[:],
		)
		_, _ = hash.Write(controlSessionsSHA256[:])
	}
	_, _ = hash.Write(value.requestID[:])
	_, _ = hash.Write(value.nonce[:])
	_, _ = hash.Write(value.requesterPrincipalSHA256[:])
	schema56PostgresAdminPlaneCrashWriteUint64(hash, value.requestedAtUnix)
	schema56PostgresAdminPlaneCrashWriteUint64(hash, value.expiresAtUnix)
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresExternalAdminPlaneProcessDeathApprovalSHA256(
	value schema56PostgresExternalAdminPlaneProcessDeathApproval,
) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, "w2cpay/schema56/admin-plane/process-death-approval/v1")
	_, _ = hash.Write([]byte{value.duty})
	_, _ = hash.Write(value.requestFactsSHA256[:])
	_, _ = hash.Write(value.approverPrincipalSHA256[:])
	_, _ = hash.Write(value.approvalEvidenceSHA256[:])
	schema56PostgresAdminPlaneCrashWriteUint64(hash, value.approvedAtUnix)
	schema56PostgresAdminPlaneCrashWriteUint64(hash, value.expiresAtUnix)
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresExternalAdminPlaneProcessDeathOperatorSetSHA256(
	value schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence,
) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, "w2cpay/schema56/admin-plane/process-death-operator-set/v2")
	_, _ = hash.Write(value.requestFactsSHA256[:])
	_, _ = hash.Write(value.requesterPrincipalSHA256[:])
	_, _ = hash.Write(value.securityApproval.approverPrincipalSHA256[:])
	_, _ = hash.Write(value.operationsApproval.approverPrincipalSHA256[:])
	_, _ = hash.Write(value.consumerPrincipalSHA256[:])
	_, _ = hash.Write(value.securityApproval.factsSHA256[:])
	_, _ = hash.Write(value.operationsApproval.factsSHA256[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash)
}

func schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidenceSHA256(
	value schema56PostgresExternalAdminPlaneProcessDeathAuthorizationEvidence,
) [sha256.Size]byte {
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, "w2cpay/schema56/admin-plane/process-death-operator-evidence/v2")
	_, _ = hash.Write(value.requestFactsSHA256[:])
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
