package migration

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"sync"
	"time"
)

var errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane controller host-agent candidate refused",
)

const (
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSchemaCandidate          = "w2cpay.schema56-controller-host-agent.v1"
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentMaximumFrameCandidate    = 32 << 10
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentHBAMaximumBytesCandidate = 256 << 10
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentOperationCandidate string

const (
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentFenceCredentialsCandidate   schema56PostgresExternalAdminPlaneProtocolControllerHostAgentOperationCandidate = "FENCE_CREDENTIALS"
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCloseAdmissionCandidate     schema56PostgresExternalAdminPlaneProtocolControllerHostAgentOperationCandidate = "CLOSE_ADMISSION"
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestPinnedAdminCandidate  schema56PostgresExternalAdminPlaneProtocolControllerHostAgentOperationCandidate = "ATTEST_PINNED_ADMIN_SESSION"
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentTerminateControlsCandidate  schema56PostgresExternalAdminPlaneProtocolControllerHostAgentOperationCandidate = "TERMINATE_CONTROL_SESSIONS"
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentClosePinnedAdminCandidate   schema56PostgresExternalAdminPlaneProtocolControllerHostAgentOperationCandidate = "CLOSE_PINNED_ADMIN_SESSION"
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestPasswordNullCandidate schema56PostgresExternalAdminPlaneProtocolControllerHostAgentOperationCandidate = "ATTEST_ROLE_PASSWORDS_NULL"
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPinnedAdminAttestorCandidate interface {
	pinnedAdminSessionIdentityCandidate(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
	) (postgresControlSessionIdentity, error)
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionTerminatorCandidate interface {
	terminateExactControlSessionsCandidate(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
		[]postgresControlSessionIdentity,
	) error
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPinnedAdminCloserCandidate interface {
	closePinnedAdminSessionForLeaseCandidate(
		context.Context,
		schema56PostgresExternalAdminPlaneSelector,
		schema56PostgresExternalAdminPlaneLeaseEvidence,
	) error
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRoleCandidate struct {
	Name string `json:"name"`
	OID  uint32 `json:"oid"`
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate struct {
	Schema               string                                                                          `json:"schema"`
	Operation            schema56PostgresExternalAdminPlaneProtocolControllerHostAgentOperationCandidate `json:"operation"`
	RequestID            string                                                                          `json:"request_id"`
	SelectorHex          string                                                                          `json:"selector_hex"`
	LeaseEvidenceHex     string                                                                          `json:"lease_evidence_hex"`
	CredentialReceiptHex string                                                                          `json:"credential_receipt_hex,omitempty"`
	ControlSessionsHex   string                                                                          `json:"control_sessions_hex,omitempty"`
	ExpectedAdminRole    string                                                                          `json:"expected_admin_role,omitempty"`
	RoleACLFenceSHA256   string                                                                          `json:"role_acl_fence_sha256,omitempty"`
	Roles                []schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRoleCandidate    `json:"roles,omitempty"`
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentResponseCandidate struct {
	Schema               string                                                                          `json:"schema"`
	Operation            schema56PostgresExternalAdminPlaneProtocolControllerHostAgentOperationCandidate `json:"operation"`
	RequestID            string                                                                          `json:"request_id"`
	RequestSHA256        string                                                                          `json:"request_sha256"`
	CredentialReceiptHex string                                                                          `json:"credential_receipt_hex,omitempty"`
	HBAReceiptHex        string                                                                          `json:"hba_receipt_hex,omitempty"`
	PinnedAdminHex       string                                                                          `json:"pinned_admin_session_hex,omitempty"`
	PasswordNullHex      string                                                                          `json:"password_null_attestation_hex,omitempty"`
	Refused              bool                                                                            `json:"refused"`
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentDialCandidate func(
	context.Context,
) (net.Conn, error)

// The controller-side actuator never receives host credentials, a PostgreSQL
// superuser DSN, or an HBA path. Those remain inside the separately privileged
// local host-agent. A fresh authenticated local connection is used for each
// effect so an uncertain connection can never be reused as authority.
type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate struct {
	dial schema56PostgresExternalAdminPlaneProtocolControllerHostAgentDialCandidate
}

var _ schema56PostgresExternalAdminPlaneProtocolControllerHostActuatorCandidate = (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate(
	dial schema56PostgresExternalAdminPlaneProtocolControllerHostAgentDialCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate, error) {
	if dial == nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate{dial: dial}, nil
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate) fenceExactCredentialSet(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewRequestCandidate(
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentFenceCredentialsCandidate,
		selector, evidence, schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}, err
	}
	response, err := actuator.roundTrip(ctx, request)
	if err != nil || response.Refused || response.HBAReceiptHex != "" ||
		response.PinnedAdminHex != "" || response.PasswordNullHex != "" {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	raw, err := hex.DecodeString(response.CredentialReceiptHex)
	if err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolWireDecodeCredentialReceipt(selector, evidence, raw)
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate) closeExactHostAdmission(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewRequestCandidate(
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCloseAdmissionCandidate,
		selector, evidence, credential,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{}, err
	}
	response, err := actuator.roundTrip(ctx, request)
	if err != nil || response.Refused || response.CredentialReceiptHex != "" ||
		response.PinnedAdminHex != "" || response.PasswordNullHex != "" {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	raw, err := hex.DecodeString(response.HBAReceiptHex)
	if err != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolWireDecodeHBAReceipt(evidence, credential, raw)
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate) attestExactRolePasswordsNull(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	roleACL schema56PostgresRoleACLFenceReceipt,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	request, proofRequest, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewPasswordNullRequestCandidate(
		selector, evidence, "", roleACL,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}, err
	}
	response, err := actuator.roundTrip(ctx, request)
	if err != nil || response.Refused || response.CredentialReceiptHex != "" ||
		response.HBAReceiptHex != "" || response.PinnedAdminHex != "" || response.PasswordNullHex == "" {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	raw, err := hex.DecodeString(response.PasswordNullHex)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentDecodePasswordNullAttestationCandidate(
		proofRequest, raw,
	)
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate) pinnedAdminSessionIdentityCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (postgresControlSessionIdentity, error) {
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewRequestCandidate(
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestPinnedAdminCandidate,
		selector, evidence, schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
	)
	if err != nil {
		return postgresControlSessionIdentity{}, err
	}
	response, err := actuator.roundTrip(ctx, request)
	if err != nil || response.Refused || response.CredentialReceiptHex != "" ||
		response.HBAReceiptHex != "" || response.PasswordNullHex != "" || response.PinnedAdminHex == "" {
		return postgresControlSessionIdentity{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	raw, err := hex.DecodeString(response.PinnedAdminHex)
	if err != nil {
		return postgresControlSessionIdentity{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolWireDecodePinnedAdminSessionCandidate(
		selector, evidence, raw,
	)
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate) terminateExactControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewBaseRequestCandidate(
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentTerminateControlsCandidate,
		selector, evidence,
	)
	if err != nil {
		return err
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeControlSessionsCandidate(
		selector, evidence, sessions,
	)
	if err != nil {
		return err
	}
	request.ControlSessionsHex = hex.EncodeToString(raw)
	response, err := actuator.roundTrip(ctx, request)
	if err != nil || response.Refused || response.CredentialReceiptHex != "" || response.HBAReceiptHex != "" ||
		response.PinnedAdminHex != "" || response.PasswordNullHex != "" {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return nil
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate) closePinnedAdminSessionForLeaseCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) error {
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewBaseRequestCandidate(
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentClosePinnedAdminCandidate,
		selector, evidence,
	)
	if err != nil {
		return err
	}
	response, err := actuator.roundTrip(ctx, request)
	if err != nil || response.Refused || response.CredentialReceiptHex != "" || response.HBAReceiptHex != "" ||
		response.PinnedAdminHex != "" || response.PasswordNullHex != "" {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return nil
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate) attestRolePasswordsNullCandidate(
	ctx context.Context,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	proofRequest schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewPasswordNullRequestFromProofCandidate(
		evidence, proofRequest,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}, err
	}
	response, err := actuator.roundTrip(ctx, request)
	if err != nil || response.Refused || response.CredentialReceiptHex != "" ||
		response.HBAReceiptHex != "" || response.PinnedAdminHex != "" || response.PasswordNullHex == "" {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	raw, err := hex.DecodeString(response.PasswordNullHex)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentDecodePasswordNullAttestationCandidate(
		proofRequest, raw,
	)
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentActuatorCandidate) roundTrip(
	ctx context.Context,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentResponseCandidate, error) {
	if actuator == nil || actuator.dial == nil || ctx == nil || ctx.Err() != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentMarshalRequestCandidate(request)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentResponseCandidate{}, err
	}
	connection, err := actuator.dial(ctx)
	if err != nil || schema56PostgresExternalAdminPlaneNilInterface(connection) {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer connection.Close()
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSetDeadlineCandidate(ctx, connection)
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWriteFrameCandidate(connection, raw) != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	responseRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReadFrameCandidate(connection)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentResponseCandidate{}, err
	}
	response, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentDecodeResponseCandidate(responseRaw)
	requestSHA256 := sha256.Sum256(raw)
	if err != nil || response.Operation != request.Operation || response.RequestID != request.RequestID ||
		response.RequestSHA256 != hex.EncodeToString(requestSHA256[:]) {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return response, nil
}

// The privileged service serializes all effects even if a socket supervisor
// dispatches connections concurrently. It deliberately owns no listener and
// cannot unlink or replace a deployment socket.
type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServerCandidate struct {
	actuator     schema56PostgresExternalAdminPlaneProtocolControllerHostActuatorCandidate
	passwordNull schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestorCandidate
	effectMu     sync.Mutex
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServerCandidate(
	actuator schema56PostgresExternalAdminPlaneProtocolControllerHostActuatorCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServerCandidate, error) {
	return newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServerWithPasswordNullCandidate(
		actuator, nil,
	)
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentServerWithPasswordNullCandidate(
	actuator schema56PostgresExternalAdminPlaneProtocolControllerHostActuatorCandidate,
	passwordNull schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestorCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServerCandidate, error) {
	if schema56PostgresExternalAdminPlaneNilInterface(actuator) || reflect.ValueOf(actuator).Kind() != reflect.Pointer {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	if !schema56PostgresExternalAdminPlaneNilInterface(passwordNull) && reflect.ValueOf(passwordNull).Kind() != reflect.Pointer {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServerCandidate{
		actuator: actuator, passwordNull: passwordNull,
	}, nil
}

func (server *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServerCandidate) serveConnectionCandidate(
	ctx context.Context,
	connection net.Conn,
) error {
	if server == nil || schema56PostgresExternalAdminPlaneNilInterface(server.actuator) ||
		ctx == nil || ctx.Err() != nil || schema56PostgresExternalAdminPlaneNilInterface(connection) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer connection.Close()
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSetDeadlineCandidate(ctx, connection)
	raw, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReadFrameCandidate(connection)
	if err != nil {
		return err
	}
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentDecodeRequestCandidate(raw)
	if err != nil {
		return err
	}
	requestSHA256 := sha256.Sum256(raw)
	response := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentResponseCandidate{
		Schema:        schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSchemaCandidate,
		Operation:     request.Operation,
		RequestID:     request.RequestID,
		RequestSHA256: hex.EncodeToString(requestSHA256[:]),
	}
	server.effectMu.Lock()
	effectErr := server.dispatchCandidate(ctx, request, &response)
	server.effectMu.Unlock()
	if effectErr != nil {
		response.CredentialReceiptHex = ""
		response.HBAReceiptHex = ""
		response.PinnedAdminHex = ""
		response.PasswordNullHex = ""
		response.Refused = true
	}
	responseRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentMarshalResponseCandidate(response)
	if err != nil || schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWriteFrameCandidate(connection, responseRaw) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return effectErr
}

func (server *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentServerCandidate) dispatchCandidate(
	ctx context.Context,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate,
	response *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentResponseCandidate,
) error {
	selectorRaw, err := hex.DecodeString(request.SelectorHex)
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	selector, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(selectorRaw)
	if err != nil {
		return err
	}
	evidenceRaw, err := hex.DecodeString(request.LeaseEvidenceHex)
	if err != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	evidence, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeLeaseEvidence(selector, evidenceRaw)
	if err != nil {
		return err
	}
	switch request.Operation {
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentFenceCredentialsCandidate:
		receipt, effectErr := server.actuator.fenceExactCredentialSet(ctx, selector, evidence)
		if effectErr != nil {
			return effectErr
		}
		receiptRaw, encodeErr := schema56PostgresExternalAdminPlaneProtocolWireEncodeCredentialReceipt(selector, evidence, receipt)
		if encodeErr != nil {
			return encodeErr
		}
		response.CredentialReceiptHex = hex.EncodeToString(receiptRaw)
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCloseAdmissionCandidate:
		credentialRaw, decodeErr := hex.DecodeString(request.CredentialReceiptHex)
		if decodeErr != nil {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		credential, decodeErr := schema56PostgresExternalAdminPlaneProtocolWireDecodeCredentialReceipt(selector, evidence, credentialRaw)
		if decodeErr != nil {
			return decodeErr
		}
		receipt, effectErr := server.actuator.closeExactHostAdmission(ctx, selector, evidence, credential)
		if effectErr != nil {
			return effectErr
		}
		receiptRaw, encodeErr := schema56PostgresExternalAdminPlaneProtocolWireEncodeHBAReceipt(evidence, credential, receipt)
		if encodeErr != nil {
			return encodeErr
		}
		response.HBAReceiptHex = hex.EncodeToString(receiptRaw)
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestPinnedAdminCandidate:
		attestor, ok := server.actuator.(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPinnedAdminAttestorCandidate)
		if !ok || schema56PostgresExternalAdminPlaneNilInterface(attestor) {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		identity, effectErr := attestor.pinnedAdminSessionIdentityCandidate(ctx, selector, evidence)
		if effectErr != nil {
			return effectErr
		}
		identityRaw, encodeErr := schema56PostgresExternalAdminPlaneProtocolWireEncodePinnedAdminSessionCandidate(
			selector, evidence, identity,
		)
		if encodeErr != nil {
			return encodeErr
		}
		response.PinnedAdminHex = hex.EncodeToString(identityRaw)
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentTerminateControlsCandidate:
		terminator, ok := server.actuator.(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionTerminatorCandidate)
		if !ok || schema56PostgresExternalAdminPlaneNilInterface(terminator) {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		raw, decodeErr := hex.DecodeString(request.ControlSessionsHex)
		if decodeErr != nil {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		sessions, decodeErr := schema56PostgresExternalAdminPlaneProtocolWireDecodeControlSessionsCandidate(
			selector, evidence, raw,
		)
		if decodeErr != nil {
			return decodeErr
		}
		if effectErr := terminator.terminateExactControlSessionsCandidate(ctx, selector, evidence, sessions); effectErr != nil {
			return effectErr
		}
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentClosePinnedAdminCandidate:
		closer, ok := server.actuator.(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPinnedAdminCloserCandidate)
		if !ok || schema56PostgresExternalAdminPlaneNilInterface(closer) ||
			closer.closePinnedAdminSessionForLeaseCandidate(ctx, selector, evidence) != nil {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestPasswordNullCandidate:
		if schema56PostgresExternalAdminPlaneNilInterface(server.passwordNull) {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		proofRequest, decodeErr := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullProofRequestCandidate(
			selector, request,
		)
		if decodeErr != nil {
			return decodeErr
		}
		attestation, effectErr := server.passwordNull.attestRolePasswordsNullCandidate(
			ctx, evidence, proofRequest,
		)
		if effectErr != nil {
			return effectErr
		}
		attestationRaw, encodeErr := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentEncodePasswordNullAttestationCandidate(
			proofRequest, attestation,
		)
		if encodeErr != nil {
			return encodeErr
		}
		response.PasswordNullHex = hex.EncodeToString(attestationRaw)
	default:
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewRequestCandidate(
	operation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentOperationCandidate,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate, error) {
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewBaseRequestCandidate(
		operation, selector, evidence,
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate{}, err
	}
	if operation == schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCloseAdmissionCandidate {
		credentialRaw, encodeErr := schema56PostgresExternalAdminPlaneProtocolWireEncodeCredentialReceipt(selector, evidence, credential)
		if encodeErr != nil {
			return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate{}, encodeErr
		}
		request.CredentialReceiptHex = hex.EncodeToString(credentialRaw)
	}
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidateRequestCandidate(request) != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return request, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentNewBaseRequestCandidate(
	operation schema56PostgresExternalAdminPlaneProtocolControllerHostAgentOperationCandidate,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate, error) {
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate{}, err
	}
	evidenceRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeLeaseEvidence(selector, evidence)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate{}, err
	}
	var identifier [sha256.Size]byte
	if _, err = rand.Read(identifier[:]); err != nil || identifier == ([sha256.Size]byte{}) {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	request := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate{
		Schema:           schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSchemaCandidate,
		Operation:        operation,
		RequestID:        hex.EncodeToString(identifier[:]),
		SelectorHex:      hex.EncodeToString(selectorRaw),
		LeaseEvidenceHex: hex.EncodeToString(evidenceRaw),
	}
	return request, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentMarshalRequestCandidate(
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate,
) ([]byte, error) {
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidateRequestCandidate(request) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return json.Marshal(request)
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentDecodeRequestCandidate(
	raw []byte,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate, error) {
	var request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate
	if len(raw) == 0 || len(raw) > schema56PostgresExternalAdminPlaneProtocolControllerHostAgentMaximumFrameCandidate ||
		schema56PostgresExternalAdminPlaneProtocolWireDecodeCanonical(raw, &request) != nil ||
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidateRequestCandidate(request) != nil {
		return request, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return request, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidateRequestCandidate(
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentRequestCandidate,
) error {
	if request.Schema != schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSchemaCandidate ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidHex(request.RequestID, sha256.Size) ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(request.SelectorHex) ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(request.LeaseEvidenceHex) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	switch request.Operation {
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentFenceCredentialsCandidate:
		if request.CredentialReceiptHex != "" || request.ControlSessionsHex != "" || request.ExpectedAdminRole != "" ||
			request.RoleACLFenceSHA256 != "" || len(request.Roles) != 0 {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCloseAdmissionCandidate:
		if !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(request.CredentialReceiptHex) ||
			request.ControlSessionsHex != "" || request.ExpectedAdminRole != "" || request.RoleACLFenceSHA256 != "" || len(request.Roles) != 0 {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestPinnedAdminCandidate:
		if request.CredentialReceiptHex != "" || request.ControlSessionsHex != "" || request.ExpectedAdminRole != "" ||
			request.RoleACLFenceSHA256 != "" || len(request.Roles) != 0 {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentTerminateControlsCandidate:
		if request.CredentialReceiptHex != "" ||
			!schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(request.ControlSessionsHex) ||
			request.ExpectedAdminRole != "" || request.RoleACLFenceSHA256 != "" || len(request.Roles) != 0 {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentClosePinnedAdminCandidate:
		if request.CredentialReceiptHex != "" || request.ControlSessionsHex != "" || request.ExpectedAdminRole != "" ||
			request.RoleACLFenceSHA256 != "" || len(request.Roles) != 0 {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestPasswordNullCandidate:
		if request.CredentialReceiptHex != "" || request.ControlSessionsHex != "" ||
			schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidatePasswordNullWireRequestCandidate(request) != nil {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	default:
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentMarshalResponseCandidate(
	response schema56PostgresExternalAdminPlaneProtocolControllerHostAgentResponseCandidate,
) ([]byte, error) {
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidateResponseCandidate(response) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return json.Marshal(response)
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentDecodeResponseCandidate(
	raw []byte,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentResponseCandidate, error) {
	var response schema56PostgresExternalAdminPlaneProtocolControllerHostAgentResponseCandidate
	if len(raw) == 0 || len(raw) > schema56PostgresExternalAdminPlaneProtocolControllerHostAgentMaximumFrameCandidate ||
		schema56PostgresExternalAdminPlaneProtocolWireDecodeCanonical(raw, &response) != nil ||
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidateResponseCandidate(response) != nil {
		return response, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return response, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentValidateResponseCandidate(
	response schema56PostgresExternalAdminPlaneProtocolControllerHostAgentResponseCandidate,
) error {
	if response.Schema != schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSchemaCandidate ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidHex(response.RequestID, sha256.Size) ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidHex(response.RequestSHA256, sha256.Size) ||
		(response.Operation != schema56PostgresExternalAdminPlaneProtocolControllerHostAgentFenceCredentialsCandidate &&
			response.Operation != schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCloseAdmissionCandidate &&
			response.Operation != schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestPinnedAdminCandidate &&
			response.Operation != schema56PostgresExternalAdminPlaneProtocolControllerHostAgentTerminateControlsCandidate &&
			response.Operation != schema56PostgresExternalAdminPlaneProtocolControllerHostAgentClosePinnedAdminCandidate &&
			response.Operation != schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestPasswordNullCandidate) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	if response.Refused {
		if response.CredentialReceiptHex != "" || response.HBAReceiptHex != "" ||
			response.PinnedAdminHex != "" || response.PasswordNullHex != "" {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		return nil
	}
	switch response.Operation {
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentFenceCredentialsCandidate:
		if !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(response.CredentialReceiptHex) ||
			response.HBAReceiptHex != "" || response.PinnedAdminHex != "" || response.PasswordNullHex != "" {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCloseAdmissionCandidate:
		if response.CredentialReceiptHex != "" || !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(response.HBAReceiptHex) ||
			response.PinnedAdminHex != "" || response.PasswordNullHex != "" {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestPinnedAdminCandidate:
		if response.CredentialReceiptHex != "" || response.HBAReceiptHex != "" ||
			!schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(response.PinnedAdminHex) ||
			response.PasswordNullHex != "" {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentTerminateControlsCandidate:
		if response.CredentialReceiptHex != "" || response.HBAReceiptHex != "" ||
			response.PinnedAdminHex != "" || response.PasswordNullHex != "" {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentClosePinnedAdminCandidate:
		if response.CredentialReceiptHex != "" || response.HBAReceiptHex != "" ||
			response.PinnedAdminHex != "" || response.PasswordNullHex != "" {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	case schema56PostgresExternalAdminPlaneProtocolControllerHostAgentAttestPasswordNullCandidate:
		if response.CredentialReceiptHex != "" || response.HBAReceiptHex != "" || response.PinnedAdminHex != "" ||
			!schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(response.PasswordNullHex) {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
	default:
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWriteFrameCandidate(
	w io.Writer,
	raw []byte,
) error {
	if w == nil || len(raw) == 0 || len(raw) > schema56PostgresExternalAdminPlaneProtocolControllerHostAgentMaximumFrameCandidate {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(raw)))
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWriteAllCandidate(w, header[:]) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWriteAllCandidate(w, raw) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWriteAllCandidate(
	w io.Writer,
	raw []byte,
) error {
	for len(raw) > 0 {
		written, err := w.Write(raw)
		if err != nil || written <= 0 || written > len(raw) {
			return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
		}
		raw = raw[written:]
	}
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReadFrameCandidate(
	r io.Reader,
) ([]byte, error) {
	if r == nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > schema56PostgresExternalAdminPlaneProtocolControllerHostAgentMaximumFrameCandidate {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(r, raw); err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return raw, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSetDeadlineCandidate(
	ctx context.Context,
	connection net.Conn,
) {
	deadline := time.Now().Add(30 * time.Second)
	if contextDeadline, ok := ctx.Deadline(); ok && contextDeadline.Before(deadline) {
		deadline = contextDeadline
	}
	_ = connection.SetDeadline(deadline)
}
