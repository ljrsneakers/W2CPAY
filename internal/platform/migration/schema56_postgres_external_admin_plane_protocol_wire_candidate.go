package migration

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
)

var errSchema56PostgresExternalAdminPlaneProtocolWireCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane protocol wire candidate refused",
)

const (
	schema56PostgresExternalAdminPlaneProtocolWireSchema          = "w2cpay.schema56.external-admin-plane-controller.v1"
	schema56PostgresExternalAdminPlaneProtocolWireMaximumFact     = 4096
	schema56PostgresExternalAdminPlaneProtocolWireMaximumString   = 256
	schema56PostgresExternalAdminPlaneProtocolWireRequestIDBytes  = sha256.Size
	schema56PostgresExternalAdminPlaneProtocolWireSessionIDBytes  = sha256.Size
	schema56PostgresExternalAdminPlaneProtocolWireSessionKeyBytes = sha256.Size
)

type schema56PostgresExternalAdminPlaneProtocolWireOperation string

const (
	schema56PostgresExternalAdminPlaneProtocolWireAcquireChange          schema56PostgresExternalAdminPlaneProtocolWireOperation = "ACQUIRE_CHANGE"
	schema56PostgresExternalAdminPlaneProtocolWireFenceCredentials       schema56PostgresExternalAdminPlaneProtocolWireOperation = "FENCE_CREDENTIALS"
	schema56PostgresExternalAdminPlaneProtocolWireCloseAdmission         schema56PostgresExternalAdminPlaneProtocolWireOperation = "CLOSE_ADMISSION"
	schema56PostgresExternalAdminPlaneProtocolWireAttestPinnedAdmin      schema56PostgresExternalAdminPlaneProtocolWireOperation = "ATTEST_PINNED_ADMIN_SESSION"
	schema56PostgresExternalAdminPlaneProtocolWireTerminateControls      schema56PostgresExternalAdminPlaneProtocolWireOperation = "TERMINATE_CONTROL_SESSIONS"
	schema56PostgresExternalAdminPlaneProtocolWireAttestPasswordNull     schema56PostgresExternalAdminPlaneProtocolWireOperation = "ATTEST_PASSWORD_NULL"
	schema56PostgresExternalAdminPlaneProtocolWireReleaseChange          schema56PostgresExternalAdminPlaneProtocolWireOperation = "RELEASE_CHANGE"
	schema56PostgresExternalAdminPlaneProtocolWireFailStopChange         schema56PostgresExternalAdminPlaneProtocolWireOperation = "FAIL_STOP_CHANGE"
	schema56PostgresExternalAdminPlaneProtocolWireAcquireCrash           schema56PostgresExternalAdminPlaneProtocolWireOperation = "ACQUIRE_CRASH"
	schema56PostgresExternalAdminPlaneProtocolWireTerminateCrashControls schema56PostgresExternalAdminPlaneProtocolWireOperation = "TERMINATE_CRASH_CONTROL_SESSIONS"
	schema56PostgresExternalAdminPlaneProtocolWireReleaseCrash           schema56PostgresExternalAdminPlaneProtocolWireOperation = "RELEASE_CRASH"
	schema56PostgresExternalAdminPlaneProtocolWireResolve                schema56PostgresExternalAdminPlaneProtocolWireOperation = "RESOLVE"
)

type schema56PostgresExternalAdminPlaneProtocolWireResolveDisposition string

const (
	schema56PostgresExternalAdminPlaneProtocolWireCommitted    schema56PostgresExternalAdminPlaneProtocolWireResolveDisposition = "COMMITTED"
	schema56PostgresExternalAdminPlaneProtocolWireNotCommitted schema56PostgresExternalAdminPlaneProtocolWireResolveDisposition = "NOT_COMMITTED"
	schema56PostgresExternalAdminPlaneProtocolWirePending      schema56PostgresExternalAdminPlaneProtocolWireResolveDisposition = "PENDING"
)

// The JSON envelope deliberately carries facts as lowercase hexadecimal
// strings. The underlying binary records have independent type domains, fixed
// field order and exact-EOF decoding, so a selector, receipt, or evidence blob
// cannot be spliced into another fact position even when fields overlap.
type schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate struct {
	Schema                 string                                                  `json:"schema"`
	Operation              schema56PostgresExternalAdminPlaneProtocolWireOperation `json:"operation"`
	RequestID              string                                                  `json:"request_id"`
	SelectorHex            string                                                  `json:"selector_hex,omitempty"`
	SessionID              string                                                  `json:"session_id,omitempty"`
	SessionKey             string                                                  `json:"session_key,omitempty"`
	LeaseEvidenceHex       string                                                  `json:"lease_evidence_hex,omitempty"`
	CrashOwnerEvidenceHex  string                                                  `json:"crash_owner_evidence_hex,omitempty"`
	CredentialReceiptHex   string                                                  `json:"credential_receipt_hex,omitempty"`
	ControlSessionsHex     string                                                  `json:"control_sessions_hex,omitempty"`
	PasswordNullRequestHex string                                                  `json:"password_null_request_hex,omitempty"`
	StoppedReceiptSHA256   string                                                  `json:"stopped_receipt_sha256,omitempty"`
	ResolveOperation       schema56PostgresExternalAdminPlaneProtocolWireOperation `json:"resolve_operation,omitempty"`
	ResolveRequestID       string                                                  `json:"resolve_request_id,omitempty"`
	ResolveRequestSHA256   string                                                  `json:"resolve_request_sha256,omitempty"`
}

type schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate struct {
	Schema                     string                                                           `json:"schema"`
	Operation                  schema56PostgresExternalAdminPlaneProtocolWireOperation          `json:"operation"`
	RequestID                  string                                                           `json:"request_id"`
	RequestSHA256              string                                                           `json:"request_sha256"`
	SessionID                  string                                                           `json:"session_id,omitempty"`
	SessionKey                 string                                                           `json:"session_key,omitempty"`
	LeaseEvidenceHex           string                                                           `json:"lease_evidence_hex,omitempty"`
	CredentialReceiptHex       string                                                           `json:"credential_receipt_hex,omitempty"`
	HBAReceiptHex              string                                                           `json:"hba_receipt_hex,omitempty"`
	PinnedAdminSessionHex      string                                                           `json:"pinned_admin_session_hex,omitempty"`
	PasswordNullAttestationHex string                                                           `json:"password_null_attestation_hex,omitempty"`
	CrashOwnerEvidenceHex      string                                                           `json:"crash_owner_evidence_hex,omitempty"`
	Disposition                schema56PostgresExternalAdminPlaneProtocolWireResolveDisposition `json:"disposition,omitempty"`
	CommittedResponseHex       string                                                           `json:"committed_response_hex,omitempty"`
}

func schema56PostgresExternalAdminPlaneProtocolWireMarshalRequest(
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) ([]byte, error) {
	if schema56PostgresExternalAdminPlaneProtocolWireValidateRequest(request) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolWireMarshalCanonical(request)
}

func schema56PostgresExternalAdminPlaneProtocolWireDecodeRequest(
	raw []byte,
) (schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate, error) {
	var request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate
	if schema56PostgresExternalAdminPlaneProtocolWireDecodeCanonical(raw, &request) != nil ||
		schema56PostgresExternalAdminPlaneProtocolWireValidateRequest(request) != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return request, nil
}

func schema56PostgresExternalAdminPlaneProtocolWireMarshalResponse(
	response schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate,
) ([]byte, error) {
	if schema56PostgresExternalAdminPlaneProtocolWireValidateResponse(response) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolWireMarshalCanonical(response)
}

func schema56PostgresExternalAdminPlaneProtocolWireDecodeResponse(
	raw []byte,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	var response schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate
	if schema56PostgresExternalAdminPlaneProtocolWireDecodeCanonical(raw, &response) != nil ||
		schema56PostgresExternalAdminPlaneProtocolWireValidateResponse(response) != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return response, nil
}

func schema56PostgresExternalAdminPlaneProtocolWireValidateRequest(
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) error {
	if request.Schema != schema56PostgresExternalAdminPlaneProtocolWireSchema ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidOperation(request.Operation) ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidHex(request.RequestID, schema56PostgresExternalAdminPlaneProtocolWireRequestIDBytes) {
		return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	switch request.Operation {
	case schema56PostgresExternalAdminPlaneProtocolWireAcquireChange:
		return schema56PostgresExternalAdminPlaneProtocolWireRequireRequestFields(request, true, false, false, false, false, false, false, false)
	case schema56PostgresExternalAdminPlaneProtocolWireFenceCredentials:
		return schema56PostgresExternalAdminPlaneProtocolWireRequireRequestFields(request, true, true, true, false, false, false, false, false)
	case schema56PostgresExternalAdminPlaneProtocolWireCloseAdmission:
		return schema56PostgresExternalAdminPlaneProtocolWireRequireRequestFields(request, true, true, true, true, false, false, false, false)
	case schema56PostgresExternalAdminPlaneProtocolWireAttestPinnedAdmin:
		return schema56PostgresExternalAdminPlaneProtocolWireRequireRequestFields(request, true, true, true, false, false, false, false, false)
	case schema56PostgresExternalAdminPlaneProtocolWireTerminateControls:
		return schema56PostgresExternalAdminPlaneProtocolWireRequireRequestFields(request, true, true, true, false, true, false, false, false)
	case schema56PostgresExternalAdminPlaneProtocolWireAttestPasswordNull:
		return schema56PostgresExternalAdminPlaneProtocolWireRequireRequestFields(request, true, true, true, false, false, true, false, false)
	case schema56PostgresExternalAdminPlaneProtocolWireReleaseChange,
		schema56PostgresExternalAdminPlaneProtocolWireFailStopChange,
		schema56PostgresExternalAdminPlaneProtocolWireReleaseCrash:
		return schema56PostgresExternalAdminPlaneProtocolWireRequireRequestFields(request, false, true, false, false, false, false, false, false)
	case schema56PostgresExternalAdminPlaneProtocolWireAcquireCrash:
		return schema56PostgresExternalAdminPlaneProtocolWireRequireRequestFields(request, true, false, false, false, false, false, true, false)
	case schema56PostgresExternalAdminPlaneProtocolWireTerminateCrashControls:
		return schema56PostgresExternalAdminPlaneProtocolWireRequireRequestFields(request, true, true, false, false, true, false, false, true)
	case schema56PostgresExternalAdminPlaneProtocolWireResolve:
		if request.SelectorHex != "" || request.SessionID != "" || request.SessionKey != "" ||
			request.LeaseEvidenceHex != "" || request.CrashOwnerEvidenceHex != "" || request.CredentialReceiptHex != "" ||
			request.ControlSessionsHex != "" || request.PasswordNullRequestHex != "" || request.StoppedReceiptSHA256 != "" ||
			request.ResolveOperation == schema56PostgresExternalAdminPlaneProtocolWireResolve ||
			!schema56PostgresExternalAdminPlaneProtocolWireValidOperation(request.ResolveOperation) ||
			!schema56PostgresExternalAdminPlaneProtocolWireValidHex(request.ResolveRequestID, schema56PostgresExternalAdminPlaneProtocolWireRequestIDBytes) ||
			!schema56PostgresExternalAdminPlaneProtocolWireValidHex(request.ResolveRequestSHA256, sha256.Size) {
			return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
		}
		return nil
	default:
		return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
}

func schema56PostgresExternalAdminPlaneProtocolWireRequireRequestFields(
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
	selector, session, lease, credential, controlSessions, passwordNull, stopped, crash bool,
) error {
	if (request.SelectorHex != "") != selector || (request.SessionID != "" || request.SessionKey != "") != session ||
		(request.LeaseEvidenceHex != "") != lease || (request.CredentialReceiptHex != "") != credential ||
		(request.CrashOwnerEvidenceHex != "") != crash ||
		(request.ControlSessionsHex != "") != controlSessions ||
		(request.PasswordNullRequestHex != "") != passwordNull ||
		(request.StoppedReceiptSHA256 != "") != stopped || request.ResolveOperation != "" ||
		request.ResolveRequestID != "" || request.ResolveRequestSHA256 != "" {
		return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	if selector && !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(request.SelectorHex) ||
		session && (!schema56PostgresExternalAdminPlaneProtocolWireValidHex(request.SessionID, schema56PostgresExternalAdminPlaneProtocolWireSessionIDBytes) ||
			!schema56PostgresExternalAdminPlaneProtocolWireValidHex(request.SessionKey, schema56PostgresExternalAdminPlaneProtocolWireSessionKeyBytes)) ||
		lease && !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(request.LeaseEvidenceHex) ||
		crash && !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(request.CrashOwnerEvidenceHex) ||
		credential && !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(request.CredentialReceiptHex) ||
		controlSessions && !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(request.ControlSessionsHex) ||
		passwordNull && !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(request.PasswordNullRequestHex) ||
		stopped && !schema56PostgresExternalAdminPlaneProtocolWireValidHex(request.StoppedReceiptSHA256, sha256.Size) {
		return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolWireValidateResponse(
	response schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate,
) error {
	if response.Schema != schema56PostgresExternalAdminPlaneProtocolWireSchema ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidOperation(response.Operation) ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidHex(response.RequestID, schema56PostgresExternalAdminPlaneProtocolWireRequestIDBytes) ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidHex(response.RequestSHA256, sha256.Size) {
		return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	if response.Operation == schema56PostgresExternalAdminPlaneProtocolWireResolve {
		if response.SessionID != "" || response.SessionKey != "" || response.LeaseEvidenceHex != "" ||
			response.CredentialReceiptHex != "" || response.HBAReceiptHex != "" ||
			response.PinnedAdminSessionHex != "" ||
			response.PasswordNullAttestationHex != "" || response.CrashOwnerEvidenceHex != "" ||
			!schema56PostgresExternalAdminPlaneProtocolWireValidDisposition(response.Disposition) ||
			(response.Disposition == schema56PostgresExternalAdminPlaneProtocolWireCommitted) != (response.CommittedResponseHex != "") ||
			(response.CommittedResponseHex != "" && !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(response.CommittedResponseHex)) {
			return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
		}
		return nil
	}
	if response.Disposition != "" || response.CommittedResponseHex != "" {
		return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	requireSession := response.Operation == schema56PostgresExternalAdminPlaneProtocolWireAcquireChange ||
		response.Operation == schema56PostgresExternalAdminPlaneProtocolWireAcquireCrash
	if (response.SessionID != "" || response.SessionKey != "") != requireSession ||
		requireSession && (!schema56PostgresExternalAdminPlaneProtocolWireValidHex(response.SessionID, schema56PostgresExternalAdminPlaneProtocolWireSessionIDBytes) ||
			!schema56PostgresExternalAdminPlaneProtocolWireValidHex(response.SessionKey, schema56PostgresExternalAdminPlaneProtocolWireSessionKeyBytes)) {
		return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	wantLease := response.Operation == schema56PostgresExternalAdminPlaneProtocolWireAcquireChange
	wantCredential := response.Operation == schema56PostgresExternalAdminPlaneProtocolWireFenceCredentials
	wantHBA := response.Operation == schema56PostgresExternalAdminPlaneProtocolWireCloseAdmission
	wantPinnedAdmin := response.Operation == schema56PostgresExternalAdminPlaneProtocolWireAttestPinnedAdmin
	wantPasswordNull := response.Operation == schema56PostgresExternalAdminPlaneProtocolWireAttestPasswordNull
	wantCrash := response.Operation == schema56PostgresExternalAdminPlaneProtocolWireAcquireCrash
	if (response.LeaseEvidenceHex != "") != wantLease || (response.CredentialReceiptHex != "") != wantCredential ||
		(response.HBAReceiptHex != "") != wantHBA ||
		(response.PinnedAdminSessionHex != "") != wantPinnedAdmin ||
		(response.PasswordNullAttestationHex != "") != wantPasswordNull ||
		(response.CrashOwnerEvidenceHex != "") != wantCrash ||
		wantLease && !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(response.LeaseEvidenceHex) ||
		wantCredential && !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(response.CredentialReceiptHex) ||
		wantHBA && !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(response.HBAReceiptHex) ||
		wantPinnedAdmin && !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(response.PinnedAdminSessionHex) ||
		wantPasswordNull && !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(response.PasswordNullAttestationHex) ||
		wantCrash && !schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(response.CrashOwnerEvidenceHex) {
		return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolWireValidOperation(operation schema56PostgresExternalAdminPlaneProtocolWireOperation) bool {
	switch operation {
	case schema56PostgresExternalAdminPlaneProtocolWireAcquireChange,
		schema56PostgresExternalAdminPlaneProtocolWireFenceCredentials,
		schema56PostgresExternalAdminPlaneProtocolWireCloseAdmission,
		schema56PostgresExternalAdminPlaneProtocolWireAttestPinnedAdmin,
		schema56PostgresExternalAdminPlaneProtocolWireTerminateControls,
		schema56PostgresExternalAdminPlaneProtocolWireAttestPasswordNull,
		schema56PostgresExternalAdminPlaneProtocolWireReleaseChange,
		schema56PostgresExternalAdminPlaneProtocolWireFailStopChange,
		schema56PostgresExternalAdminPlaneProtocolWireAcquireCrash,
		schema56PostgresExternalAdminPlaneProtocolWireTerminateCrashControls,
		schema56PostgresExternalAdminPlaneProtocolWireReleaseCrash,
		schema56PostgresExternalAdminPlaneProtocolWireResolve:
		return true
	default:
		return false
	}
}

func schema56PostgresExternalAdminPlaneProtocolWireValidDisposition(disposition schema56PostgresExternalAdminPlaneProtocolWireResolveDisposition) bool {
	return disposition == schema56PostgresExternalAdminPlaneProtocolWireCommitted ||
		disposition == schema56PostgresExternalAdminPlaneProtocolWireNotCommitted ||
		disposition == schema56PostgresExternalAdminPlaneProtocolWirePending
}

func schema56PostgresExternalAdminPlaneProtocolWireMarshalCanonical(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) == 0 || len(raw) > schema56PostgresExternalAdminPlaneProtocolHTTPMaximumDocument {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return raw, nil
}

func schema56PostgresExternalAdminPlaneProtocolWireDecodeCanonical(raw []byte, target any) error {
	if !schema56PostgresExternalAdminPlaneProtocolHTTPCanonicalDocument(raw) {
		return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	canonical, err := json.Marshal(target)
	if err != nil || !bytes.Equal(canonical, raw) {
		return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolWireValidHex(value string, size int) bool {
	if size <= 0 || len(value) != size*2 || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == size
}

func schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(value string) bool {
	if len(value) == 0 || len(value) > schema56PostgresExternalAdminPlaneProtocolWireMaximumFact*2 ||
		len(value)%2 != 0 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

type schema56PostgresExternalAdminPlaneProtocolWireFactWriter struct {
	bytes.Buffer
}

func (writer *schema56PostgresExternalAdminPlaneProtocolWireFactWriter) seal() []byte {
	payload := writer.Bytes()
	digest := sha256.Sum256(payload)
	result := make([]byte, 0, len(payload)+sha256.Size)
	result = append(result, payload...)
	return append(result, digest[:]...)
}

func (writer *schema56PostgresExternalAdminPlaneProtocolWireFactWriter) domain(domain string) {
	writer.stringValue(domain)
}

func (writer *schema56PostgresExternalAdminPlaneProtocolWireFactWriter) digest(value [sha256.Size]byte) {
	_, _ = writer.Write(value[:])
}

func (writer *schema56PostgresExternalAdminPlaneProtocolWireFactWriter) stringValue(value string) {
	var length [2]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(value)))
	_, _ = writer.Write(length[:])
	_, _ = writer.WriteString(value)
}

func (writer *schema56PostgresExternalAdminPlaneProtocolWireFactWriter) uint32Value(value uint32) {
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], value)
	_, _ = writer.Write(raw[:])
}

func (writer *schema56PostgresExternalAdminPlaneProtocolWireFactWriter) uint64Value(value uint64) {
	var raw [8]byte
	binary.BigEndian.PutUint64(raw[:], value)
	_, _ = writer.Write(raw[:])
}

func (writer *schema56PostgresExternalAdminPlaneProtocolWireFactWriter) boolValue(value bool) {
	if value {
		_ = writer.WriteByte(1)
		return
	}
	_ = writer.WriteByte(0)
}

type schema56PostgresExternalAdminPlaneProtocolWireFactReader struct {
	reader *bytes.Reader
}

func schema56PostgresExternalAdminPlaneProtocolWireNewFactReader(raw []byte) (*schema56PostgresExternalAdminPlaneProtocolWireFactReader, error) {
	if len(raw) <= sha256.Size || len(raw) > schema56PostgresExternalAdminPlaneProtocolWireMaximumFact {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	payload := raw[:len(raw)-sha256.Size]
	want := sha256.Sum256(payload)
	if subtle.ConstantTimeCompare(want[:], raw[len(raw)-sha256.Size:]) != 1 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolWireFactReader{reader: bytes.NewReader(payload)}, nil
}

func (reader *schema56PostgresExternalAdminPlaneProtocolWireFactReader) domain(want string) error {
	got, err := reader.stringValue()
	if err != nil || got != want {
		return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return nil
}

func (reader *schema56PostgresExternalAdminPlaneProtocolWireFactReader) digest() ([sha256.Size]byte, error) {
	var value [sha256.Size]byte
	if _, err := io.ReadFull(reader.reader, value[:]); err != nil {
		return value, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return value, nil
}

func (reader *schema56PostgresExternalAdminPlaneProtocolWireFactReader) stringValue() (string, error) {
	var length [2]byte
	if _, err := io.ReadFull(reader.reader, length[:]); err != nil {
		return "", errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	size := int(binary.BigEndian.Uint16(length[:]))
	if size == 0 || size > schema56PostgresExternalAdminPlaneProtocolWireMaximumString || size > reader.reader.Len() {
		return "", errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	raw := make([]byte, size)
	if _, err := io.ReadFull(reader.reader, raw); err != nil {
		return "", errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return string(raw), nil
}

func (reader *schema56PostgresExternalAdminPlaneProtocolWireFactReader) uint32Value() (uint32, error) {
	var raw [4]byte
	if _, err := io.ReadFull(reader.reader, raw[:]); err != nil {
		return 0, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return binary.BigEndian.Uint32(raw[:]), nil
}

func (reader *schema56PostgresExternalAdminPlaneProtocolWireFactReader) uint64Value() (uint64, error) {
	var raw [8]byte
	if _, err := io.ReadFull(reader.reader, raw[:]); err != nil {
		return 0, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return binary.BigEndian.Uint64(raw[:]), nil
}

func (reader *schema56PostgresExternalAdminPlaneProtocolWireFactReader) boolValue() (bool, error) {
	value, err := reader.reader.ReadByte()
	if err != nil || value > 1 {
		return false, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return value == 1, nil
}

func (reader *schema56PostgresExternalAdminPlaneProtocolWireFactReader) finish() error {
	if reader.reader.Len() != 0 {
		return errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return nil
}

const (
	schema56PostgresExternalAdminPlaneProtocolWireSelectorDomain             = "w2cpay:schema56:wire-selector:v1"
	schema56PostgresExternalAdminPlaneProtocolWireLeaseDomain                = "w2cpay:schema56:wire-lease-evidence:v1"
	schema56PostgresExternalAdminPlaneProtocolWireCredentialDomain           = "w2cpay:schema56:wire-credential-receipt:v1"
	schema56PostgresExternalAdminPlaneProtocolWireHBADomain                  = "w2cpay:schema56:wire-hba-receipt:v1"
	schema56PostgresExternalAdminPlaneProtocolWireCrashDomain                = "w2cpay:schema56:wire-crash-owner-evidence:v1"
	schema56PostgresExternalAdminPlaneProtocolWirePinnedAdminSessionDomain   = "w2cpay:schema56:wire-pinned-admin-session:v1"
	schema56PostgresExternalAdminPlaneProtocolWireControlSessionsDomain      = "w2cpay:schema56:wire-control-sessions:v1"
	schema56PostgresExternalAdminPlaneProtocolWireCrashControlSessionsDomain = "w2cpay:schema56:wire-crash-control-sessions:v1"
	schema56PostgresExternalAdminPlaneProtocolWirePasswordNullRequestDomain  = "w2cpay:schema56:wire-password-null-request:v1"
)

func schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector schema56PostgresExternalAdminPlaneSelector) ([]byte, error) {
	if schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil || len(selector.clusterSystemID) > schema56PostgresExternalAdminPlaneProtocolWireMaximumString || len(selector.targetDatabaseName) > schema56PostgresExternalAdminPlaneProtocolWireMaximumString {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	w := &schema56PostgresExternalAdminPlaneProtocolWireFactWriter{}
	w.domain(schema56PostgresExternalAdminPlaneProtocolWireSelectorDomain)
	w.digest(selector.deploymentRootSHA256)
	w.stringValue(selector.clusterSystemID)
	w.uint32Value(selector.targetDatabaseOID)
	w.stringValue(selector.targetDatabaseName)
	w.uint64Value(selector.generation)
	w.digest(selector.controllerSHA256)
	w.digest(selector.issuerSHA256)
	w.digest(selector.credentialSetSHA256)
	w.digest(selector.aclWriterSetSHA256)
	w.digest(selector.exactRosterSHA256)
	w.digest(selector.hbaPolicySHA256)
	w.uint64Value(selector.hbaPolicyVersion)
	w.digest(selector.hbaReloadSHA256)
	w.digest(selector.controlSessionsSHA256)
	return w.seal(), nil
}

func schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(raw []byte) (schema56PostgresExternalAdminPlaneSelector, error) {
	r, err := schema56PostgresExternalAdminPlaneProtocolWireNewFactReader(raw)
	if err != nil || r.domain(schema56PostgresExternalAdminPlaneProtocolWireSelectorDomain) != nil {
		return schema56PostgresExternalAdminPlaneSelector{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	var v schema56PostgresExternalAdminPlaneSelector
	if v.deploymentRootSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.clusterSystemID, err = r.stringValue(); err != nil {
		return v, err
	}
	if v.targetDatabaseOID, err = r.uint32Value(); err != nil {
		return v, err
	}
	if v.targetDatabaseName, err = r.stringValue(); err != nil {
		return v, err
	}
	if v.generation, err = r.uint64Value(); err != nil {
		return v, err
	}
	if v.controllerSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.issuerSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.credentialSetSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.aclWriterSetSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.exactRosterSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.hbaPolicySHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.hbaPolicyVersion, err = r.uint64Value(); err != nil {
		return v, err
	}
	if v.hbaReloadSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.controlSessionsSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if r.finish() != nil || schema56PostgresExternalAdminPlaneValidateSelector(v) != nil {
		return schema56PostgresExternalAdminPlaneSelector{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return v, nil
}

func schema56PostgresExternalAdminPlaneProtocolWireEncodeLeaseEvidence(selector schema56PostgresExternalAdminPlaneSelector, evidence schema56PostgresExternalAdminPlaneLeaseEvidence) ([]byte, error) {
	if schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	w := &schema56PostgresExternalAdminPlaneProtocolWireFactWriter{}
	w.domain(schema56PostgresExternalAdminPlaneProtocolWireLeaseDomain)
	w.digest(evidence.deploymentRootSHA256)
	w.stringValue(evidence.clusterSystemID)
	w.uint32Value(evidence.targetDatabaseOID)
	w.stringValue(evidence.targetDatabaseName)
	w.uint64Value(evidence.generation)
	w.digest(evidence.leaseID)
	w.digest(evidence.controllerSHA256)
	w.digest(evidence.issuerSHA256)
	w.digest(evidence.credentialSetSHA256)
	w.digest(evidence.aclWriterSetSHA256)
	w.digest(evidence.exactRosterSHA256)
	w.digest(evidence.hbaPolicySHA256)
	w.uint64Value(evidence.hbaPolicyVersion)
	w.digest(evidence.hbaReloadSHA256)
	w.digest(evidence.controlSessionsSHA256)
	w.uint64Value(evidence.renewalSequence)
	w.boolValue(evidence.admissionClosed)
	_ = w.WriteByte(byte(evidence.phase))
	w.digest(evidence.factsSHA256)
	return w.seal(), nil
}

func schema56PostgresExternalAdminPlaneProtocolWireDecodeLeaseEvidence(selector schema56PostgresExternalAdminPlaneSelector, raw []byte) (schema56PostgresExternalAdminPlaneLeaseEvidence, error) {
	r, err := schema56PostgresExternalAdminPlaneProtocolWireNewFactReader(raw)
	if err != nil || r.domain(schema56PostgresExternalAdminPlaneProtocolWireLeaseDomain) != nil {
		return schema56PostgresExternalAdminPlaneLeaseEvidence{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	var v schema56PostgresExternalAdminPlaneLeaseEvidence
	if v.deploymentRootSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.clusterSystemID, err = r.stringValue(); err != nil {
		return v, err
	}
	if v.targetDatabaseOID, err = r.uint32Value(); err != nil {
		return v, err
	}
	if v.targetDatabaseName, err = r.stringValue(); err != nil {
		return v, err
	}
	if v.generation, err = r.uint64Value(); err != nil {
		return v, err
	}
	if v.leaseID, err = r.digest(); err != nil {
		return v, err
	}
	if v.controllerSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.issuerSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.credentialSetSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.aclWriterSetSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.exactRosterSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.hbaPolicySHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.hbaPolicyVersion, err = r.uint64Value(); err != nil {
		return v, err
	}
	if v.hbaReloadSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.controlSessionsSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.renewalSequence, err = r.uint64Value(); err != nil {
		return v, err
	}
	if v.admissionClosed, err = r.boolValue(); err != nil {
		return v, err
	}
	phase, phaseErr := r.reader.ReadByte()
	if phaseErr != nil {
		return v, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	v.phase = schema56PostgresAdminPlanePhase(phase)
	if v.factsSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if r.finish() != nil || schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, v) != nil {
		return schema56PostgresExternalAdminPlaneLeaseEvidence{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return v, nil
}

func schema56PostgresExternalAdminPlaneProtocolWireEncodeCredentialReceipt(selector schema56PostgresExternalAdminPlaneSelector, evidence schema56PostgresExternalAdminPlaneLeaseEvidence, receipt schema56PostgresExternalAdminPlaneCredentialFenceReceipt) ([]byte, error) {
	if schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, receipt) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	w := &schema56PostgresExternalAdminPlaneProtocolWireFactWriter{}
	w.domain(schema56PostgresExternalAdminPlaneProtocolWireCredentialDomain)
	w.digest(receipt.deploymentRootSHA256)
	w.stringValue(receipt.clusterSystemID)
	w.uint32Value(receipt.targetDatabaseOID)
	w.stringValue(receipt.targetDatabaseName)
	w.uint64Value(receipt.generation)
	w.digest(receipt.leaseID)
	w.digest(receipt.controllerSHA256)
	w.digest(receipt.issuerSHA256)
	w.digest(receipt.credentialSetSHA256)
	w.digest(receipt.aclWriterSetSHA256)
	hasAdminSession := receipt.adminSessionSHA256 != ([sha256.Size]byte{})
	w.boolValue(hasAdminSession)
	if hasAdminSession {
		schema56PostgresExternalAdminPlaneProtocolWireWriteControlSessionIdentityCandidate(
			w, receipt.adminControlSession,
		)
		w.digest(receipt.adminSessionSHA256)
	}
	w.uint64Value(receipt.renewalSequence)
	w.digest(receipt.factsSHA256)
	return w.seal(), nil
}

func schema56PostgresExternalAdminPlaneProtocolWireDecodeCredentialReceipt(selector schema56PostgresExternalAdminPlaneSelector, evidence schema56PostgresExternalAdminPlaneLeaseEvidence, raw []byte) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	r, err := schema56PostgresExternalAdminPlaneProtocolWireNewFactReader(raw)
	if err != nil || r.domain(schema56PostgresExternalAdminPlaneProtocolWireCredentialDomain) != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	var v schema56PostgresExternalAdminPlaneCredentialFenceReceipt
	if v.deploymentRootSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.clusterSystemID, err = r.stringValue(); err != nil {
		return v, err
	}
	if v.targetDatabaseOID, err = r.uint32Value(); err != nil {
		return v, err
	}
	if v.targetDatabaseName, err = r.stringValue(); err != nil {
		return v, err
	}
	if v.generation, err = r.uint64Value(); err != nil {
		return v, err
	}
	if v.leaseID, err = r.digest(); err != nil {
		return v, err
	}
	if v.controllerSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.issuerSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.credentialSetSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.aclWriterSetSHA256, err = r.digest(); err != nil {
		return v, err
	}
	hasAdminSession, err := r.boolValue()
	if err != nil {
		return v, err
	}
	if hasAdminSession {
		if v.adminControlSession, err = schema56PostgresExternalAdminPlaneProtocolWireReadControlSessionIdentityCandidate(r); err != nil {
			return v, err
		}
		if v.adminSessionSHA256, err = r.digest(); err != nil {
			return v, err
		}
	}
	if v.renewalSequence, err = r.uint64Value(); err != nil {
		return v, err
	}
	if v.factsSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if r.finish() != nil || schema56PostgresExternalAdminPlaneValidateCredentialFenceReceipt(selector, evidence, v) != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return v, nil
}

func schema56PostgresExternalAdminPlaneProtocolWireWriteControlSessionIdentityCandidate(
	w *schema56PostgresExternalAdminPlaneProtocolWireFactWriter,
	identity postgresControlSessionIdentity,
) {
	w.stringValue(string(identity.Name))
	w.uint32Value(uint32(identity.PID))
	w.uint64Value(uint64(identity.BackendStart.UTC().UnixNano()))
	w.stringValue(identity.ApplicationName)
	w.stringValue(identity.SessionUser)
	w.stringValue(identity.CurrentUser)
	w.uint32Value(identity.DatabaseOID)
	w.stringValue(identity.DatabaseName)
	w.stringValue(identity.ClusterSystemIdentifier)
}

func schema56PostgresExternalAdminPlaneProtocolWireReadControlSessionIdentityCandidate(
	r *schema56PostgresExternalAdminPlaneProtocolWireFactReader,
) (postgresControlSessionIdentity, error) {
	var identity postgresControlSessionIdentity
	name, err := r.stringValue()
	if err != nil {
		return identity, err
	}
	identity.Name = postgresControlSessionName(name)
	pid, err := r.uint32Value()
	if err != nil || pid == 0 || pid > uint32(^uint32(0)>>1) {
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	identity.PID = int32(pid)
	backendStartNanos, err := r.uint64Value()
	if err != nil || backendStartNanos == 0 || backendStartNanos > uint64(^uint64(0)>>1) {
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	identity.BackendStart = time.Unix(0, int64(backendStartNanos)).UTC()
	if identity.ApplicationName, err = r.stringValue(); err != nil {
		return identity, err
	}
	if identity.SessionUser, err = r.stringValue(); err != nil {
		return identity, err
	}
	if identity.CurrentUser, err = r.stringValue(); err != nil {
		return identity, err
	}
	if identity.DatabaseOID, err = r.uint32Value(); err != nil {
		return identity, err
	}
	if identity.DatabaseName, err = r.stringValue(); err != nil {
		return identity, err
	}
	if identity.ClusterSystemIdentifier, err = r.stringValue(); err != nil {
		return identity, err
	}
	return identity, nil
}

func schema56PostgresExternalAdminPlaneProtocolWireEncodeControlSessionsCandidate(
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	sessions []postgresControlSessionIdentity,
) ([]byte, error) {
	if schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil ||
		!evidence.admissionClosed || len(sessions) != 5 ||
		schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(sessions) != selector.controlSessionsSHA256 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	if _, err := newPostgresControlSessionSet(sessions...); err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	w := &schema56PostgresExternalAdminPlaneProtocolWireFactWriter{}
	w.domain(schema56PostgresExternalAdminPlaneProtocolWireControlSessionsDomain)
	w.digest(evidence.factsSHA256)
	w.uint32Value(uint32(len(sessions)))
	for _, identity := range sessions {
		schema56PostgresExternalAdminPlaneProtocolWireWriteControlSessionIdentityCandidate(w, identity)
	}
	w.digest(selector.controlSessionsSHA256)
	return w.seal(), nil
}

func schema56PostgresExternalAdminPlaneProtocolWireDecodeControlSessionsCandidate(
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	raw []byte,
) ([]postgresControlSessionIdentity, error) {
	r, err := schema56PostgresExternalAdminPlaneProtocolWireNewFactReader(raw)
	if err != nil || r.domain(schema56PostgresExternalAdminPlaneProtocolWireControlSessionsDomain) != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil || !evidence.admissionClosed {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	leaseSHA256, err := r.digest()
	if err != nil || leaseSHA256 != evidence.factsSHA256 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	count, err := r.uint32Value()
	if err != nil || count != 5 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	sessions := make([]postgresControlSessionIdentity, 0, count)
	for index := uint32(0); index < count; index++ {
		identity, readErr := schema56PostgresExternalAdminPlaneProtocolWireReadControlSessionIdentityCandidate(r)
		if readErr != nil {
			return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
		}
		sessions = append(sessions, identity)
	}
	digest, err := r.digest()
	if err != nil || r.finish() != nil || digest != selector.controlSessionsSHA256 ||
		schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(sessions) != selector.controlSessionsSHA256 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	if _, err = newPostgresControlSessionSet(sessions...); err != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return sessions, nil
}

func schema56PostgresExternalAdminPlaneProtocolWireEncodeCrashControlSessionsCandidate(
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	sessions []postgresControlSessionIdentity,
) ([]byte, error) {
	if schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
		selector, evidence.stoppedReceiptSHA256, evidence,
	) != nil || schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(selector, sessions) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	w := &schema56PostgresExternalAdminPlaneProtocolWireFactWriter{}
	w.domain(schema56PostgresExternalAdminPlaneProtocolWireCrashControlSessionsDomain)
	w.digest(evidence.factsSHA256)
	w.uint32Value(uint32(len(sessions)))
	for _, identity := range sessions {
		schema56PostgresExternalAdminPlaneProtocolWireWriteControlSessionIdentityCandidate(w, identity)
	}
	w.digest(selector.controlSessionsSHA256)
	return w.seal(), nil
}

func schema56PostgresExternalAdminPlaneProtocolWireDecodeCrashControlSessionsCandidate(
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	raw []byte,
) ([]postgresControlSessionIdentity, error) {
	r, err := schema56PostgresExternalAdminPlaneProtocolWireNewFactReader(raw)
	if err != nil || r.domain(schema56PostgresExternalAdminPlaneProtocolWireCrashControlSessionsDomain) != nil ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			selector, evidence.stoppedReceiptSHA256, evidence,
		) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	crashSHA256, err := r.digest()
	if err != nil || crashSHA256 != evidence.factsSHA256 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	count, err := r.uint32Value()
	if err != nil || count != 5 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	sessions := make([]postgresControlSessionIdentity, 0, count)
	for index := uint32(0); index < count; index++ {
		identity, readErr := schema56PostgresExternalAdminPlaneProtocolWireReadControlSessionIdentityCandidate(r)
		if readErr != nil {
			return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
		}
		sessions = append(sessions, identity)
	}
	digest, err := r.digest()
	if err != nil || r.finish() != nil || digest != selector.controlSessionsSHA256 ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(selector, sessions) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return sessions, nil
}

func schema56PostgresExternalAdminPlaneProtocolWireEncodePinnedAdminSessionCandidate(
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	identity postgresControlSessionIdentity,
) ([]byte, error) {
	digest := schema56PostgresExternalAdminPlaneHostAdminSessionSHA256Candidate(identity)
	if schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil ||
		identity == (postgresControlSessionIdentity{}) ||
		schema56PostgresExternalAdminPlaneValidateOptionalHostAdminSessionCandidate(
			identity, digest, selector.clusterSystemID, selector.targetDatabaseOID, selector.targetDatabaseName,
		) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	w := &schema56PostgresExternalAdminPlaneProtocolWireFactWriter{}
	w.domain(schema56PostgresExternalAdminPlaneProtocolWirePinnedAdminSessionDomain)
	w.digest(evidence.factsSHA256)
	schema56PostgresExternalAdminPlaneProtocolWireWriteControlSessionIdentityCandidate(w, identity)
	w.digest(digest)
	return w.seal(), nil
}

func schema56PostgresExternalAdminPlaneProtocolWireDecodePinnedAdminSessionCandidate(
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	raw []byte,
) (postgresControlSessionIdentity, error) {
	r, err := schema56PostgresExternalAdminPlaneProtocolWireNewFactReader(raw)
	if err != nil || r.domain(schema56PostgresExternalAdminPlaneProtocolWirePinnedAdminSessionDomain) != nil ||
		schema56PostgresExternalAdminPlaneValidateLeaseEvidence(selector, evidence) != nil {
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	leaseSHA256, err := r.digest()
	if err != nil || leaseSHA256 != evidence.factsSHA256 {
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	identity, err := schema56PostgresExternalAdminPlaneProtocolWireReadControlSessionIdentityCandidate(r)
	if err != nil {
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	digest, err := r.digest()
	if err != nil || r.finish() != nil || identity == (postgresControlSessionIdentity{}) ||
		schema56PostgresExternalAdminPlaneValidateOptionalHostAdminSessionCandidate(
			identity, digest, selector.clusterSystemID, selector.targetDatabaseOID, selector.targetDatabaseName,
		) != nil {
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return identity, nil
}

func schema56PostgresExternalAdminPlaneProtocolWireEncodeHBAReceipt(evidence schema56PostgresExternalAdminPlaneLeaseEvidence, credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt, receipt schema56PostgresExternalAdminPlaneHBAFenceReceipt) ([]byte, error) {
	if schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(evidence, credential, receipt) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	w := &schema56PostgresExternalAdminPlaneProtocolWireFactWriter{}
	w.domain(schema56PostgresExternalAdminPlaneProtocolWireHBADomain)
	w.digest(receipt.credentialFenceSHA256)
	w.digest(receipt.exactRosterSHA256)
	w.digest(receipt.hbaPolicySHA256)
	w.uint64Value(receipt.hbaPolicyVersion)
	w.digest(receipt.hbaReloadSHA256)
	w.digest(receipt.controlSessionsSHA256)
	w.uint64Value(receipt.renewalSequence)
	w.boolValue(receipt.admissionClosed)
	w.digest(receipt.factsSHA256)
	return w.seal(), nil
}

func schema56PostgresExternalAdminPlaneProtocolWireDecodeHBAReceipt(evidence schema56PostgresExternalAdminPlaneLeaseEvidence, credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt, raw []byte) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	r, err := schema56PostgresExternalAdminPlaneProtocolWireNewFactReader(raw)
	if err != nil || r.domain(schema56PostgresExternalAdminPlaneProtocolWireHBADomain) != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	var v schema56PostgresExternalAdminPlaneHBAFenceReceipt
	if v.credentialFenceSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.exactRosterSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.hbaPolicySHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.hbaPolicyVersion, err = r.uint64Value(); err != nil {
		return v, err
	}
	if v.hbaReloadSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.controlSessionsSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.renewalSequence, err = r.uint64Value(); err != nil {
		return v, err
	}
	if v.admissionClosed, err = r.boolValue(); err != nil {
		return v, err
	}
	if v.factsSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if r.finish() != nil || schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(evidence, credential, v) != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return v, nil
}

func schema56PostgresExternalAdminPlaneProtocolWireEncodePasswordNullRequest(
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) ([]byte, error) {
	canonical, _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalPasswordNullRolesCandidate(request)
	if err != nil || !schema56PostgresRoleACLFenceBindingsEqual(request.roles, canonical) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	w := &schema56PostgresExternalAdminPlaneProtocolWireFactWriter{}
	w.domain(schema56PostgresExternalAdminPlaneProtocolWirePasswordNullRequestDomain)
	w.digest(schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullSelectorSHA256Candidate(request.selector))
	w.boolValue(request.expectedAdminRole != "")
	if request.expectedAdminRole != "" {
		w.stringValue(request.expectedAdminRole)
	}
	w.digest(request.roleACLFenceSHA256)
	w.uint32Value(uint32(len(canonical)))
	for _, role := range canonical {
		w.stringValue(role.Name)
		w.uint32Value(role.OID)
	}
	return w.seal(), nil
}

func schema56PostgresExternalAdminPlaneProtocolWireDecodePasswordNullRequest(
	selector schema56PostgresExternalAdminPlaneSelector,
	raw []byte,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate, error) {
	refused := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate{}
	r, err := schema56PostgresExternalAdminPlaneProtocolWireNewFactReader(raw)
	if err != nil || r.domain(schema56PostgresExternalAdminPlaneProtocolWirePasswordNullRequestDomain) != nil {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	selectorSHA, err := r.digest()
	if err != nil || selectorSHA != schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullSelectorSHA256Candidate(selector) {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	hasAdmin, err := r.boolValue()
	if err != nil {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	request := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate{selector: selector}
	if hasAdmin {
		request.expectedAdminRole, err = r.stringValue()
		if err != nil {
			return refused, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
		}
	}
	if request.roleACLFenceSHA256, err = r.digest(); err != nil {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	count, err := r.uint32Value()
	if err != nil || count == 0 || count > 256 {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	request.roles = make([]schema56PostgresRoleACLFenceRoleBinding, count)
	for index := range request.roles {
		if request.roles[index].Name, err = r.stringValue(); err != nil {
			return refused, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
		}
		if request.roles[index].OID, err = r.uint32Value(); err != nil {
			return refused, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
		}
	}
	canonical, _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentCanonicalPasswordNullRolesCandidate(request)
	if err != nil || r.finish() != nil || !schema56PostgresRoleACLFenceBindingsEqual(request.roles, canonical) {
		return refused, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return request, nil
}

func schema56PostgresExternalAdminPlaneProtocolWireEncodeCrashOwnerEvidence(selector schema56PostgresExternalAdminPlaneSelector, stopped [sha256.Size]byte, evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence) ([]byte, error) {
	if schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(selector, stopped, evidence) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	w := &schema56PostgresExternalAdminPlaneProtocolWireFactWriter{}
	w.domain(schema56PostgresExternalAdminPlaneProtocolWireCrashDomain)
	w.digest(evidence.selectorSHA256)
	w.digest(evidence.stoppedReceiptSHA256)
	w.digest(evidence.ownerID)
	w.uint64Value(evidence.epoch)
	w.digest(evidence.externalAuthoritySHA)
	w.boolValue(evidence.admissionClosed)
	w.digest(evidence.factsSHA256)
	return w.seal(), nil
}

func schema56PostgresExternalAdminPlaneProtocolWireDecodeCrashOwnerEvidence(selector schema56PostgresExternalAdminPlaneSelector, stopped [sha256.Size]byte, raw []byte) (schema56PostgresExternalAdminPlaneCrashOwnerEvidence, error) {
	r, err := schema56PostgresExternalAdminPlaneProtocolWireNewFactReader(raw)
	if err != nil || r.domain(schema56PostgresExternalAdminPlaneProtocolWireCrashDomain) != nil {
		return schema56PostgresExternalAdminPlaneCrashOwnerEvidence{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	var v schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	if v.selectorSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.stoppedReceiptSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if v.ownerID, err = r.digest(); err != nil {
		return v, err
	}
	if v.epoch, err = r.uint64Value(); err != nil {
		return v, err
	}
	if v.externalAuthoritySHA, err = r.digest(); err != nil {
		return v, err
	}
	if v.admissionClosed, err = r.boolValue(); err != nil {
		return v, err
	}
	if v.factsSHA256, err = r.digest(); err != nil {
		return v, err
	}
	if r.finish() != nil || schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(selector, stopped, v) != nil {
		return schema56PostgresExternalAdminPlaneCrashOwnerEvidence{}, errSchema56PostgresExternalAdminPlaneProtocolWireCandidate
	}
	return v, nil
}
