package migration

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"reflect"
	"sync"
	"time"
)

var errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate = errors.New(
	"schema56 PostgreSQL external admin-plane HTTP transport candidate refused",
)

type schema56PostgresExternalAdminPlaneProtocolHTTPPosterCandidate interface {
	externalAuthorityIdentitySHA256() [sha256.Size]byte
	postCanonical(context.Context, string, []byte) ([]byte, error)
}

// schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate binds the
// authenticated byte channel to the protocol root interfaces. Every mutation
// has a fresh request ID. A transport error is never guessed: the client asks
// the external controller to resolve the exact operation, request ID and
// request digest under a detached, bounded context.
type schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate struct {
	poster          schema56PostgresExternalAdminPlaneProtocolHTTPPosterCandidate
	identity        [sha256.Size]byte
	resolveTimeout  time.Duration
	resolveAttempts uint32
}

var _ schema56PostgresExternalAdminPlaneProtocolTransportCandidate = (*schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate(
	client *schema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate,
	resolveTimeout time.Duration,
	resolveAttempts uint32,
) (*schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate, error) {
	return schema56PostgresExternalAdminPlaneProtocolNewHTTPTransportCandidate(
		client,
		resolveTimeout,
		resolveAttempts,
	)
}

func schema56PostgresExternalAdminPlaneProtocolNewHTTPTransportCandidate(
	poster schema56PostgresExternalAdminPlaneProtocolHTTPPosterCandidate,
	resolveTimeout time.Duration,
	resolveAttempts uint32,
) (*schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate, error) {
	if schema56PostgresExternalAdminPlaneNilInterface(poster) ||
		reflect.ValueOf(poster).Kind() != reflect.Pointer ||
		resolveTimeout <= 0 || resolveTimeout > 30*time.Second ||
		resolveAttempts == 0 || resolveAttempts > 8 {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	identity := poster.externalAuthorityIdentitySHA256()
	if identity == ([sha256.Size]byte{}) {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate{
		poster:          poster,
		identity:        identity,
		resolveTimeout:  resolveTimeout,
		resolveAttempts: resolveAttempts,
	}, nil
}

func (transport *schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate) externalAuthorityIdentitySHA256() [sha256.Size]byte {
	if transport == nil {
		return [sha256.Size]byte{}
	}
	return transport.identity
}

func (transport *schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate) acquireChangeLease(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
) (context.Context, schema56PostgresExternalAdminPlaneProtocolChangeSessionCandidate, error) {
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if ctx == nil || ctx.Err() != nil || err != nil {
		return nil, nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	response, err := transport.mutate(ctx, schema56PostgresExternalAdminPlaneProtocolHTTPAcquireChangePath,
		schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
			Schema:      schema56PostgresExternalAdminPlaneProtocolWireSchema,
			Operation:   schema56PostgresExternalAdminPlaneProtocolWireAcquireChange,
			SelectorHex: hex.EncodeToString(selectorRaw),
		})
	if err != nil {
		return nil, nil, err
	}
	evidenceRaw, decodeErr := hex.DecodeString(response.LeaseEvidenceHex)
	evidence, evidenceErr := schema56PostgresExternalAdminPlaneProtocolWireDecodeLeaseEvidence(selector, evidenceRaw)
	if decodeErr != nil || evidenceErr != nil {
		return nil, nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	lifetime := schema56PostgresExternalAdminPlaneNewLeaseLifetime()
	evidence.lifetime = lifetime
	leaseContext, cancel := context.WithCancel(ctx)
	session := &schema56PostgresExternalAdminPlaneProtocolHTTPChangeSessionCandidate{
		transport:  transport,
		selector:   selector,
		evidence:   evidence,
		sessionID:  response.SessionID,
		sessionKey: response.SessionKey,
		lifetime:   lifetime,
		cancel:     cancel,
	}
	return leaseContext, session, nil
}

func (transport *schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate) acquireCrashRecoveryOwner(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	stoppedReceiptSHA256 [sha256.Size]byte,
) (context.Context, schema56PostgresExternalAdminPlaneProtocolCrashSessionCandidate, error) {
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if ctx == nil || ctx.Err() != nil || err != nil || stoppedReceiptSHA256 == ([sha256.Size]byte{}) {
		return nil, nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	response, err := transport.mutate(ctx, schema56PostgresExternalAdminPlaneProtocolHTTPAcquireCrashPath,
		schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
			Schema:               schema56PostgresExternalAdminPlaneProtocolWireSchema,
			Operation:            schema56PostgresExternalAdminPlaneProtocolWireAcquireCrash,
			SelectorHex:          hex.EncodeToString(selectorRaw),
			StoppedReceiptSHA256: hex.EncodeToString(stoppedReceiptSHA256[:]),
		})
	if err != nil {
		return nil, nil, err
	}
	evidenceRaw, decodeErr := hex.DecodeString(response.CrashOwnerEvidenceHex)
	evidence, evidenceErr := schema56PostgresExternalAdminPlaneProtocolWireDecodeCrashOwnerEvidence(
		selector,
		stoppedReceiptSHA256,
		evidenceRaw,
	)
	if decodeErr != nil || evidenceErr != nil ||
		subtle.ConstantTimeCompare(evidence.externalAuthoritySHA[:], transport.identity[:]) != 1 {
		return nil, nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	ownerContext, cancel := context.WithCancel(ctx)
	session := &schema56PostgresExternalAdminPlaneProtocolHTTPCrashSessionCandidate{
		transport:  transport,
		evidence:   evidence,
		sessionID:  response.SessionID,
		sessionKey: response.SessionKey,
		cancel:     cancel,
	}
	return ownerContext, session, nil
}

func (transport *schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate) mutate(
	ctx context.Context,
	path string,
	request schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	if transport == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneNilInterface(transport.poster) {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	requestID, err := schema56PostgresExternalAdminPlaneProtocolHTTPRandomHex(schema56PostgresExternalAdminPlaneProtocolWireRequestIDBytes)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, err
	}
	request.RequestID = requestID
	requestRaw, err := schema56PostgresExternalAdminPlaneProtocolWireMarshalRequest(request)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, err
	}
	requestSHA256 := sha256.Sum256(requestRaw)
	responseRaw, postErr := transport.poster.postCanonical(ctx, path, requestRaw)
	if postErr == nil {
		return schema56PostgresExternalAdminPlaneProtocolHTTPValidateMutationResponse(
			responseRaw,
			request.Operation,
			requestID,
			requestSHA256,
		)
	}
	return transport.resolveMutation(request.Operation, requestID, requestSHA256)
}

func (transport *schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate) resolveMutation(
	operation schema56PostgresExternalAdminPlaneProtocolWireOperation,
	requestID string,
	requestSHA256 [sha256.Size]byte,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	resolveContext, cancel := context.WithTimeout(context.Background(), transport.resolveTimeout)
	defer cancel()
	for attempt := uint32(0); attempt < transport.resolveAttempts; attempt++ {
		resolveID, err := schema56PostgresExternalAdminPlaneProtocolHTTPRandomHex(schema56PostgresExternalAdminPlaneProtocolWireRequestIDBytes)
		if err != nil {
			break
		}
		request := schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
			Schema:               schema56PostgresExternalAdminPlaneProtocolWireSchema,
			Operation:            schema56PostgresExternalAdminPlaneProtocolWireResolve,
			RequestID:            resolveID,
			ResolveOperation:     operation,
			ResolveRequestID:     requestID,
			ResolveRequestSHA256: hex.EncodeToString(requestSHA256[:]),
		}
		raw, err := schema56PostgresExternalAdminPlaneProtocolWireMarshalRequest(request)
		if err != nil {
			break
		}
		resolveSHA256 := sha256.Sum256(raw)
		responseRaw, err := transport.poster.postCanonical(
			resolveContext,
			schema56PostgresExternalAdminPlaneProtocolHTTPResolvePath,
			raw,
		)
		if err != nil {
			continue
		}
		response, err := schema56PostgresExternalAdminPlaneProtocolHTTPValidateMutationResponse(
			responseRaw,
			schema56PostgresExternalAdminPlaneProtocolWireResolve,
			resolveID,
			resolveSHA256,
		)
		if err != nil {
			return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{}, err
		}
		switch response.Disposition {
		case schema56PostgresExternalAdminPlaneProtocolWireCommitted:
			committedRaw, decodeErr := hex.DecodeString(response.CommittedResponseHex)
			if decodeErr != nil {
				return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
					errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
			}
			return schema56PostgresExternalAdminPlaneProtocolHTTPValidateMutationResponse(
				committedRaw,
				operation,
				requestID,
				requestSHA256,
			)
		case schema56PostgresExternalAdminPlaneProtocolWireNotCommitted:
			return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
		case schema56PostgresExternalAdminPlaneProtocolWirePending:
			continue
		default:
			return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
				errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
		}
	}
	return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
		errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
}

func schema56PostgresExternalAdminPlaneProtocolHTTPValidateMutationResponse(
	raw []byte,
	operation schema56PostgresExternalAdminPlaneProtocolWireOperation,
	requestID string,
	requestSHA256 [sha256.Size]byte,
) (schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate, error) {
	response, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeResponse(raw)
	if err != nil || response.Operation != operation || response.RequestID != requestID {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	gotSHA256, err := schema56PostgresExternalAdminPlaneProtocolHTTPDecodeDigest(response.RequestSHA256)
	if err != nil || subtle.ConstantTimeCompare(gotSHA256[:], requestSHA256[:]) != 1 {
		return schema56PostgresExternalAdminPlaneProtocolWireResponseCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	return response, nil
}

func schema56PostgresExternalAdminPlaneProtocolHTTPRandomHex(size int) (string, error) {
	if size <= 0 || size > 64 {
		return "", errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	raw := make([]byte, size)
	if _, err := rand.Read(raw); err != nil {
		return "", errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	return hex.EncodeToString(raw), nil
}

type schema56PostgresExternalAdminPlaneProtocolHTTPChangeSessionCandidate struct {
	transport  *schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	selector   schema56PostgresExternalAdminPlaneSelector
	evidence   schema56PostgresExternalAdminPlaneLeaseEvidence
	sessionID  string
	sessionKey string
	lifetime   *schema56PostgresExternalAdminPlaneLeaseLifetime
	cancel     context.CancelFunc

	mu     sync.Mutex
	active bool
	closed bool
}

func (session *schema56PostgresExternalAdminPlaneProtocolHTTPChangeSessionCandidate) leaseEvidence() (schema56PostgresExternalAdminPlaneLeaseEvidence, error) {
	if session == nil || session.lifetime == nil || !session.lifetime.isOpen() {
		return schema56PostgresExternalAdminPlaneLeaseEvidence{}, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.closed || session.active {
		return schema56PostgresExternalAdminPlaneLeaseEvidence{}, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	return session.evidence, nil
}

func (session *schema56PostgresExternalAdminPlaneProtocolHTTPChangeSessionCandidate) fenceCredentials(ctx context.Context, selector schema56PostgresExternalAdminPlaneSelector, evidence schema56PostgresExternalAdminPlaneLeaseEvidence) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	finish, err := session.begin(ctx)
	if err != nil || selector != session.selector || evidence.factsSHA256 != session.evidence.factsSHA256 || !evidence.lifetime.isOpen() {
		if finish != nil {
			finish()
		}
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	defer finish()
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}, err
	}
	evidenceRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeLeaseEvidence(selector, evidence)
	if err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}, err
	}
	response, err := session.transport.mutate(ctx, schema56PostgresExternalAdminPlaneProtocolHTTPFenceCredentialsPath, schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{Schema: schema56PostgresExternalAdminPlaneProtocolWireSchema, Operation: schema56PostgresExternalAdminPlaneProtocolWireFenceCredentials, SelectorHex: hex.EncodeToString(selectorRaw), SessionID: session.sessionID, SessionKey: session.sessionKey, LeaseEvidenceHex: hex.EncodeToString(evidenceRaw)})
	if err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}, err
	}
	raw, err := hex.DecodeString(response.CredentialReceiptHex)
	if err != nil {
		return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{}, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolWireDecodeCredentialReceipt(selector, evidence, raw)
}

func (session *schema56PostgresExternalAdminPlaneProtocolHTTPChangeSessionCandidate) closeHostAdmission(ctx context.Context, selector schema56PostgresExternalAdminPlaneSelector, evidence schema56PostgresExternalAdminPlaneLeaseEvidence, credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	finish, err := session.begin(ctx)
	if err != nil || selector != session.selector || evidence.factsSHA256 != session.evidence.factsSHA256 || !evidence.lifetime.isOpen() {
		if finish != nil {
			finish()
		}
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{}, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	defer finish()
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{}, err
	}
	evidenceRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeLeaseEvidence(selector, evidence)
	if err != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{}, err
	}
	credentialRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCredentialReceipt(selector, evidence, credential)
	if err != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{}, err
	}
	response, err := session.transport.mutate(ctx, schema56PostgresExternalAdminPlaneProtocolHTTPCloseAdmissionPath, schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{Schema: schema56PostgresExternalAdminPlaneProtocolWireSchema, Operation: schema56PostgresExternalAdminPlaneProtocolWireCloseAdmission, SelectorHex: hex.EncodeToString(selectorRaw), SessionID: session.sessionID, SessionKey: session.sessionKey, LeaseEvidenceHex: hex.EncodeToString(evidenceRaw), CredentialReceiptHex: hex.EncodeToString(credentialRaw)})
	if err != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{}, err
	}
	raw, err := hex.DecodeString(response.HBAReceiptHex)
	if err != nil {
		return schema56PostgresExternalAdminPlaneHBAFenceReceipt{}, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolWireDecodeHBAReceipt(evidence, credential, raw)
}

func (session *schema56PostgresExternalAdminPlaneProtocolHTTPChangeSessionCandidate) pinnedAdminSessionIdentityCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (postgresControlSessionIdentity, error) {
	finish, err := session.begin(ctx)
	if err != nil || selector != session.selector || evidence.factsSHA256 != session.evidence.factsSHA256 ||
		!evidence.lifetime.isOpen() {
		if finish != nil {
			finish()
		}
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	defer finish()
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		return postgresControlSessionIdentity{}, err
	}
	evidenceRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeLeaseEvidence(selector, evidence)
	if err != nil {
		return postgresControlSessionIdentity{}, err
	}
	response, err := session.transport.mutate(
		ctx,
		schema56PostgresExternalAdminPlaneProtocolHTTPAttestPinnedAdminPath,
		schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
			Schema:           schema56PostgresExternalAdminPlaneProtocolWireSchema,
			Operation:        schema56PostgresExternalAdminPlaneProtocolWireAttestPinnedAdmin,
			SelectorHex:      hex.EncodeToString(selectorRaw),
			SessionID:        session.sessionID,
			SessionKey:       session.sessionKey,
			LeaseEvidenceHex: hex.EncodeToString(evidenceRaw),
		},
	)
	if err != nil {
		return postgresControlSessionIdentity{}, err
	}
	raw, err := hex.DecodeString(response.PinnedAdminSessionHex)
	if err != nil {
		return postgresControlSessionIdentity{}, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolWireDecodePinnedAdminSessionCandidate(
		selector, evidence, raw,
	)
}

func (session *schema56PostgresExternalAdminPlaneProtocolHTTPChangeSessionCandidate) terminateExactControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	finish, err := session.begin(ctx)
	if err != nil || selector != session.selector || evidence.factsSHA256 != session.evidence.factsSHA256 ||
		!evidence.lifetime.isOpen() {
		if finish != nil {
			finish()
		}
		return errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	defer finish()
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		return err
	}
	evidenceRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeLeaseEvidence(selector, evidence)
	if err != nil {
		return err
	}
	controlsRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeControlSessionsCandidate(
		selector, evidence, sessions,
	)
	if err != nil {
		return err
	}
	_, err = session.transport.mutate(
		ctx,
		schema56PostgresExternalAdminPlaneProtocolHTTPTerminateControlsPath,
		schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
			Schema:             schema56PostgresExternalAdminPlaneProtocolWireSchema,
			Operation:          schema56PostgresExternalAdminPlaneProtocolWireTerminateControls,
			SelectorHex:        hex.EncodeToString(selectorRaw),
			SessionID:          session.sessionID,
			SessionKey:         session.sessionKey,
			LeaseEvidenceHex:   hex.EncodeToString(evidenceRaw),
			ControlSessionsHex: hex.EncodeToString(controlsRaw),
		},
	)
	return err
}

func (session *schema56PostgresExternalAdminPlaneProtocolHTTPChangeSessionCandidate) attestRolePasswordsNullCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullRequestCandidate,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate, error) {
	finish, err := session.begin(ctx)
	if err != nil || selector != session.selector || request.selector != selector ||
		evidence.factsSHA256 != session.evidence.factsSHA256 || !evidence.lifetime.isOpen() {
		if finish != nil {
			finish()
		}
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	defer finish()
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}, err
	}
	evidenceRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeLeaseEvidence(selector, evidence)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}, err
	}
	proofRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodePasswordNullRequest(request)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}, err
	}
	response, err := session.transport.mutate(
		ctx,
		schema56PostgresExternalAdminPlaneProtocolHTTPAttestPasswordNullPath,
		schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
			Schema:                 schema56PostgresExternalAdminPlaneProtocolWireSchema,
			Operation:              schema56PostgresExternalAdminPlaneProtocolWireAttestPasswordNull,
			SelectorHex:            hex.EncodeToString(selectorRaw),
			SessionID:              session.sessionID,
			SessionKey:             session.sessionKey,
			LeaseEvidenceHex:       hex.EncodeToString(evidenceRaw),
			PasswordNullRequestHex: hex.EncodeToString(proofRaw),
		},
	)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{}, err
	}
	raw, err := hex.DecodeString(response.PasswordNullAttestationHex)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentPasswordNullAttestationCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentDecodePasswordNullAttestationCandidate(
		request, raw,
	)
}

func (session *schema56PostgresExternalAdminPlaneProtocolHTTPChangeSessionCandidate) releaseMaintainingClosedAdmission(ctx context.Context) error {
	return session.finish(ctx, schema56PostgresExternalAdminPlaneProtocolHTTPReleaseChangePath,
		schema56PostgresExternalAdminPlaneProtocolWireReleaseChange)
}

func (session *schema56PostgresExternalAdminPlaneProtocolHTTPChangeSessionCandidate) failStop(ctx context.Context) error {
	return session.finish(ctx, schema56PostgresExternalAdminPlaneProtocolHTTPFailStopChangePath,
		schema56PostgresExternalAdminPlaneProtocolWireFailStopChange)
}

func (session *schema56PostgresExternalAdminPlaneProtocolHTTPChangeSessionCandidate) finish(
	ctx context.Context,
	path string,
	operation schema56PostgresExternalAdminPlaneProtocolWireOperation,
) error {
	finish, err := session.begin(ctx)
	if err != nil {
		return err
	}
	defer finish()
	_, err = session.transport.mutate(ctx, path, schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{Schema: schema56PostgresExternalAdminPlaneProtocolWireSchema, Operation: operation, SessionID: session.sessionID, SessionKey: session.sessionKey})
	if err != nil {
		return err
	}
	session.mu.Lock()
	session.closed = true
	session.mu.Unlock()
	session.lifetime.close()
	session.cancel()
	return nil
}

func (session *schema56PostgresExternalAdminPlaneProtocolHTTPChangeSessionCandidate) begin(ctx context.Context) (func(), error) {
	if session == nil || session.transport == nil || ctx == nil || ctx.Err() != nil || session.lifetime == nil || !session.lifetime.isOpen() {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	session.mu.Lock()
	if session.closed || session.active {
		session.mu.Unlock()
		return nil, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	session.active = true
	session.mu.Unlock()
	var once sync.Once
	return func() { once.Do(func() { session.mu.Lock(); session.active = false; session.mu.Unlock() }) }, nil
}

type schema56PostgresExternalAdminPlaneProtocolHTTPCrashSessionCandidate struct {
	transport    *schema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	evidence     schema56PostgresExternalAdminPlaneCrashOwnerEvidence
	sessionID    string
	sessionKey   string
	cancel       context.CancelFunc
	mu           sync.Mutex
	active       bool
	closed       bool
	controlsDone bool
}

func (session *schema56PostgresExternalAdminPlaneProtocolHTTPCrashSessionCandidate) crashOwnerEvidence() (schema56PostgresExternalAdminPlaneCrashOwnerEvidence, error) {
	if session == nil {
		return schema56PostgresExternalAdminPlaneCrashOwnerEvidence{}, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	session.mu.Lock()
	defer session.mu.Unlock()
	if session.closed || session.active || session.controlsDone {
		return schema56PostgresExternalAdminPlaneCrashOwnerEvidence{}, errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	return session.evidence, nil
}

func (session *schema56PostgresExternalAdminPlaneProtocolHTTPCrashSessionCandidate) terminateExactCrashControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneCrashOwnerEvidence,
	sessions []postgresControlSessionIdentity,
) error {
	if session == nil || session.transport == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateCrashOwnerEvidence(
			selector, evidence.stoppedReceiptSHA256, evidence,
		) != nil || evidence.factsSHA256 != session.evidence.factsSHA256 ||
		schema56PostgresExternalAdminPlaneValidateProcessDeathControlSessions(selector, sessions) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	session.mu.Lock()
	if session.closed || session.active || session.controlsDone {
		session.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	session.active = true
	session.mu.Unlock()
	defer func() { session.mu.Lock(); session.active = false; session.mu.Unlock() }()
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		return err
	}
	evidenceRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCrashOwnerEvidence(
		selector, evidence.stoppedReceiptSHA256, evidence,
	)
	if err != nil {
		return err
	}
	controlsRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeCrashControlSessionsCandidate(
		selector, evidence, sessions,
	)
	if err != nil {
		return err
	}
	_, err = session.transport.mutate(
		ctx,
		schema56PostgresExternalAdminPlaneProtocolHTTPTerminateCrashControlsPath,
		schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
			Schema:                schema56PostgresExternalAdminPlaneProtocolWireSchema,
			Operation:             schema56PostgresExternalAdminPlaneProtocolWireTerminateCrashControls,
			SelectorHex:           hex.EncodeToString(selectorRaw),
			SessionID:             session.sessionID,
			SessionKey:            session.sessionKey,
			CrashOwnerEvidenceHex: hex.EncodeToString(evidenceRaw),
			ControlSessionsHex:    hex.EncodeToString(controlsRaw),
		},
	)
	if err == nil {
		session.mu.Lock()
		session.controlsDone = true
		session.mu.Unlock()
	}
	return err
}

func (session *schema56PostgresExternalAdminPlaneProtocolHTTPCrashSessionCandidate) releaseMaintainingClosedAdmission(ctx context.Context) error {
	if session == nil || session.transport == nil || ctx == nil || ctx.Err() != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	session.mu.Lock()
	if session.closed || session.active {
		session.mu.Unlock()
		return errSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate
	}
	session.active = true
	session.mu.Unlock()
	defer func() { session.mu.Lock(); session.active = false; session.mu.Unlock() }()
	_, err := session.transport.mutate(ctx, schema56PostgresExternalAdminPlaneProtocolHTTPReleaseCrashPath, schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{Schema: schema56PostgresExternalAdminPlaneProtocolWireSchema, Operation: schema56PostgresExternalAdminPlaneProtocolWireReleaseCrash, SessionID: session.sessionID, SessionKey: session.sessionKey})
	if err != nil {
		return err
	}
	session.mu.Lock()
	session.closed = true
	session.mu.Unlock()
	session.cancel()
	return nil
}
