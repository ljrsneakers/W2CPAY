package migration

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"reflect"
	"sync"
)

const schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSchemaCandidate = "w2cpay.schema56-control-session-attestor.v1"

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelRequestCandidate struct {
	Schema      string `json:"schema"`
	RequestID   string `json:"request_id"`
	SelectorHex string `json:"selector_hex"`
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelResponseCandidate struct {
	Schema                string `json:"schema"`
	RequestID             string `json:"request_id"`
	RequestSHA256         string `json:"request_sha256"`
	ControlSessionsSHA256 string `json:"control_sessions_sha256,omitempty"`
	Refused               bool   `json:"refused"`
}

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelDialCandidate func(
	context.Context,
) (net.Conn, error)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelClientCandidate struct {
	dial schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelDialCandidate
}

var _ schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorCandidate = (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelClientCandidate)(nil)

func newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelClientCandidate(
	dial schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelDialCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelClientCandidate, error) {
	if dial == nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelClientCandidate{dial: dial}, nil
}

func (client *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelClientCandidate) attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
	ctx context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
) ([sha256.Size]byte, error) {
	if client == nil || client.dial == nil || ctx == nil || ctx.Err() != nil ||
		schema56PostgresExternalAdminPlaneValidateSelector(selector) != nil {
		return [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelNewRequestCandidate(selector)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	requestRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelMarshalRequestCandidate(request)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	connection, err := client.dial(ctx)
	if err != nil || schema56PostgresExternalAdminPlaneNilInterface(connection) {
		return [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer connection.Close()
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSetDeadlineCandidate(ctx, connection)
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWriteFrameCandidate(connection, requestRaw) != nil {
		return [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	responseRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReadFrameCandidate(connection)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	response, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelDecodeResponseCandidate(responseRaw)
	requestSHA256 := sha256.Sum256(requestRaw)
	if err != nil || response.Refused || response.RequestID != request.RequestID ||
		response.RequestSHA256 != hex.EncodeToString(requestSHA256[:]) {
		return [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	digestRaw, err := hex.DecodeString(response.ControlSessionsSHA256)
	if err != nil || len(digestRaw) != sha256.Size {
		return [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	var digest [sha256.Size]byte
	copy(digest[:], digestRaw)
	if digest != selector.controlSessionsSHA256 {
		return [sha256.Size]byte{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return digest, nil
}

// The server owns no listener or socket path. A service manager supplies an
// already accepted connection; the Linux wrapper authenticates both process
// UIDs before this protocol handler is entered.
type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelServerCandidate struct {
	source schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorCandidate
	mu     sync.Mutex
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelServerCandidate(
	source schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionAttestorCandidate,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelServerCandidate, error) {
	if schema56PostgresExternalAdminPlaneNilInterface(source) || reflect.ValueOf(source).Kind() != reflect.Pointer {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelServerCandidate{source: source}, nil
}

func newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelServerFromPlaneCandidate(
	ctx context.Context,
	plane *schema56PostgresControlPlane,
	selector schema56PostgresExternalAdminPlaneSelector,
) (*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelServerCandidate, error) {
	source, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorCandidate(
		ctx, plane, selector,
	)
	if err != nil {
		return nil, err
	}
	return newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelServerCandidate(source)
}

func (server *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelServerCandidate) serveConnectionCandidate(
	ctx context.Context,
	connection net.Conn,
) error {
	if server == nil || schema56PostgresExternalAdminPlaneNilInterface(server.source) ||
		ctx == nil || ctx.Err() != nil || schema56PostgresExternalAdminPlaneNilInterface(connection) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	defer connection.Close()
	schema56PostgresExternalAdminPlaneProtocolControllerHostAgentSetDeadlineCandidate(ctx, connection)
	requestRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReadFrameCandidate(connection)
	if err != nil {
		return err
	}
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelDecodeRequestCandidate(requestRaw)
	if err != nil {
		return err
	}
	requestSHA256 := sha256.Sum256(requestRaw)
	response := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelResponseCandidate{
		Schema:        schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSchemaCandidate,
		RequestID:     request.RequestID,
		RequestSHA256: hex.EncodeToString(requestSHA256[:]),
	}
	selectorRaw, decodeErr := hex.DecodeString(request.SelectorHex)
	selector, selectorErr := schema56PostgresExternalAdminPlaneProtocolWireDecodeSelector(selectorRaw)
	var digest [sha256.Size]byte
	var attestErr error
	if decodeErr == nil && selectorErr == nil {
		server.mu.Lock()
		digest, attestErr = server.source.attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
			ctx, selector,
		)
		server.mu.Unlock()
	}
	if decodeErr != nil || selectorErr != nil || attestErr != nil || digest != selector.controlSessionsSHA256 {
		response.Refused = true
	} else {
		response.ControlSessionsSHA256 = hex.EncodeToString(digest[:])
	}
	responseRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelMarshalResponseCandidate(response)
	if err != nil || schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWriteFrameCandidate(connection, responseRaw) != nil {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	if response.Refused {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelNewRequestCandidate(
	selector schema56PostgresExternalAdminPlaneSelector,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelRequestCandidate, error) {
	selectorRaw, err := schema56PostgresExternalAdminPlaneProtocolWireEncodeSelector(selector)
	if err != nil {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelRequestCandidate{}, err
	}
	var requestID [sha256.Size]byte
	if _, err := rand.Read(requestID[:]); err != nil || requestID == ([sha256.Size]byte{}) {
		return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelRequestCandidate{},
			errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelRequestCandidate{
		Schema:    schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSchemaCandidate,
		RequestID: hex.EncodeToString(requestID[:]), SelectorHex: hex.EncodeToString(selectorRaw),
	}, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelMarshalRequestCandidate(
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelRequestCandidate,
) ([]byte, error) {
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelValidateRequestCandidate(request) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return json.Marshal(request)
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelDecodeRequestCandidate(
	raw []byte,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelRequestCandidate, error) {
	var request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelRequestCandidate
	if len(raw) == 0 || len(raw) > schema56PostgresExternalAdminPlaneProtocolControllerHostAgentMaximumFrameCandidate ||
		schema56PostgresExternalAdminPlaneProtocolWireDecodeCanonical(raw, &request) != nil ||
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelValidateRequestCandidate(request) != nil {
		return request, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return request, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelValidateRequestCandidate(
	request schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelRequestCandidate,
) error {
	if request.Schema != schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSchemaCandidate ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidHex(request.RequestID, sha256.Size) ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidFactHex(request.SelectorHex) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelMarshalResponseCandidate(
	response schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelResponseCandidate,
) ([]byte, error) {
	if schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelValidateResponseCandidate(response) != nil {
		return nil, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return json.Marshal(response)
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelDecodeResponseCandidate(
	raw []byte,
) (schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelResponseCandidate, error) {
	var response schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelResponseCandidate
	if len(raw) == 0 || len(raw) > schema56PostgresExternalAdminPlaneProtocolControllerHostAgentMaximumFrameCandidate ||
		schema56PostgresExternalAdminPlaneProtocolWireDecodeCanonical(raw, &response) != nil ||
		schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelValidateResponseCandidate(response) != nil {
		return response, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return response, nil
}

func schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelValidateResponseCandidate(
	response schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelResponseCandidate,
) error {
	if response.Schema != schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSchemaCandidate ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidHex(response.RequestID, sha256.Size) ||
		!schema56PostgresExternalAdminPlaneProtocolWireValidHex(response.RequestSHA256, sha256.Size) ||
		(response.Refused && response.ControlSessionsSHA256 != "") ||
		(!response.Refused && !schema56PostgresExternalAdminPlaneProtocolWireValidHex(response.ControlSessionsSHA256, sha256.Size)) {
		return errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	return nil
}
