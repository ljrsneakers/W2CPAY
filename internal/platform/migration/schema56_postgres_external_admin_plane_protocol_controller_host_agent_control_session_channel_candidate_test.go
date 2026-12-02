package migration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"sync"
	"testing"
	"time"
)

type schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSourceTestCandidate struct {
	mu     sync.Mutex
	calls  int
	drift  bool
	refuse bool
}

func (source *schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSourceTestCandidate) attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
	_ context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
) ([sha256.Size]byte, error) {
	source.mu.Lock()
	defer source.mu.Unlock()
	source.calls++
	if source.refuse {
		return [sha256.Size]byte{}, errSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentCandidate
	}
	digest := selector.controlSessionsSHA256
	if source.drift {
		digest[0] ^= 0xff
	}
	return digest, nil
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelRoundTripCandidate(
	t *testing.T,
) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	source := &schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSourceTestCandidate{}
	server, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelServerCandidate(source)
	if err != nil {
		t.Fatal(err)
	}
	serverErrors := make(chan error, 2)
	client, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelClientCandidate(
		func(ctx context.Context) (net.Conn, error) {
			caller, service := net.Pipe()
			go func() { serverErrors <- server.serveConnectionCandidate(ctx, service) }()
			return caller, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for range 2 {
		digest, attestErr := client.attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
			ctx, selector,
		)
		if attestErr != nil || digest != selector.controlSessionsSHA256 {
			t.Fatalf("channel digest = %x, err = %v", digest, attestErr)
		}
	}
	for range 2 {
		if err := <-serverErrors; err != nil {
			t.Fatal(err)
		}
	}
	source.mu.Lock()
	defer source.mu.Unlock()
	if source.calls != 2 {
		t.Fatalf("source calls = %d", source.calls)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelUsesLiveControlPlaneCandidate(
	t *testing.T,
) {
	plane := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlPlaneAttestorTestPlane(t)
	defer func() { _ = plane.Close() }()
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	selector.clusterSystemID = plane.target.ClusterSystemIdentifier
	selector.targetDatabaseOID = plane.target.DatabaseOID
	selector.targetDatabaseName = plane.target.DatabaseName
	selector.controlSessionsSHA256 = schema56PostgresAdminPlaneAuthorityControlSessionsSHA256(
		plane.identities.all(),
	)
	server, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelServerFromPlaneCandidate(
		context.Background(), plane, selector,
	)
	if err != nil {
		t.Fatal(err)
	}
	client, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelClientCandidate(
		func(ctx context.Context) (net.Conn, error) {
			caller, service := net.Pipe()
			go func() { _ = server.serveConnectionCandidate(ctx, service) }()
			return caller, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if digest, err := client.attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
		context.Background(), selector,
	); err != nil || digest != selector.controlSessionsSHA256 {
		t.Fatalf("live control-plane channel digest = %x, err = %v", digest, err)
	}
	identity := plane.sessions[0].identity
	attestation := plane.sessions[0].attestation
	identity.CurrentUser = "spliced_effective_role"
	attestation.CurrentUser = identity.CurrentUser
	plane.sessions[0].reattestFn = func(context.Context) (
		postgresControlSessionIdentity,
		schema56PostgresControlSessionAttestation,
		error,
	) {
		return identity, attestation, nil
	}
	if _, err := client.attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
		context.Background(), selector,
	); err == nil {
		t.Fatal("channel accepted live effective-role drift")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelRefusesDriftCandidate(
	t *testing.T,
) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	for _, source := range []*schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSourceTestCandidate{
		{drift: true},
		{refuse: true},
	} {
		server, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelServerCandidate(source)
		if err != nil {
			t.Fatal(err)
		}
		client, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelClientCandidate(
			func(ctx context.Context) (net.Conn, error) {
				caller, service := net.Pipe()
				go func() { _ = server.serveConnectionCandidate(ctx, service) }()
				return caller, nil
			},
		)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
			context.Background(), selector,
		); err == nil {
			t.Fatal("accepted refused or drifted cooperative attestation")
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelBindsResponseCandidate(
	t *testing.T,
) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	client, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelClientCandidate(
		func(context.Context) (net.Conn, error) {
			caller, service := net.Pipe()
			go func() {
				defer service.Close()
				_, _ = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentReadFrameCandidate(service)
				response := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelResponseCandidate{
					Schema:                schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSchemaCandidate,
					RequestID:             "0000000000000000000000000000000000000000000000000000000000000000",
					RequestSHA256:         "0000000000000000000000000000000000000000000000000000000000000000",
					ControlSessionsSHA256: hex.EncodeToString(selector.controlSessionsSHA256[:]),
				}
				raw, _ := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelMarshalResponseCandidate(response)
				_ = schema56PostgresExternalAdminPlaneProtocolControllerHostAgentWriteFrameCandidate(service, raw)
			}()
			return caller, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.attestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionsCandidate(
		context.Background(), selector,
	); err == nil {
		t.Fatal("accepted response bound to a different request")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelCanonicalCodecCandidate(
	t *testing.T,
) {
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	request, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelNewRequestCandidate(selector)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelMarshalRequestCandidate(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelDecodeRequestCandidate(
		append(raw, '\n'),
	); err == nil {
		t.Fatal("accepted noncanonical request")
	}
	requestSHA256 := sha256.Sum256(raw)
	response := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelResponseCandidate{
		Schema:        schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelSchemaCandidate,
		RequestID:     request.RequestID,
		RequestSHA256: hex.EncodeToString(requestSHA256[:]),
		Refused:       true,
	}
	responseRaw, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelMarshalResponseCandidate(response)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelDecodeResponseCandidate(
		responseRaw,
	); err != nil {
		t.Fatal(err)
	}
	response.ControlSessionsSHA256 = hex.EncodeToString(selector.controlSessionsSHA256[:])
	if _, err := schema56PostgresExternalAdminPlaneProtocolControllerHostAgentControlSessionChannelMarshalResponseCandidate(response); err == nil {
		t.Fatal("accepted refused response carrying an attestation digest")
	}
}
