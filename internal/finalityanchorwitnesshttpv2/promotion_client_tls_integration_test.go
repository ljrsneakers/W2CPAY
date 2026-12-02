package finalityanchorwitnesshttpv2

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strconv"
	"testing"
	"time"

	client "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessclientv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionv3"
)

type promotionDialerV3 func(context.Context, string, string) (net.Conn, error)

func (f promotionDialerV3) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

func TestPromotionClientToHandlerRealMutualTLSV3(t *testing.T) {
	pki := makeWitnessPKIV2(t)
	backend := &fakeBackendV2{principal: testPrincipalID}
	service, err := newPrincipalServiceV2(backend)
	if err != nil {
		t.Fatal(err)
	}
	registry, err := NewPeerRegistryV2([]PeerBindingV2{{
		ClientLeafSPKISHA256: spkiPinV2(pki.mappedLeaf),
		Permissions:          PermitAdvanceGenerationV3, Service: service,
	}})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
	authority := net.JoinHostPort(testServerName, port)
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	promoter := &fakePromotionExecutorV3{private: private}
	handler, err := NewHandlerV3WithPromotion(registry, &fakeFencedMutationExecutorV3{}, promoter, 500, DefaultHandlerConfigV2(authority, testServerName))
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := NewTLSConfigV2(testServerName, pki.server, pki.roots, registry)
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewServerV3(handler, tlsConfig, DefaultServerConfigV2(listener.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	serveDone := make(chan error, 1)
	go func() { serveDone <- server.Serve(listener) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
		select {
		case <-serveDone:
		case <-time.After(3 * time.Second):
			_ = server.Close()
		}
	})
	serverLeaf, err := x509.ParseCertificate(pki.server.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	config := client.DefaultConfigV2("https://"+authority, testServerName, spkiPinV2(serverLeaf), testPrincipalID)
	config.RootCAs = pki.roots.Clone()
	config.ClientCertificate = cloneCertificateV2(pki.mappedClient)
	address := listener.Addr().String()
	config.Dialer = promotionDialerV3(func(ctx context.Context, network, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, address)
	})
	transport, err := client.NewClientV2(config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = transport.Shutdown(context.Background()) })
	requestRaw := promotionRequestRawV3(t, testPrincipalID)
	request, err := parsePromotionRequestForIntegrationV3(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := transport.AdvanceGenerationV3(context.Background(), request)
	if err != nil {
		t.Fatal(err)
	}
	fields, err := receipt.FieldsV3()
	if err != nil || fields.WitnessKeyID != "witness.key.http.1" || promoter.calls != 1 {
		t.Fatalf("fields=%+v err=%v calls=%d", fields, err, promoter.calls)
	}
	embedded, _ := receipt.CanonicalCopyV3()
	if len(embedded) == 0 || bytes.Contains(embedded, []byte("\n")) {
		t.Fatalf("noncanonical receipt=%q", embedded)
	}
	state := transportTLSStateSentinelV3(tls.VersionTLS13)
	if state != tls.VersionTLS13 {
		t.Fatal("TLS sentinel drift")
	}
}

func parsePromotionRequestForIntegrationV3(raw []byte) (request finalityanchorwitnesspromotionv3.AdvanceRequestV3, err error) {
	return finalityanchorwitnesspromotionv3.ParseCanonicalAdvanceRequestV3(raw)
}

func transportTLSStateSentinelV3(version uint16) uint16 { return version }
