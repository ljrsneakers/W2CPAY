package finalityanchorwitnessclientv2

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"testing"
	"time"
)

type dialerFuncV2 func(context.Context, string, string) (net.Conn, error)

func (dialer dialerFuncV2) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return dialer(ctx, network, address)
}

func testConfigV2() ConfigV2 {
	config := DefaultConfigV2("https://witness.example", "witness.example", testDigestV2([]byte("server-spki")), "principal.client.v2")
	config.RootCAs = x509.NewCertPool()
	config.ClientCertificate = tls.Certificate{Certificate: [][]byte{{1}}, PrivateKey: struct{}{}}
	config.Dialer = dialerFuncV2(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("unused")
	})
	return config
}

func testDigestV2(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestNewClientConfigurationV2(t *testing.T) {
	client, err := NewClientV2(testConfigV2())
	if err != nil || client == nil {
		t.Fatal(err)
	}
	bad := testConfigV2()
	bad.Endpoint = "http://witness.example"
	if _, err = NewClientV2(bad); ClassOfV2(err) != FailureConfigV2 {
		t.Fatalf("http endpoint=%v", err)
	}
	bad = testConfigV2()
	bad.Endpoint = "https://witness.example/"
	if _, err = NewClientV2(bad); ClassOfV2(err) != FailureConfigV2 {
		t.Fatalf("path endpoint=%v", err)
	}
	bad = testConfigV2()
	bad.ServerName = "other.example"
	if _, err = NewClientV2(bad); ClassOfV2(err) != FailureConfigV2 {
		t.Fatalf("SNI mismatch=%v", err)
	}
	bad = testConfigV2()
	bad.ServerLeafSPKISHA256 = "bad"
	if _, err = NewClientV2(bad); ClassOfV2(err) != FailureConfigV2 {
		t.Fatalf("pin=%v", err)
	}
	bad = testConfigV2()
	bad.ResolveAttemptTimeout = bad.ResolveBudget + time.Second
	if _, err = NewClientV2(bad); ClassOfV2(err) != FailureConfigV2 {
		t.Fatalf("timeout=%v", err)
	}
}

func TestLimiterAndGracefulShutdownV2(t *testing.T) {
	config := testConfigV2()
	config.MaxInFlight = 1
	client, err := NewClientV2(config)
	if err != nil {
		t.Fatal(err)
	}
	finish, err := client.beginV2(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = client.beginV2(context.Background()); ClassOfV2(err) != FailureLimitedV2 {
		t.Fatalf("limit=%v", err)
	}
	short, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	if err = client.Shutdown(short); ClassOfV2(err) != FailureUnavailableV2 {
		t.Fatalf("shutdown timeout=%v", err)
	}
	if _, err = client.beginV2(context.Background()); ClassOfV2(err) != FailureClosedV2 {
		t.Fatalf("admission after shutdown=%v", err)
	}
	finish()
	if err = client.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = client.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestResultAndFailureAccessorsV2(t *testing.T) {
	if _, err := (ResultV2{}).CanonicalCopyV2(); ClassOfV2(err) != FailureInternalV2 {
		t.Fatalf("zero result=%v", err)
	}
	err := failV2(FailureConflictV2, PhaseMutationV2, 409, context.Canceled)
	if ClassOfV2(err) != FailureConflictV2 || PhaseOfV2(err) != PhaseMutationV2 || !errors.Is(err, context.Canceled) {
		t.Fatalf("failure accessors=%v", err)
	}
	if ClassOfV2(errors.New("foreign")) != FailureInternalV2 || PhaseOfV2(nil) != PhaseNoneV2 {
		t.Fatal("foreign failure classification")
	}
}
