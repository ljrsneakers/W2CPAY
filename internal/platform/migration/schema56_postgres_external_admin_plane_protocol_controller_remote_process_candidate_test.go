package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"testing"
	"time"
)

type schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessLifecycleFake struct {
	mu          sync.Mutex
	shutdowns   int
	shutdownErr error
}

func (*schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessLifecycleFake) serve() error {
	return nil
}

func (fake *schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessLifecycleFake) shutdown(context.Context) error {
	fake.mu.Lock()
	defer fake.mu.Unlock()
	fake.shutdowns++
	return fake.shutdownErr
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessClosesInboundBeforeOutbound(t *testing.T) {
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	client, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(
		schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientTestConfigCandidate(pki),
	)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate(client, time.Second, 2)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := newSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate(
		transport, pki.authority,
	)
	if err != nil {
		t.Fatal(err)
	}
	fake := &schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessLifecycleFake{}
	process := &schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate{
		process: fake, client: client, coordinator: coordinator,
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := process.shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := process.shutdown(ctx); err != nil {
		t.Fatalf("idempotent remote process shutdown = %v", err)
	}
	fake.mu.Lock()
	shutdowns := fake.shutdowns
	fake.mu.Unlock()
	if shutdowns != 1 {
		t.Fatalf("inbound shutdowns = %d", shutdowns)
	}
	if _, err := client.begin(); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate) {
		t.Fatalf("outbound client remained open: %v", err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessClosesOutboundAfterInboundFailure(t *testing.T) {
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	client, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(
		schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientTestConfigCandidate(pki),
	)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate(client, time.Second, 2)
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := newSchema56PostgresExternalAdminPlaneRemoteHostCoordinatorCandidate(
		transport, pki.authority,
	)
	if err != nil {
		t.Fatal(err)
	}
	fake := &schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessLifecycleFake{
		shutdownErr: errors.New("inbound drain failed"),
	}
	process := &schema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate{
		process: fake, client: client, coordinator: coordinator,
	}
	if err := process.shutdown(context.Background()); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate) {
		t.Fatalf("failed inbound shutdown = %v", err)
	}
	if _, err := client.begin(); !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate) {
		t.Fatalf("outbound client remained open after failed inbound drain: %v", err)
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientTestConfigCandidate(
	pki schema56PostgresExternalAdminPlaneProtocolHTTPTestPKI,
) schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate {
	return schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate{
		endpoint:                 "https://" + pki.serverName + ":9444",
		serverName:               pki.serverName,
		serverLeafSPKISHA256:     pki.serverPin,
		externalAuthoritySHA256:  pki.authority,
		serverRoots:              pki.roots,
		clientCertificate:        pki.client,
		dialTimeout:              time.Second,
		tlsHandshakeTimeout:      time.Second,
		responseHeaderTimeout:    time.Second,
		maximumResponseHeaderRaw: 4096,
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessRejectsIdentityDrift(t *testing.T) {
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	remoteConfig := schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{
		clientConfig:   schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientTestConfigCandidate(pki),
		resolveTimeout: time.Second, resolveAttempts: 2,
	}
	processConfig := schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{}
	processConfig.runtimeConfig.externalAuthoritySHA256 = sha256.Sum256([]byte("wrong-authority"))
	if process, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate(
		context.Background(), processConfig, remoteConfig,
	); err == nil || process != nil {
		t.Fatal("remote process accepted authority drift")
	}
}
