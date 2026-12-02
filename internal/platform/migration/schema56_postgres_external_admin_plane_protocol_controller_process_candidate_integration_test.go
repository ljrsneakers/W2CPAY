//go:build linux

package migration

import (
	"context"
	"crypto/sha256"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessPG16EndToEnd(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_ATTESTATION_DATABASE_URL")
	databaseCAFile := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_ATTESTATION_DATABASE_CA_FILE")
	if databaseURL == "" || databaseCAFile == "" {
		t.Skip("Schema56 controller attestation database environment is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	databaseConfig, err := schema56PostgresExternalAdminPlaneProtocolControllerParseDatabaseCandidate(
		databaseURL, databaseCAFile,
	)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddress := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	_, inboundPort, err := net.SplitHostPort(listenAddress)
	if err != nil {
		t.Fatal(err)
	}
	authority := sha256.Sum256([]byte("pg16-controller-remote-process-authority"))
	remotePKI := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	remotePKI.authority = authority
	poster := &schema56PostgresExternalAdminPlaneProtocolHTTPPosterFake{identity: authority}
	remoteServer := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestServer(
		t,
		remotePKI,
		func(writer http.ResponseWriter, request *http.Request) {
			raw, readErr := io.ReadAll(io.LimitReader(
				request.Body, schema56PostgresExternalAdminPlaneProtocolHTTPMaximumDocument+1,
			))
			requestDigest := sha256.Sum256(raw)
			if readErr != nil || request.Method != http.MethodPost {
				http.Error(writer, "refused", http.StatusBadRequest)
				return
			}
			responseRaw, responseErr := poster.postCanonical(request.Context(), request.URL.Path, raw)
			if responseErr != nil {
				http.Error(writer, "refused", http.StatusConflict)
				return
			}
			schema56PostgresExternalAdminPlaneProtocolHTTPWriteTestResponse(
				writer, authority, requestDigest, responseRaw,
			)
		},
	)
	defer remoteServer.Close()
	_, remotePort, err := net.SplitHostPort(remoteServer.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	remoteClientConfig := schema56PostgresExternalAdminPlaneProtocolControllerRemoteClientTestConfigCandidate(
		remotePKI,
	)
	remoteClientConfig.endpoint = "https://" + net.JoinHostPort(remotePKI.serverName, remotePort)
	remoteClientConfig.dialer = &schema56PostgresExternalAdminPlaneProtocolHTTPMappedDialer{
		address: remoteServer.Listener.Addr().String(),
	}

	inboundPKI := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	inboundPKI.authority = authority
	inboundAuthority := net.JoinHostPort(inboundPKI.serverName, inboundPort)
	process, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRemoteProcessCandidate(
		ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{
			listenAddress:  listenAddress,
			databaseConfig: databaseConfig,
			runtimeConfig: schema56PostgresExternalAdminPlaneProtocolControllerRuntimeTestConfigCandidate(
				inboundPKI, inboundAuthority,
			),
		},
		schema56PostgresExternalAdminPlaneProtocolControllerRemoteConfigCandidate{
			clientConfig: remoteClientConfig, resolveTimeout: 5 * time.Second, resolveAttempts: 3,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- process.serve() }()
	inboundClient, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(
		schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate{
			endpoint:                 "https://" + inboundAuthority,
			serverName:               inboundPKI.serverName,
			serverLeafSPKISHA256:     inboundPKI.serverPin,
			externalAuthoritySHA256:  authority,
			serverRoots:              inboundPKI.roots,
			clientCertificate:        inboundPKI.client,
			dialer:                   &schema56PostgresExternalAdminPlaneProtocolHTTPMappedDialer{address: listenAddress},
			dialTimeout:              5 * time.Second,
			tlsHandshakeTimeout:      5 * time.Second,
			responseHeaderTimeout:    30 * time.Second,
			maximumResponseHeaderRaw: 4096,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	inboundTransport, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate(
		inboundClient, 5*time.Second, 3,
	)
	if err != nil {
		t.Fatal(err)
	}
	inboundRoot, err := newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(inboundTransport)
	if err != nil {
		t.Fatal(err)
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	if err := inboundRoot.withExclusiveChangeLease(
		ctx,
		selector,
		func(callbackContext context.Context, evidence schema56PostgresExternalAdminPlaneLeaseEvidence) error {
			credential, fenceErr := inboundRoot.fenceExactCredentialSet(callbackContext, selector, evidence)
			if fenceErr != nil {
				return fenceErr
			}
			_, closeErr := inboundRoot.closeExactHostAdmission(
				callbackContext, selector, evidence, credential,
			)
			if closeErr != nil {
				return closeErr
			}
			roleACL := schema56PostgresAdminPlaneValidStoppedEvidence(t).roleACLFence
			_, passwordErr := inboundRoot.attestExactRolePasswordsNull(
				callbackContext, selector, evidence, roleACL,
			)
			return passwordErr
		},
	); err != nil {
		t.Fatal(err)
	}
	if err := inboundClient.close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := process.shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-serveResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("remote owned controller process did not stop")
	}
	poster.mu.Lock()
	calls := append([]schema56PostgresExternalAdminPlaneProtocolWireOperation(nil), poster.calls...)
	poster.mu.Unlock()
	want := []schema56PostgresExternalAdminPlaneProtocolWireOperation{
		schema56PostgresExternalAdminPlaneProtocolWireAcquireChange,
		schema56PostgresExternalAdminPlaneProtocolWireFenceCredentials,
		schema56PostgresExternalAdminPlaneProtocolWireCloseAdmission,
		schema56PostgresExternalAdminPlaneProtocolWireAttestPasswordNull,
		schema56PostgresExternalAdminPlaneProtocolWireReleaseChange,
	}
	if len(calls) != len(want) {
		t.Fatalf("remote two-hop operations = %v; want %v", calls, want)
	}
	for index := range want {
		if calls[index] != want[index] {
			t.Fatalf("remote two-hop operation[%d] = %q; want %q", index, calls[index], want[index])
		}
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerOwnedProcessPG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_ATTESTATION_DATABASE_URL")
	databaseCAFile := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_ATTESTATION_DATABASE_CA_FILE")
	if databaseURL == "" || databaseCAFile == "" {
		t.Skip("Schema56 controller attestation database environment is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	databaseConfig, err := schema56PostgresExternalAdminPlaneProtocolControllerParseDatabaseCandidate(
		databaseURL, databaseCAFile,
	)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddress := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(listenAddress)
	if err != nil {
		t.Fatal(err)
	}
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	pki.authority = sha256.Sum256([]byte("pg16-controller-owned-process-authority"))
	authorityAddress := net.JoinHostPort(pki.serverName, port)
	coordinator := &schema56PostgresExternalAdminPlaneHostCoordinatorFake{identity: pki.authority}
	process, err := newSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate(
		ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{
			listenAddress:  listenAddress,
			databaseConfig: databaseConfig,
			runtimeConfig: schema56PostgresExternalAdminPlaneProtocolControllerRuntimeTestConfigCandidate(
				pki, authorityAddress,
			),
		},
		coordinator,
	)
	if err != nil {
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- process.serve() }()
	client, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(
		schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate{
			endpoint:                 "https://" + authorityAddress,
			serverName:               pki.serverName,
			serverLeafSPKISHA256:     pki.serverPin,
			externalAuthoritySHA256:  pki.authority,
			serverRoots:              pki.roots,
			clientCertificate:        pki.client,
			dialer:                   &schema56PostgresExternalAdminPlaneProtocolHTTPMappedDialer{address: listenAddress},
			dialTimeout:              5 * time.Second,
			tlsHandshakeTimeout:      5 * time.Second,
			responseHeaderTimeout:    5 * time.Second,
			maximumResponseHeaderRaw: 4096,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate(client, 5*time.Second, 3)
	if err != nil {
		t.Fatal(err)
	}
	root, err := newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(transport)
	if err != nil {
		t.Fatal(err)
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	if err := root.withExclusiveChangeLease(
		ctx, selector,
		func(callbackContext context.Context, evidence schema56PostgresExternalAdminPlaneLeaseEvidence) error {
			credential, fenceErr := root.fenceExactCredentialSet(callbackContext, selector, evidence)
			if fenceErr != nil {
				return fenceErr
			}
			_, closeErr := root.closeExactHostAdmission(callbackContext, selector, evidence, credential)
			if closeErr != nil {
				return closeErr
			}
			roleACL := schema56PostgresAdminPlaneValidStoppedEvidence(t).roleACLFence
			_, passwordErr := root.attestExactRolePasswordsNull(
				callbackContext, selector, evidence, roleACL,
			)
			return passwordErr
		},
	); err != nil {
		t.Fatal(err)
	}
	if err := client.close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := process.shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := process.shutdown(ctx); err != nil {
		t.Fatalf("idempotent process shutdown: %v", err)
	}
	select {
	case err := <-serveResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("owned controller process did not stop")
	}
	if err := process.database.PingContext(ctx); err == nil {
		t.Fatal("owned controller database remained open after shutdown")
	}
	rebound, err := net.Listen("tcp", listenAddress)
	if err != nil {
		t.Fatalf("owned controller listener remained bound: %v", err)
	}
	_ = rebound.Close()
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerOwnedProcessPostgresHostCoordinatorPG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_ATTESTATION_DATABASE_URL")
	databaseCAFile := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_ATTESTATION_DATABASE_CA_FILE")
	if databaseURL == "" || databaseCAFile == "" {
		t.Skip("Schema56 controller attestation database environment is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	databaseConfig, err := schema56PostgresExternalAdminPlaneProtocolControllerParseDatabaseCandidate(
		databaseURL, databaseCAFile,
	)
	if err != nil {
		t.Fatal(err)
	}
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listenAddress := probe.Addr().String()
	if err := probe.Close(); err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(listenAddress)
	if err != nil {
		t.Fatal(err)
	}
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	pki.authority = sha256.Sum256([]byte("pg16-controller-owned-postgres-host-authority"))
	authorityAddress := net.JoinHostPort(pki.serverName, port)
	actuator := &schema56PostgresExternalAdminPlaneProtocolControllerOwnedHostActuatorFake{}
	process, err := newSchema56PostgresExternalAdminPlaneProtocolControllerProcessWithPostgresHostActuatorCandidate(
		ctx,
		schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{
			listenAddress: listenAddress, databaseConfig: databaseConfig,
			runtimeConfig: schema56PostgresExternalAdminPlaneProtocolControllerRuntimeTestConfigCandidate(
				pki, authorityAddress,
			),
		},
		actuator,
	)
	if err != nil {
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- process.serve() }()
	client, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(
		schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate{
			endpoint: "https://" + authorityAddress, serverName: pki.serverName,
			serverLeafSPKISHA256: pki.serverPin, externalAuthoritySHA256: pki.authority,
			serverRoots: pki.roots, clientCertificate: pki.client,
			dialer:      &schema56PostgresExternalAdminPlaneProtocolHTTPMappedDialer{address: listenAddress},
			dialTimeout: 5 * time.Second, tlsHandshakeTimeout: 5 * time.Second,
			responseHeaderTimeout: 5 * time.Second, maximumResponseHeaderRaw: 4096,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate(client, 5*time.Second, 3)
	if err != nil {
		t.Fatal(err)
	}
	root, err := newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(transport)
	if err != nil {
		t.Fatal(err)
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	if err := root.withExclusiveChangeLease(
		ctx, selector,
		func(callbackContext context.Context, evidence schema56PostgresExternalAdminPlaneLeaseEvidence) error {
			credential, fenceErr := root.fenceExactCredentialSet(callbackContext, selector, evidence)
			if fenceErr != nil {
				return fenceErr
			}
			_, closeErr := root.closeExactHostAdmission(callbackContext, selector, evidence, credential)
			if closeErr != nil {
				return closeErr
			}
			roleACL := schema56PostgresAdminPlaneValidStoppedEvidence(t).roleACLFence
			_, passwordErr := root.attestExactRolePasswordsNull(
				callbackContext, selector, evidence, roleACL,
			)
			return passwordErr
		},
	); err != nil {
		t.Fatal(err)
	}
	if err := client.close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := process.shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-serveResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PostgreSQL host-coordinator process did not stop")
	}
	actuator.mu.Lock()
	calls := append([]string(nil), actuator.calls...)
	actuator.mu.Unlock()
	if len(calls) != 3 || calls[0] != "credential" || calls[1] != "hba" || calls[2] != "close-pinned-admin" {
		t.Fatalf("owned host actuator calls=%v", calls)
	}
}

type schema56PostgresExternalAdminPlaneProtocolControllerOwnedHostActuatorFake struct {
	mu    sync.Mutex
	calls []string
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerOwnedHostActuatorFake) fenceExactCredentialSet(
	_ context.Context,
	selector schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	actuator.mu.Lock()
	actuator.calls = append(actuator.calls, "credential")
	actuator.mu.Unlock()
	return schema56PostgresExternalAdminPlaneValidCredentialFenceReceipt(selector, evidence), nil
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerOwnedHostActuatorFake) closeExactHostAdmission(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	evidence schema56PostgresExternalAdminPlaneLeaseEvidence,
	credential schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	actuator.mu.Lock()
	actuator.calls = append(actuator.calls, "hba")
	actuator.mu.Unlock()
	return schema56PostgresExternalAdminPlaneValidHBAFenceReceipt(evidence, credential), nil
}

func (actuator *schema56PostgresExternalAdminPlaneProtocolControllerOwnedHostActuatorFake) closePinnedAdminSessionForLeaseCandidate(
	_ context.Context,
	_ schema56PostgresExternalAdminPlaneSelector,
	_ schema56PostgresExternalAdminPlaneLeaseEvidence,
) error {
	actuator.mu.Lock()
	actuator.calls = append(actuator.calls, "close-pinned-admin")
	actuator.mu.Unlock()
	return nil
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerOwnedProcessCleansConstructionFailurePG16(t *testing.T) {
	databaseURL := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_ATTESTATION_DATABASE_URL")
	databaseCAFile := os.Getenv("W2CPAY_SCHEMA56_CONTROLLER_ATTESTATION_DATABASE_CA_FILE")
	if databaseURL == "" || databaseCAFile == "" {
		t.Skip("Schema56 controller attestation database environment is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	databaseConfig, err := schema56PostgresExternalAdminPlaneProtocolControllerParseDatabaseCandidate(databaseURL, databaseCAFile)
	if err != nil {
		t.Fatal(err)
	}
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	_, port, _ := net.SplitHostPort(occupied.Addr().String())
	config := schema56PostgresExternalAdminPlaneProtocolControllerProcessConfigCandidate{
		listenAddress:  occupied.Addr().String(),
		databaseConfig: databaseConfig,
		runtimeConfig: schema56PostgresExternalAdminPlaneProtocolControllerRuntimeTestConfigCandidate(
			pki, net.JoinHostPort(pki.serverName, port),
		),
	}
	coordinator := &schema56PostgresExternalAdminPlaneHostCoordinatorFake{identity: pki.authority}
	if process, err := newSchema56PostgresExternalAdminPlaneProtocolControllerProcessCandidate(
		ctx, config, coordinator,
	); err == nil || process != nil {
		t.Fatal("owned controller process accepted an occupied listener")
	}
}
