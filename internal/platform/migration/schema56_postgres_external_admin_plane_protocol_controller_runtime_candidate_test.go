package migration

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeStrictMTLSAndShutdown(t *testing.T) {
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	authority := net.JoinHostPort(pki.serverName, port)
	journal := &schema56PostgresExternalAdminPlaneProtocolControllerMemoryJournal{}
	executor := &schema56PostgresExternalAdminPlaneProtocolControllerExecutorFake{identity: pki.authority}
	config := schema56PostgresExternalAdminPlaneProtocolControllerRuntimeTestConfigCandidate(pki, authority)
	runtime, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeFromComponentsCandidate(
		journal,
		executor,
		config,
	)
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	if runtime.tlsConfig.MinVersion != tls.VersionTLS13 || runtime.tlsConfig.MaxVersion != tls.VersionTLS13 ||
		runtime.tlsConfig.ClientAuth != tls.RequireAndVerifyClientCert || runtime.tlsConfig.ClientCAs == nil ||
		len(runtime.tlsConfig.Certificates) != 1 || len(runtime.tlsConfig.NextProtos) != 1 ||
		runtime.tlsConfig.NextProtos[0] != "http/1.1" || !runtime.tlsConfig.SessionTicketsDisabled ||
		runtime.tlsConfig.Renegotiation != tls.RenegotiateNever || runtime.tlsConfig.VerifyConnection == nil ||
		runtime.tlsConfig.GetCertificate != nil || runtime.tlsConfig.GetConfigForClient != nil ||
		runtime.tlsConfig.VerifyPeerCertificate != nil || runtime.httpServer.TLSNextProto == nil {
		_ = listener.Close()
		t.Fatal("runtime TLS policy is not the exact strict candidate profile")
	}

	serveResult := make(chan error, 1)
	go func() { serveResult <- runtime.serve(listener) }()
	dialer := &schema56PostgresExternalAdminPlaneProtocolHTTPMappedDialer{address: listener.Addr().String()}
	client, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(
		schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate{
			endpoint:                 "https://" + authority,
			serverName:               pki.serverName,
			serverLeafSPKISHA256:     pki.serverPin,
			externalAuthoritySHA256:  pki.authority,
			serverRoots:              pki.roots,
			clientCertificate:        pki.client,
			dialer:                   dialer,
			dialTimeout:              5 * time.Second,
			tlsHandshakeTimeout:      5 * time.Second,
			responseHeaderTimeout:    5 * time.Second,
			maximumResponseHeaderRaw: 4096,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	requestRaw := schema56PostgresExternalAdminPlaneProtocolHTTPServerAcquireRequestForTest(t)
	responseRaw, err := client.postCanonical(
		context.Background(),
		schema56PostgresExternalAdminPlaneProtocolHTTPAcquireChangePath,
		requestRaw,
	)
	if err != nil {
		t.Fatal(err)
	}
	request, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeRequest(requestRaw)
	if err != nil {
		t.Fatal(err)
	}
	requestDigest := sha256.Sum256(requestRaw)
	if _, err := schema56PostgresExternalAdminPlaneProtocolHTTPValidateMutationResponse(
		responseRaw,
		request.Operation,
		request.RequestID,
		requestDigest,
	); err != nil {
		t.Fatal(err)
	}
	if executor.callCount(schema56PostgresExternalAdminPlaneProtocolWireAcquireChange) != 1 || dialer.calls.Load() != 1 {
		t.Fatalf("executor/dial calls = %d/%d",
			executor.callCount(schema56PostgresExternalAdminPlaneProtocolWireAcquireChange),
			dialer.calls.Load(),
		)
	}
	if err := client.close(context.Background()); err != nil {
		t.Fatal(err)
	}
	shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := runtime.shutdown(shutdownContext); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-serveResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runtime serve did not stop after graceful shutdown")
	}
	if len(runtime.tlsConfig.Certificates) != 0 || len(runtime.httpServer.TLSConfig.Certificates) != 0 {
		t.Fatal("runtime retained server certificate after successful drain")
	}
	if err := runtime.shutdown(context.Background()); err != nil {
		t.Fatalf("idempotent shutdown: %v", err)
	}
	secondListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer secondListener.Close()
	if err := runtime.serve(secondListener); !errors.Is(
		err,
		errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate,
	) {
		t.Fatalf("second serve = %v", err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRuntimePostgresCompositionPG16(t *testing.T) {
	databaseURL, _ := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGURLs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	database := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGOpen(t, ctx, databaseURL)
	defer database.Close()

	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	pki.authority = sha256.Sum256([]byte("pg16-controller-journal-authority"))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	authority := net.JoinHostPort(pki.serverName, port)
	host := &schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake{}
	runtime, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate(
		database,
		host,
		schema56PostgresExternalAdminPlaneProtocolControllerRuntimeTestConfigCandidate(pki, authority),
	)
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- runtime.serve(listener) }()
	dialer := &schema56PostgresExternalAdminPlaneProtocolHTTPMappedDialer{address: listener.Addr().String()}
	client, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(
		schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate{
			endpoint:                 "https://" + authority,
			serverName:               pki.serverName,
			serverLeafSPKISHA256:     pki.serverPin,
			externalAuthoritySHA256:  pki.authority,
			serverRoots:              pki.roots,
			clientCertificate:        pki.client,
			dialer:                   dialer,
			dialTimeout:              5 * time.Second,
			tlsHandshakeTimeout:      5 * time.Second,
			responseHeaderTimeout:    5 * time.Second,
			maximumResponseHeaderRaw: 4096,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	acquireRaw := schema56PostgresExternalAdminPlaneProtocolHTTPServerAcquireRequestForTest(t)
	acquireResponseRaw, err := client.postCanonical(
		ctx,
		schema56PostgresExternalAdminPlaneProtocolHTTPAcquireChangePath,
		acquireRaw,
	)
	if err != nil {
		t.Fatal(err)
	}
	acquireResponse, err := schema56PostgresExternalAdminPlaneProtocolWireDecodeResponse(acquireResponseRaw)
	if err != nil || acquireResponse.SessionID == "" || acquireResponse.SessionKey == "" {
		t.Fatalf("acquire response/err = %+v/%v", acquireResponse, err)
	}
	releaseRaw, err := schema56PostgresExternalAdminPlaneProtocolWireMarshalRequest(
		schema56PostgresExternalAdminPlaneProtocolWireRequestCandidate{
			Schema:     schema56PostgresExternalAdminPlaneProtocolWireSchema,
			Operation:  schema56PostgresExternalAdminPlaneProtocolWireReleaseChange,
			RequestID:  schema56PostgresExternalAdminPlaneProtocolHTTPTransportTestHex("runtime-pg16-release"),
			SessionID:  acquireResponse.SessionID,
			SessionKey: acquireResponse.SessionKey,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.postCanonical(
		ctx,
		schema56PostgresExternalAdminPlaneProtocolHTTPReleaseChangePath,
		releaseRaw,
	); err != nil {
		t.Fatal(err)
	}
	if got := host.snapshot(); len(got) != 2 || got[0] != "acquire-change" || got[1] != "release-change" {
		t.Fatalf("runtime host trace = %v", got)
	}
	if err := client.close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := runtime.shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-serveResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("PostgreSQL-composed runtime did not stop")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeRootBridgePostgresCompositionPG16(t *testing.T) {
	databaseURL, _ := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGURLs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	database := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGOpen(t, ctx, databaseURL)
	defer database.Close()

	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	pki.authority = sha256.Sum256([]byte("pg16-controller-journal-authority"))
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	authorityAddress := net.JoinHostPort(pki.serverName, port)
	hostRoot := &schema56PostgresExternalAdminPlaneProtocolControllerRootBridgeFake{identity: pki.authority}
	host, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate(
		ctx, hostRoot, pki.authority,
	)
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	runtime, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate(
		database,
		host,
		schema56PostgresExternalAdminPlaneProtocolControllerRuntimeTestConfigCandidate(pki, authorityAddress),
	)
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- runtime.serve(listener) }()
	dialer := &schema56PostgresExternalAdminPlaneProtocolHTTPMappedDialer{address: listener.Addr().String()}
	client, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidate(
		schema56PostgresExternalAdminPlaneProtocolHTTPClientConfigCandidate{
			endpoint:                 "https://" + authorityAddress,
			serverName:               pki.serverName,
			serverLeafSPKISHA256:     pki.serverPin,
			externalAuthoritySHA256:  pki.authority,
			serverRoots:              pki.roots,
			clientCertificate:        pki.client,
			dialer:                   dialer,
			dialTimeout:              5 * time.Second,
			tlsHandshakeTimeout:      5 * time.Second,
			responseHeaderTimeout:    5 * time.Second,
			maximumResponseHeaderRaw: 4096,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := newSchema56PostgresExternalAdminPlaneProtocolHTTPTransportCandidate(
		client, 5*time.Second, 3,
	)
	if err != nil {
		t.Fatal(err)
	}
	protocolRoot, err := newSchema56PostgresExternalAdminPlaneProtocolRootCandidate(transport)
	if err != nil {
		t.Fatal(err)
	}
	selector := schema56PostgresExternalAdminPlaneValidSelector(t)
	callbackCalls := 0
	if err := protocolRoot.withExclusiveChangeLease(
		ctx,
		selector,
		func(callbackContext context.Context, evidence schema56PostgresExternalAdminPlaneLeaseEvidence) error {
			callbackCalls++
			credential, err := protocolRoot.fenceExactCredentialSet(callbackContext, selector, evidence)
			if err != nil {
				return err
			}
			hba, err := protocolRoot.closeExactHostAdmission(
				callbackContext, selector, evidence, credential,
			)
			if err != nil {
				return err
			}
			if err := schema56PostgresExternalAdminPlaneValidateHBAFenceReceipt(evidence, credential, hba); err != nil {
				return err
			}
			roleACL := schema56PostgresAdminPlaneValidStoppedEvidence(t).roleACLFence
			_, passwordErr := protocolRoot.attestExactRolePasswordsNull(
				callbackContext, selector, evidence, roleACL,
			)
			return passwordErr
		},
	); err != nil || callbackCalls != 1 {
		t.Fatalf("protocol root callback/error = %d/%v", callbackCalls, err)
	}
	store, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate(
		database, pki.authority,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.active(ctx); err != nil || found {
		t.Fatalf("root bridge final active found/error = %v/%v", found, err)
	}
	trace, activeChange, activeCrash := hostRoot.snapshot()
	wantTrace := []string{"change-acquired", "credential-fenced", "admission-closed", "password-null-attested", "change-released"}
	if strings.Join(trace, "|") != strings.Join(wantTrace, "|") || activeChange || activeCrash {
		t.Fatalf("root bridge trace/change/crash = %v/%v/%v", trace, activeChange, activeCrash)
	}
	if err := client.close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := runtime.shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-serveResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("root-bridge runtime did not stop")
	}
	if err := host.shutdown(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeRejectsWrongClientPin(t *testing.T) {
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	authority := net.JoinHostPort(pki.serverName, port)
	config := schema56PostgresExternalAdminPlaneProtocolControllerRuntimeTestConfigCandidate(pki, authority)
	config.clientLeafSPKISHA256 = sha256.Sum256([]byte("different trusted client leaf"))
	runtime, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeFromComponentsCandidate(
		&schema56PostgresExternalAdminPlaneProtocolControllerMemoryJournal{},
		&schema56PostgresExternalAdminPlaneProtocolControllerExecutorFake{identity: pki.authority},
		config,
	)
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- runtime.serve(listener) }()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	connection, dialErr := tls.DialWithDialer(dialer, "tcp", listener.Addr().String(), &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		ServerName:         pki.serverName,
		RootCAs:            pki.roots,
		Certificates:       []tls.Certificate{pki.client},
		NextProtos:         []string{"http/1.1"},
		Renegotiation:      tls.RenegotiateNever,
		ClientSessionCache: nil,
	})
	if dialErr == nil {
		_ = connection.SetDeadline(time.Now().Add(time.Second))
		_, writeErr := connection.Write([]byte("GET / HTTP/1.1\r\nHost: " + authority + "\r\n\r\n"))
		buffer := make([]byte, 1)
		_, readErr := connection.Read(buffer)
		_ = connection.Close()
		if writeErr == nil && readErr == nil {
			t.Fatal("wrong pinned client completed an application exchange")
		}
	}
	shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := runtime.shutdown(shutdownContext); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-serveResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runtime serve did not stop after rejected client")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeRejectsInvalidConstruction(t *testing.T) {
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	base := schema56PostgresExternalAdminPlaneProtocolControllerRuntimeTestConfigCandidate(
		pki,
		net.JoinHostPort(pki.serverName, "443"),
	)
	tests := []struct {
		name   string
		mutate func(*schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate)
	}{
		{name: "no roots", mutate: func(value *schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate) {
			value.clientRoots = nil
		}},
		{name: "client certificate as server", mutate: func(value *schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate) {
			value.serverCertificate = pki.client
		}},
		{name: "authority without port", mutate: func(value *schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate) {
			value.authority = pki.serverName
		}},
		{name: "zero client pin", mutate: func(value *schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate) {
			value.clientLeafSPKISHA256 = [sha256.Size]byte{}
		}},
		{name: "write deadline overlaps mutation", mutate: func(value *schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate) {
			value.writeTimeout = value.mutationTimeout + value.readTimeout
		}},
		{name: "oversized header allowance", mutate: func(value *schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate) {
			value.maximumHeaderBytes = 64<<10 + 1
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := base
			test.mutate(&config)
			runtime, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeFromComponentsCandidate(
				&schema56PostgresExternalAdminPlaneProtocolControllerMemoryJournal{},
				&schema56PostgresExternalAdminPlaneProtocolControllerExecutorFake{identity: pki.authority},
				config,
			)
			if runtime != nil || !errors.Is(
				err,
				errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate,
			) {
				t.Fatalf("invalid runtime = %v, %v", runtime, err)
			}
		})
	}
	if runtime, err := newSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate(
		new(sql.DB),
		&schema56PostgresExternalAdminPlaneProtocolControllerHostAuthorityIntegrationFake{},
		base,
	); runtime != nil || !errors.Is(err, errSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate) {
		t.Fatalf("mismatched host identity runtime/error = %v/%v", runtime, err)
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeStaticBoundary(t *testing.T) {
	source, err := os.ReadFile("schema56_postgres_external_admin_plane_protocol_controller_runtime_candidate.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, forbidden := range []string{
		"os.Getenv", "os.LookupEnv", "net.Listen(", "http.ListenAndServe", "ServeTLS(",
		"InsecureSkipVerify", "sql.Open(", "ReleaseSchemaMax", "RegisterMigration",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("runtime source contains forbidden production boundary %q", forbidden)
		}
	}
	if !strings.Contains(text, "tls.RequireAndVerifyClientCert") ||
		!strings.Contains(text, "tls.VersionTLS13") ||
		!strings.Contains(text, "SessionTicketsDisabled: true") ||
		!strings.Contains(text, "tls.NewListener(listener, tlsConfig)") {
		t.Fatal("runtime source lost a strict listener invariant")
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled 56 = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}

func schema56PostgresExternalAdminPlaneProtocolControllerRuntimeTestConfigCandidate(
	pki schema56PostgresExternalAdminPlaneProtocolHTTPTestPKI,
	authority string,
) schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate {
	return schema56PostgresExternalAdminPlaneProtocolControllerRuntimeConfigCandidate{
		authority: authority, serverName: pki.serverName,
		externalAuthoritySHA256: pki.authority,
		clientLeafSPKISHA256:    sha256.Sum256(pki.client.Leaf.RawSubjectPublicKeyInfo),
		serverCertificate:       pki.server,
		clientRoots:             pki.roots,
		mutationTimeout:         2 * time.Second,
		resolveTimeout:          time.Second,
		readHeaderTimeout:       time.Second,
		readTimeout:             2 * time.Second,
		writeTimeout:            5 * time.Second,
		idleTimeout:             time.Second,
		maximumHeaderBytes:      8 << 10,
	}
}
