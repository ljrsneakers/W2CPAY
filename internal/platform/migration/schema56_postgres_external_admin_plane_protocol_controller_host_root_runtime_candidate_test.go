package migration

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeHostRootCompositionPG16(t *testing.T) {
	databaseURL, _ := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGURLs(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	database := schema56PostgresExternalAdminPlaneProtocolControllerSessionPGOpen(t, ctx, databaseURL)
	defer database.Close()

	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	pki.authority = sha256.Sum256([]byte("pg16-controller-host-root-runtime-authority"))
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
	coordinator := &schema56PostgresExternalAdminPlaneHostCoordinatorFake{identity: pki.authority}
	composition, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate(
		ctx,
		database,
		coordinator,
		schema56PostgresExternalAdminPlaneProtocolControllerRuntimeTestConfigCandidate(pki, authorityAddress),
	)
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	serveResult := make(chan error, 1)
	go func() { serveResult <- composition.serve(listener) }()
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
	if err := protocolRoot.withExclusiveChangeLease(
		ctx,
		selector,
		func(callbackContext context.Context, evidence schema56PostgresExternalAdminPlaneLeaseEvidence) error {
			credential, fenceErr := protocolRoot.fenceExactCredentialSet(callbackContext, selector, evidence)
			if fenceErr != nil {
				return fenceErr
			}
			_, hbaErr := protocolRoot.closeExactHostAdmission(
				callbackContext, selector, evidence, credential,
			)
			if hbaErr != nil {
				return hbaErr
			}
			roleACL := schema56PostgresAdminPlaneValidStoppedEvidence(t).roleACLFence
			_, passwordErr := protocolRoot.attestExactRolePasswordsNull(
				callbackContext, selector, evidence, roleACL,
			)
			return passwordErr
		},
	); err != nil {
		t.Fatal(err)
	}
	store, err := newSchema56PostgresExternalAdminPlaneProtocolControllerPostgresSessionStoreCandidate(
		database, pki.authority,
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, found, err := store.active(ctx); err != nil || found {
		t.Fatalf("host-root runtime final active found/error = %v/%v", found, err)
	}
	wantTrace := "change-acquire|credential-fence|hba-close-reload-observe|password-null-attested|change-release-closed"
	if got := strings.Join(coordinator.snapshot(), "|"); got != wantTrace {
		t.Fatalf("host-root runtime trace = %s; want %s", got, wantTrace)
	}
	if err := client.close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := composition.shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if err := composition.shutdown(ctx); err != nil {
		t.Fatalf("idempotent composition shutdown = %v", err)
	}
	select {
	case err := <-serveResult:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("host-root runtime composition did not stop")
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeHostRootRejectsConstruction(t *testing.T) {
	pki := schema56PostgresExternalAdminPlaneProtocolHTTPNewTestPKI(t)
	config := schema56PostgresExternalAdminPlaneProtocolControllerRuntimeTestConfigCandidate(
		pki, net.JoinHostPort(pki.serverName, "443"),
	)
	coordinator := &schema56PostgresExternalAdminPlaneHostCoordinatorFake{identity: pki.authority}
	var typedNil *schema56PostgresExternalAdminPlaneHostCoordinatorFake
	for name, build := range map[string]func() error{
		"nil lifetime": func() error {
			_, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate(
				nil, &sql.DB{}, coordinator, config,
			)
			return err
		},
		"nil database": func() error {
			_, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate(
				context.Background(), nil, coordinator, config,
			)
			return err
		},
		"typed nil coordinator": func() error {
			_, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate(
				context.Background(), &sql.DB{}, typedNil, config,
			)
			return err
		},
		"wrong coordinator identity": func() error {
			wrong := &schema56PostgresExternalAdminPlaneHostCoordinatorFake{
				identity: sha256.Sum256([]byte("wrong-composed-root")),
			}
			_, err := newSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate(
				context.Background(), &sql.DB{}, wrong, config,
			)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := build(); !errors.Is(
				err, errSchema56PostgresExternalAdminPlaneProtocolControllerHostRootRuntimeCandidate,
			) {
				t.Fatalf("construction error = %v", err)
			}
		})
	}
}

func TestSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeHostRootStaticBoundary(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile(
		"schema56_postgres_external_admin_plane_protocol_controller_host_root_runtime_candidate.go",
	)
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"newSchema56PostgresExternalAdminPlaneHostRootCandidate(",
		"newSchema56PostgresExternalAdminPlaneProtocolControllerRootHostAuthorityCandidate(",
		"newSchema56PostgresExternalAdminPlaneProtocolControllerRuntimeCandidate(",
		"if err := candidate.runtime.shutdown(ctx); err != nil",
		"if err := candidate.host.shutdown(ctx); err != nil",
		"candidate.cancel()",
		"caller still owns the",
		"cross-process or cross-node ownership",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("host-root runtime composition lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"net.Listen(",
		"sql.Open(",
		"os.Getenv(",
		"os.LookupEnv(",
		"exec.Command",
		"syscall.Flock",
		"pg_advisory_lock",
		"ReleaseSchemaMax = 56",
		"Target: 56",
		"compiledCandidateTargetDescriptors",
		"ALLOW_CONNECTIONS true",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("host-root runtime composition contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
