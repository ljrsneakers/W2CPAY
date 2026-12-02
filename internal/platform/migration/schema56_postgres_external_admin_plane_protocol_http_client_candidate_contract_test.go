package migration

import (
	"os"
	"strings"
	"testing"
)

func TestSchema56PostgresExternalAdminPlaneProtocolHTTPClientCandidateIsAuthenticatedAndUnregistered(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile("schema56_postgres_external_admin_plane_protocol_http_client_candidate.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, required := range []string{
		"tls.VersionTLS13",
		"MaxVersion:             tls.VersionTLS13",
		"Certificates:           []tls.Certificate{certificate}",
		"NextProtos:             []string{\"http/1.1\"}",
		"ClientSessionCache:",
		"SessionTicketsDisabled: true",
		"Renegotiation:          tls.RenegotiateNever",
		"subtle.ConstantTimeCompare(got[:], serverPin[:])",
		"DisableCompression:     true",
		"DisableKeepAlives:      true",
		"ForceAttemptHTTP2:      false",
		"MaxConnsPerHost:",
		"CheckRedirect:",
		"schema56PostgresExternalAdminPlaneProtocolHTTPPathAllowed(path)",
		"schema56PostgresExternalAdminPlaneProtocolHTTPCanonicalDocument(requestRaw)",
		"schema56PostgresExternalAdminPlaneProtocolHTTPAuthorityHeader",
		"schema56PostgresExternalAdminPlaneProtocolHTTPRequestHeader",
		"schema56PostgresExternalAdminPlaneProtocolHTTPResponseHeader",
		"request.Header[\"User-Agent\"] = []string{\"\"}",
		"contentLengths := headers.Values(\"Content-Length\")",
		"response.ContentLength > schema56PostgresExternalAdminPlaneProtocolHTTPMaximumDocument",
		"client.active != 0",
		"client.transport.CloseIdleConnections()",
	} {
		if !strings.Contains(text, required) {
			t.Fatalf("authenticated HTTP candidate lost invariant %q", required)
		}
	}
	for _, forbidden := range []string{
		"database/sql",
		"os.Getenv(",
		"os.LookupEnv(",
		"os.Environ(",
		"exec.Command",
		"flag.",
		"cobra.",
		"ReleaseSchemaMax = 56",
		"Target: 56",
		"compiledCandidateTargetDescriptors",
		"SetVersion(",
		"ALLOW_CONNECTIONS true",
		"CREATE ROLE",
		"GRANT ",
	} {
		if strings.Contains(text, forbidden) {
			t.Fatalf("authenticated HTTP candidate contains forbidden authority %q", forbidden)
		}
	}
	if ReleaseSchemaMax != 54 || IsCompiledCandidateTarget(56) {
		t.Fatalf("release max/compiled target = %d/%v", ReleaseSchemaMax, IsCompiledCandidateTarget(56))
	}
}
