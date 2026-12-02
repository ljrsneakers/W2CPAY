//go:build linux

package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSchema56MigrationCandidateCommandRejectsArgumentsAndMissingProtectedConfig(
	t *testing.T,
) {
	t.Setenv("W2CPAY_SCHEMA56_MIGRATION_COMMAND_DATABASE_URL_FILE", "")
	t.Setenv("W2CPAY_SCHEMA56_MIGRATION_COMMAND_APPROVAL_FILE", "")
	if err := run(context.Background(), []string{"56"}); err == nil {
		t.Fatal("candidate command accepted an argument")
	}
	if err := run(context.Background(), nil); err == nil {
		t.Fatal("candidate command accepted missing protected configuration")
	}
}

func TestSchema56MigrationCandidateSystemdExamplesRemainExplicitAndUninstallable(
	t *testing.T,
) {
	servicePath := filepath.Join(
		"..", "..", "deploy", "systemd",
		"w2cpay-schema56-migrate-candidate.service.example",
	)
	socketPath := filepath.Join(
		"..", "..", "deploy", "systemd",
		"w2cpay-schema56-migrate-candidate.socket.example",
	)
	serviceRaw, err := os.ReadFile(servicePath)
	if err != nil {
		t.Fatal(err)
	}
	socketRaw, err := os.ReadFile(socketPath)
	if err != nil {
		t.Fatal(err)
	}
	service := strings.ReplaceAll(string(serviceRaw), "\r\n", "\n")
	socket := strings.ReplaceAll(string(socketRaw), "\r\n", "\n")
	for _, exact := range []string{
		"Type=oneshot",
		"User=w2cpay-schema56-migrator",
		"ExecStart=/usr/local/libexec/w2cpay-schema56-migrate-candidate",
		"Restart=no",
		"NoNewPrivileges=yes",
		"ProtectSystem=strict",
		"ReadOnlyPaths=/run/secrets /app/migrations",
		"Environment=W2CPAY_SCHEMA56_MIGRATION_COMMAND_DATABASE_URL_FILE=/run/secrets/schema56_target_database_url",
		"Environment=W2CPAY_SCHEMA56_MIGRATION_COMMAND_APPROVAL_FILE=/run/secrets/schema56_migration_approval",
		"Environment=W2CPAY_SCHEMA56_MIGRATION_MANIFEST_FILE=/run/secrets/schema56_migration_manifest",
		"Environment=W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_RUNTIME_DATABASE_URL_FILE=/run/secrets/schema56_external_authorization_database_url",
		"Environment=W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_CONSUMER_PRINCIPAL_SHA256_FILE=/run/secrets/schema56_external_authorization_consumer_principal_sha256",
		"Environment=W2CPAY_SCHEMA56_EXTERNAL_AUTHORITY_SHA256_FILE=/run/secrets/schema56_external_authority_sha256",
		"Environment=W2CPAY_SCHEMA56_CONTROLLER_REMOTE_MANIFEST_FILE=/run/secrets/schema56_controller_remote_manifest",
		"Environment=W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_CA_FILE=/run/secrets/schema56_controller_remote_server_ca",
		"Environment=W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_CERTIFICATE_FILE=/run/secrets/schema56_controller_remote_client_certificate",
		"Environment=W2CPAY_SCHEMA56_CONTROLLER_REMOTE_CLIENT_PRIVATE_KEY_FILE=/run/secrets/schema56_controller_remote_client_private_key",
		"Environment=W2CPAY_SCHEMA56_CONTROLLER_REMOTE_SERVER_LEAF_SPKI_SHA256_FILE=/run/secrets/schema56_controller_remote_server_leaf_spki_sha256",
	} {
		if strings.Count(service, exact) != 1 {
			t.Fatalf("service exact line %q count != 1", exact)
		}
	}
	for _, exact := range []string{
		"ListenStream=/run/w2cpay/schema56-control-session-attestor.sock",
		"FileDescriptorName=schema56-control-session-attestor",
		"SocketUser=w2cpay-schema56-migrator",
		"SocketMode=0600",
		"Service=w2cpay-schema56-migrate-candidate.service",
	} {
		if strings.Count(socket, exact) != 1 {
			t.Fatalf("socket exact line %q count != 1", exact)
		}
	}
	if strings.Contains(service, "\n[Install]\n") || strings.Contains(socket, "\n[Install]\n") ||
		strings.Contains(service, "Environment=PG") ||
		strings.Contains(service, "Environment=W2CPAY_DATABASE_URL=") {
		t.Fatal("candidate systemd example became installable or accepted an ambient DSN")
	}
}
