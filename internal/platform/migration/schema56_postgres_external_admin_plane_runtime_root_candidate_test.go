package migration

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type schema56PostgresExternalAdminPlaneRuntimeAuthorityFake struct {
	identity [sha256.Size]byte
	lease    func() error
}

func (fake *schema56PostgresExternalAdminPlaneRuntimeAuthorityFake) externalAuthorityIdentitySHA256() [sha256.Size]byte {
	if fake == nil {
		return [sha256.Size]byte{}
	}
	return fake.identity
}

func (fake *schema56PostgresExternalAdminPlaneRuntimeAuthorityFake) withExclusiveChangeLease(
	context.Context,
	schema56PostgresExternalAdminPlaneSelector,
	func(context.Context, schema56PostgresExternalAdminPlaneLeaseEvidence) error,
) error {
	if fake != nil && fake.lease != nil {
		return fake.lease()
	}
	return errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
}

func (*schema56PostgresExternalAdminPlaneRuntimeAuthorityFake) fenceExactCredentialSet(
	context.Context,
	schema56PostgresExternalAdminPlaneSelector,
	schema56PostgresExternalAdminPlaneLeaseEvidence,
) (schema56PostgresExternalAdminPlaneCredentialFenceReceipt, error) {
	return schema56PostgresExternalAdminPlaneCredentialFenceReceipt{},
		errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
}

func (*schema56PostgresExternalAdminPlaneRuntimeAuthorityFake) closeExactHostAdmission(
	context.Context,
	schema56PostgresExternalAdminPlaneSelector,
	schema56PostgresExternalAdminPlaneLeaseEvidence,
	schema56PostgresExternalAdminPlaneCredentialFenceReceipt,
) (schema56PostgresExternalAdminPlaneHBAFenceReceipt, error) {
	return schema56PostgresExternalAdminPlaneHBAFenceReceipt{},
		errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
}

func (*schema56PostgresExternalAdminPlaneRuntimeAuthorityFake) withExclusiveCrashRecoveryOwner(
	context.Context,
	schema56PostgresExternalAdminPlaneSelector,
	[sha256.Size]byte,
	func(context.Context, schema56PostgresExternalAdminPlaneCrashOwnerEvidence) error,
) error {
	return errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate
}

func TestSchema56PostgresExternalAdminPlaneRuntimeConfigRequiresIndependentStrictSecretFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("candidate production secret-file ACL is Linux-only")
	}
	t.Parallel()
	directory := t.TempDir()
	certificate := schema56PostgresExternalAdminPlaneWriteRuntimeTestCA(t, directory)
	consumer := sha256.Sum256([]byte("runtime-consumer-principal"))
	authority := sha256.Sum256([]byte("runtime-external-authority"))
	authorizationURL := "postgres://" +
		schema56PostgresExternalAdminPlaneRuntimeConsumerLogin +
		":External.Consumer.Password.0123456789@external-control:6432/" +
		"schema56_external_authorization?sslmode=verify-full&sslrootcert=" +
		urlQueryEscapePath(certificate) +
		"&connect_timeout=5&target_session_attrs=read-write"
	targetURL := "postgres://w2cpay_migrator_login:" +
		"Target.Migrator.Password.9876543210@target-primary:5432/w2cpay" +
		"?sslmode=verify-full"
	files := schema56PostgresExternalAdminPlaneRuntimeFilesCandidate{
		authorizationDatabaseURLFile: schema56PostgresExternalAdminPlaneWriteRuntimeSecret(
			t, directory, "authorization-url", authorizationURL+"\n",
		),
		consumerPrincipalSHA256File: schema56PostgresExternalAdminPlaneWriteRuntimeSecret(
			t, directory, "consumer-sha", hex.EncodeToString(consumer[:])+"\n",
		),
		externalAuthoritySHA256File: schema56PostgresExternalAdminPlaneWriteRuntimeSecret(
			t, directory, "authority-sha", hex.EncodeToString(authority[:])+"\n",
		),
	}
	config, err := loadSchema56PostgresExternalAdminPlaneRuntimeConfigCandidate(files, targetURL)
	if err != nil {
		t.Fatal(err)
	}
	if config.authorizationConfig == nil ||
		config.authorizationConfig.User != schema56PostgresExternalAdminPlaneRuntimeConsumerLogin ||
		config.authorizationConfig.Database != "schema56_external_authorization" ||
		config.authorizationConfig.RuntimeParams["application_name"] !=
			schema56PostgresExternalAdminPlaneRuntimeApplicationName ||
		config.authorizationConfig.RuntimeParams["search_path"] != "pg_catalog" ||
		config.authorizationConfig.StatementCacheCapacity != 0 ||
		config.authorizationConfig.DescriptionCacheCapacity != 0 ||
		config.authorizationConfig.DefaultQueryExecMode != pgx.QueryExecModeExec ||
		config.consumerPrincipal != consumer || config.externalAuthority != authority {
		t.Fatal("strict external authorization runtime config drifted")
	}

	tests := []struct {
		name          string
		authorization string
		target        string
		consumer      string
		authority     string
	}{
		{
			name: "same endpoint",
			authorization: strings.Replace(
				authorizationURL,
				"external-control:6432",
				"target-primary:5432",
				1,
			),
			target:    targetURL,
			consumer:  hex.EncodeToString(consumer[:]),
			authority: hex.EncodeToString(authority[:]),
		},
		{
			name: "same password",
			authorization: strings.Replace(
				authorizationURL,
				"External.Consumer.Password.0123456789",
				"Target.Migrator.Password.9876543210",
				1,
			),
			target:    targetURL,
			consumer:  hex.EncodeToString(consumer[:]),
			authority: hex.EncodeToString(authority[:]),
		},
		{
			name: "wrong login",
			authorization: strings.Replace(
				authorizationURL,
				schema56PostgresExternalAdminPlaneRuntimeConsumerLogin,
				"w2cpay_schema56_authorization_auditor_login",
				1,
			),
			target:    targetURL,
			consumer:  hex.EncodeToString(consumer[:]),
			authority: hex.EncodeToString(authority[:]),
		},
		{
			name: "insecure TLS",
			authorization: strings.Replace(
				authorizationURL,
				"sslmode=verify-full",
				"sslmode=disable",
				1,
			),
			target:    targetURL,
			consumer:  hex.EncodeToString(consumer[:]),
			authority: hex.EncodeToString(authority[:]),
		},
		{
			name:          "injected options",
			authorization: authorizationURL + "&options=-csearch_path%3Dpublic",
			target:        targetURL,
			consumer:      hex.EncodeToString(consumer[:]),
			authority:     hex.EncodeToString(authority[:]),
		},
		{
			name:          "same identity digests",
			authorization: authorizationURL,
			target:        targetURL,
			consumer:      hex.EncodeToString(consumer[:]),
			authority:     hex.EncodeToString(consumer[:]),
		},
		{
			name:          "uppercase digest",
			authorization: authorizationURL,
			target:        targetURL,
			consumer:      strings.ToUpper(hex.EncodeToString(consumer[:])),
			authority:     hex.EncodeToString(authority[:]),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			testDirectory := t.TempDir()
			testFiles := schema56PostgresExternalAdminPlaneRuntimeFilesCandidate{
				authorizationDatabaseURLFile: schema56PostgresExternalAdminPlaneWriteRuntimeSecret(
					t, testDirectory, "authorization-url", test.authorization+"\n",
				),
				consumerPrincipalSHA256File: schema56PostgresExternalAdminPlaneWriteRuntimeSecret(
					t, testDirectory, "consumer-sha", test.consumer+"\n",
				),
				externalAuthoritySHA256File: schema56PostgresExternalAdminPlaneWriteRuntimeSecret(
					t, testDirectory, "authority-sha", test.authority+"\n",
				),
			}
			if _, err := loadSchema56PostgresExternalAdminPlaneRuntimeConfigCandidate(
				testFiles,
				test.target,
			); !errors.Is(err, errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}

func TestSchema56PostgresExternalAdminPlaneRuntimeRootPG16(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("candidate production secret-file ACL is Linux-only")
	}
	authorizationURLFile := os.Getenv(
		"W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_RUNTIME_DATABASE_URL_FILE",
	)
	consumerFile := os.Getenv(
		"W2CPAY_SCHEMA56_EXTERNAL_AUTHORIZATION_CONSUMER_PRINCIPAL_SHA256_FILE",
	)
	authorityFile := os.Getenv(
		"W2CPAY_SCHEMA56_EXTERNAL_AUTHORITY_SHA256_FILE",
	)
	targetDSN := os.Getenv("W2CPAY_SCHEMA56_TARGET_DATABASE_URL")
	if authorizationURLFile == "" || consumerFile == "" || authorityFile == "" ||
		targetDSN == "" {
		t.Skip("external authorization runtime PG16 fixture is not configured")
	}
	authorityData, err := os.ReadFile(authorityFile)
	if err != nil {
		t.Fatal(err)
	}
	authorityIdentity, err := schema56PostgresExternalAdminPlaneParseRuntimeDigest(authorityData)
	schema56PostgresExternalAdminPlaneWipeBytes(authorityData)
	if err != nil {
		t.Fatal(err)
	}
	authority := &schema56PostgresExternalAdminPlaneRuntimeAuthorityFake{
		identity: authorityIdentity,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	files := schema56PostgresExternalAdminPlaneRuntimeFilesCandidate{
		authorizationDatabaseURLFile: authorizationURLFile,
		consumerPrincipalSHA256File:  consumerFile,
		externalAuthoritySHA256File:  authorityFile,
	}
	config, err := loadSchema56PostgresExternalAdminPlaneRuntimeConfigCandidate(files, targetDSN)
	if err != nil {
		t.Fatalf("runtime config refused: %v", err)
	}
	if config.externalAuthority != authorityIdentity {
		t.Fatal("runtime authority identity does not match the explicit file")
	}
	probe := stdlib.OpenDB(*config.authorizationConfig.Copy())
	defer probe.Close()
	if err := probe.PingContext(ctx); err != nil {
		t.Fatalf("runtime authorization database ping refused: %v", err)
	}
	var attested bool
	if err := probe.QueryRowContext(
		ctx,
		schema56PostgresExternalAdminPlaneRuntimeAttestationSQL,
		config.databaseName,
	).Scan(&attested); err != nil {
		t.Fatalf("runtime authorization database attestation query refused: %v", err)
	}
	if !attested {
		t.Fatal("runtime authorization database attestation returned false")
	}
	root, err := newSchema56PostgresExternalAdminPlaneRuntimeRootFromProcessEnvironmentCandidate(
		ctx,
		targetDSN,
		authority,
	)
	if err != nil {
		t.Fatal(err)
	}
	if root.authority != authority || root.store == nil || root.database == nil ||
		root.store.database != root.database || root.database.Stats().MaxOpenConnections != 1 ||
		root.store.externalAuthoritySHA != authorityIdentity {
		t.Fatal("runtime root composition is split or incomplete")
	}
	if err := root.Close(); err != nil {
		t.Fatal(err)
	}
	if err := root.Close(); err != nil {
		t.Fatalf("idempotent close = %v", err)
	}
	if err := root.withExclusiveChangeLease(
		context.Background(),
		schema56PostgresExternalAdminPlaneSelector{},
		nil,
	); !errors.Is(err, errSchema56PostgresExternalAdminPlaneRuntimeRootCandidate) {
		t.Fatalf("closed root delegation error = %v", err)
	}
}

func TestSchema56PostgresExternalAdminPlaneRuntimeRootCloseWaitsForActiveOperation(t *testing.T) {
	t.Parallel()
	database, err := sql.Open("pgx", "postgres://unused:unused@invalid.invalid:5432/unused")
	if err != nil {
		t.Fatal(err)
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	operationFailure := errors.New("active operation completed")
	authority := &schema56PostgresExternalAdminPlaneRuntimeAuthorityFake{
		identity: sha256.Sum256([]byte("close-barrier-authority")),
		lease: func() error {
			close(entered)
			<-release
			return operationFailure
		},
	}
	root := &schema56PostgresExternalAdminPlaneRuntimeRootCandidate{
		authority: authority,
		database:  database,
		store: &schema56PostgresExternalAdminPlaneProcessDeathAuthorizationPostgresStore{
			database: database,
		},
	}
	root.condition = sync.NewCond(&root.mu)
	operationResult := make(chan error, 1)
	go func() {
		operationResult <- root.withExclusiveChangeLease(
			context.Background(),
			schema56PostgresExternalAdminPlaneSelector{},
			nil,
		)
	}()
	<-entered
	closeResult := make(chan error, 1)
	go func() { closeResult <- root.Close() }()
	select {
	case err := <-closeResult:
		t.Fatalf("close returned before active operation: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-operationResult; !errors.Is(err, operationFailure) {
		t.Fatalf("operation error = %v", err)
	}
	if err := <-closeResult; err != nil {
		t.Fatalf("close error = %v", err)
	}
	if !root.closed.Load() || root.active != 0 {
		t.Fatal("runtime root close barrier did not reach terminal state")
	}
}

func schema56PostgresExternalAdminPlaneWriteRuntimeSecret(
	t *testing.T,
	directory string,
	name string,
	value string,
) string {
	t.Helper()
	path := filepath.Join(directory, name)
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func urlQueryEscapePath(path string) string {
	return strings.ReplaceAll(path, " ", "%20")
}

func schema56PostgresExternalAdminPlaneWriteRuntimeTestCA(
	t *testing.T,
	directory string,
) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return schema56PostgresExternalAdminPlaneWriteRuntimeSecret(
		t,
		directory,
		"ca.crt",
		string(certificate),
	)
}
