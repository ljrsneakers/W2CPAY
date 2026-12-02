package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// Candidate A7 freezes only three separately ordered provider-configuration
// observations. The sole scope is the already-locked A6 decision identity;
// immutable evidence and attestations are used only to derive target UUIDs.
const exactPaidProviderGroupRawQueryCandidateA7V1 = `SELECT
  provider_group.id,
  provider_group.group_code,
  provider_group.network,
  provider_group.chain_id,
  provider_group.operator_key,
  provider_group.operator_name,
  provider_group.trust_domain,
  provider_group.assurance_type,
  provider_group.expected_network_identity,
  provider_group.status,
  provider_group.status_reason_code,
  provider_group.config_version,
  provider_group.public_metadata,
  provider_group.created_at,
  provider_group.updated_at,
  provider_group.status_changed_at
FROM chain.chain_provider_groups AS provider_group
WHERE provider_group.id IN (
  SELECT evidence.provider_group_id
  FROM chain.chain_finality_decision_evidence AS evidence
  WHERE evidence.decision_id = $1
)
ORDER BY provider_group.id
FOR SHARE OF provider_group`

const exactPaidProviderRawQueryCandidateA7V1 = `SELECT
  provider.id,
  provider.provider_group_id,
  provider.provider_code,
  provider.display_name,
  provider.provider_type,
  provider.purpose,
  provider.priority,
  provider.status,
  provider.status_reason_code,
  provider.config_version,
  provider.public_metadata,
  provider.created_at,
  provider.updated_at,
  provider.status_changed_at
FROM chain.chain_providers AS provider
WHERE provider.id IN (
  SELECT attestation.provider_id
  FROM chain.chain_finality_decision_evidence AS evidence
  JOIN chain.chain_finality_attestations AS attestation
    ON attestation.id = evidence.attestation_id
  WHERE evidence.decision_id = $1
)
ORDER BY provider.id
FOR SHARE OF provider`

const exactPaidProviderEndpointRawQueryCandidateA7V1 = `SELECT
  endpoint.id,
  endpoint.provider_id,
  endpoint.endpoint_code,
  endpoint.host,
  endpoint.port,
  endpoint.base_path,
  endpoint.auth_scheme,
  endpoint.credential_secret_ref,
  endpoint.credential_fingerprint_sha256,
  endpoint.tls_spki_sha256,
  endpoint.priority,
  endpoint.connect_timeout_ms,
  endpoint.request_timeout_ms,
  endpoint.max_response_bytes,
  endpoint.max_redirects,
  endpoint.status,
  endpoint.status_reason_code,
  endpoint.config_version,
  endpoint.public_metadata,
  endpoint.created_at,
  endpoint.updated_at,
  endpoint.status_changed_at
FROM chain.chain_provider_endpoints AS endpoint
WHERE endpoint.id IN (
  SELECT attestation.endpoint_id
  FROM chain.chain_finality_decision_evidence AS evidence
  JOIN chain.chain_finality_attestations AS attestation
    ON attestation.id = evidence.attestation_id
  WHERE evidence.decision_id = $1
)
ORDER BY endpoint.id
FOR SHARE OF endpoint`

type exactPaidProviderGroupRawCandidateA7V1 struct {
	ID                      pgtype.UUID
	GroupCode               string
	Network                 string
	ChainID                 string
	OperatorKey             string
	OperatorName            string
	TrustDomain             string
	AssuranceType           string
	ExpectedNetworkIdentity string
	Status                  string
	StatusReasonCode        pgtype.Text
	ConfigVersion           int32
	PublicMetadata          []byte
	CreatedAt               time.Time
	UpdatedAt               time.Time
	StatusChangedAt         time.Time
}

type exactPaidProviderRawCandidateA7V1 struct {
	ID               pgtype.UUID
	ProviderGroupID  pgtype.UUID
	ProviderCode     string
	DisplayName      string
	ProviderType     string
	Purpose          string
	Priority         int16
	Status           string
	StatusReasonCode pgtype.Text
	ConfigVersion    int32
	PublicMetadata   []byte
	CreatedAt        time.Time
	UpdatedAt        time.Time
	StatusChangedAt  time.Time
}

type exactPaidProviderEndpointRawCandidateA7V1 struct {
	ID                          pgtype.UUID
	ProviderID                  pgtype.UUID
	EndpointCode                string
	Host                        string
	Port                        int32
	BasePath                    string
	AuthScheme                  string
	CredentialSecretRef         pgtype.Text
	CredentialFingerprintSHA256 []byte
	TLSSPKISHA256               []byte
	Priority                    int16
	ConnectTimeoutMS            int32
	RequestTimeoutMS            int32
	MaxResponseBytes            int32
	MaxRedirects                int16
	Status                      string
	StatusReasonCode            pgtype.Text
	ConfigVersion               int32
	PublicMetadata              []byte
	CreatedAt                   time.Time
	UpdatedAt                   time.Time
	StatusChangedAt             time.Time
}

type exactPaidRawScannerCandidateA7V1 interface{ Scan(...any) error }

func scanExactPaidProviderGroupRawCandidateA7V1(row exactPaidRawScannerCandidateA7V1) (exactPaidProviderGroupRawCandidateA7V1, error) {
	var value exactPaidProviderGroupRawCandidateA7V1
	err := row.Scan(
		&value.ID, &value.GroupCode, &value.Network, &value.ChainID,
		&value.OperatorKey, &value.OperatorName, &value.TrustDomain, &value.AssuranceType,
		&value.ExpectedNetworkIdentity, &value.Status, &value.StatusReasonCode,
		&value.ConfigVersion, &value.PublicMetadata, &value.CreatedAt,
		&value.UpdatedAt, &value.StatusChangedAt,
	)
	return value, err
}

func scanExactPaidProviderRawCandidateA7V1(row exactPaidRawScannerCandidateA7V1) (exactPaidProviderRawCandidateA7V1, error) {
	var value exactPaidProviderRawCandidateA7V1
	err := row.Scan(
		&value.ID, &value.ProviderGroupID, &value.ProviderCode, &value.DisplayName,
		&value.ProviderType, &value.Purpose, &value.Priority, &value.Status,
		&value.StatusReasonCode, &value.ConfigVersion, &value.PublicMetadata,
		&value.CreatedAt, &value.UpdatedAt, &value.StatusChangedAt,
	)
	return value, err
}

func scanExactPaidProviderEndpointRawCandidateA7V1(row exactPaidRawScannerCandidateA7V1) (exactPaidProviderEndpointRawCandidateA7V1, error) {
	var value exactPaidProviderEndpointRawCandidateA7V1
	err := row.Scan(
		&value.ID, &value.ProviderID, &value.EndpointCode, &value.Host,
		&value.Port, &value.BasePath, &value.AuthScheme, &value.CredentialSecretRef,
		&value.CredentialFingerprintSHA256, &value.TLSSPKISHA256, &value.Priority,
		&value.ConnectTimeoutMS, &value.RequestTimeoutMS, &value.MaxResponseBytes,
		&value.MaxRedirects, &value.Status, &value.StatusReasonCode, &value.ConfigVersion,
		&value.PublicMetadata, &value.CreatedAt, &value.UpdatedAt, &value.StatusChangedAt,
	)
	return value, err
}

type exactPaidRawScanShapeCandidateA7V1 struct{ want []reflect.Type }

func (value exactPaidRawScanShapeCandidateA7V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errors.New("exact-paid A7 raw scan destination count drift")
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errors.New("exact-paid A7 raw scan destination type drift")
		}
	}
	return nil
}

func TestExactPaidProviderTopologyPGRawABICandidateA7ShapeV1(t *testing.T) {
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	textPointer := reflect.TypeOf((*pgtype.Text)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	int16Pointer := reflect.TypeOf((*int16)(nil))
	int32Pointer := reflect.TypeOf((*int32)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	groupWant := []reflect.Type{
		uuidPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		textPointer, int32Pointer, bytesPointer, timePointer, timePointer, timePointer,
	}
	providerWant := []reflect.Type{
		uuidPointer, uuidPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, int16Pointer, stringPointer, textPointer, int32Pointer,
		bytesPointer, timePointer, timePointer, timePointer,
	}
	endpointWant := []reflect.Type{
		uuidPointer, uuidPointer, stringPointer, stringPointer, int32Pointer,
		stringPointer, stringPointer, textPointer, bytesPointer, bytesPointer,
		int16Pointer, int32Pointer, int32Pointer, int32Pointer, int16Pointer,
		stringPointer, textPointer, int32Pointer, bytesPointer, timePointer,
		timePointer, timePointer,
	}
	if len(groupWant) != 16 || len(providerWant) != 14 || len(endpointWant) != 22 {
		t.Fatal("candidate A7 physical type inventory lost its 16/14/22 shape")
	}
	if _, err := scanExactPaidProviderGroupRawCandidateA7V1(exactPaidRawScanShapeCandidateA7V1{want: groupWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidProviderRawCandidateA7V1(exactPaidRawScanShapeCandidateA7V1{want: providerWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidProviderEndpointRawCandidateA7V1(exactPaidRawScanShapeCandidateA7V1{want: endpointWant}); err != nil {
		t.Fatal(err)
	}

	queries := []struct {
		query        string
		from         string
		orderAndLock string
		salt         string
		wantDigest   string
	}{
		{exactPaidProviderGroupRawQueryCandidateA7V1, "FROM chain.chain_provider_groups AS provider_group", "ORDER BY provider_group.id\nFOR SHARE OF provider_group", "GROUP", "02c068055f98b3f0c3f69cfeedc8bc1e421e12250bf40e04ff0e557850dde036"},
		{exactPaidProviderRawQueryCandidateA7V1, "FROM chain.chain_providers AS provider", "ORDER BY provider.id\nFOR SHARE OF provider", "PROVIDER", "9262db3a4c0a776e62b5ac6e372d076c16cbaaa7a3f46485382b25fc5c92d3c0"},
		{exactPaidProviderEndpointRawQueryCandidateA7V1, "FROM chain.chain_provider_endpoints AS endpoint", "ORDER BY endpoint.id\nFOR SHARE OF endpoint", "ENDPOINT", "21d64756b2b5dfcefc58a440e8cd21d8267d628a2d5c61fccb5f2798eaa3f70e"},
	}
	for _, item := range queries {
		lower := strings.ToLower(item.query)
		for _, forbidden := range []string{"select *", "::text", "row_to_json", "json_build", " execute ", "format(", " any(", "unnest(", "clock_timestamp", "statement_timestamp", "current_timestamp", " with "} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A7 %s query contains forbidden mechanism %q", item.salt, forbidden)
			}
		}
		for _, required := range []string{item.from, "WHERE evidence.decision_id = $1", item.orderAndLock} {
			if !strings.Contains(item.query, required) {
				t.Fatalf("candidate A7 %s query lost %q", item.salt, required)
			}
		}
		if strings.Count(item.query, "$1") != 1 || strings.Contains(item.query, "$2") {
			t.Fatalf("candidate A7 %s query lost its sole decision UUID scope", item.salt)
		}
		if got := exactPaidRawQueryDigestCandidateA7V1(item.salt, item.query); got != item.wantDigest {
			t.Fatalf("candidate A7 %s query digest drifted: got %s want %s", item.salt, got, item.wantDigest)
		}
	}
	if strings.Contains(strings.ToLower(exactPaidProviderGroupRawQueryCandidateA7V1), " join ") ||
		strings.Count(strings.ToLower(exactPaidProviderRawQueryCandidateA7V1), " join ") != 1 ||
		strings.Count(strings.ToLower(exactPaidProviderEndpointRawQueryCandidateA7V1), " join ") != 1 {
		t.Fatal("candidate A7 scope-only evidence/attestation join inventory drifted")
	}
}

func exactPaidRawQueryDigestCandidateA7V1(family, query string) string {
	prefix := "W2CPAY_V28_EXACT_PAID_RAW_QUERY_A7_" + family + "_V1\x00"
	digest := sha256.Sum256(append([]byte(prefix), []byte(query)...))
	return hex.EncodeToString(digest[:])
}

func exactPaidAssertA7CatalogV1(t *testing.T, transaction pgx.Tx, relation string, expected [][3]string) {
	t.Helper()
	rows, err := transaction.Query(context.Background(), `SELECT attribute.attname,
  pg_catalog.format_type(attribute.atttypid, attribute.atttypmod), attribute.attnotnull
FROM pg_catalog.pg_attribute AS attribute
WHERE attribute.attrelid = $1::regclass
  AND attribute.attnum > 0 AND NOT attribute.attisdropped
ORDER BY attribute.attnum`, relation)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	index := 0
	for rows.Next() {
		var name, typeName string
		var notNull bool
		if err = rows.Scan(&name, &typeName, &notNull); err != nil {
			t.Fatal(err)
		}
		if index >= len(expected) || name != expected[index][0] || typeName != expected[index][1] ||
			(notNull && expected[index][2] != "NOT_NULL") || (!notNull && expected[index][2] != "NULLABLE") {
			t.Fatalf("candidate A7 catalog drift for %s column %d: %s %s notNull=%v", relation, index+1, name, typeName, notNull)
		}
		index++
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if index != len(expected) {
		t.Fatalf("candidate A7 catalog %s has %d columns, want %d", relation, index, len(expected))
	}
}

func exactPaidQueryA7GroupsV1(ctx context.Context, transaction pgx.Tx, decisionID string) ([]exactPaidProviderGroupRawCandidateA7V1, error) {
	rows, err := transaction.Query(ctx, exactPaidProviderGroupRawQueryCandidateA7V1, decisionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []exactPaidProviderGroupRawCandidateA7V1
	for rows.Next() {
		value, scanErr := scanExactPaidProviderGroupRawCandidateA7V1(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		result = append(result, value)
	}
	return result, rows.Err()
}

func exactPaidQueryA7ProvidersV1(ctx context.Context, transaction pgx.Tx, decisionID string) ([]exactPaidProviderRawCandidateA7V1, error) {
	rows, err := transaction.Query(ctx, exactPaidProviderRawQueryCandidateA7V1, decisionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []exactPaidProviderRawCandidateA7V1
	for rows.Next() {
		value, scanErr := scanExactPaidProviderRawCandidateA7V1(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		result = append(result, value)
	}
	return result, rows.Err()
}

func exactPaidQueryA7EndpointsV1(ctx context.Context, transaction pgx.Tx, decisionID string) ([]exactPaidProviderEndpointRawCandidateA7V1, error) {
	rows, err := transaction.Query(ctx, exactPaidProviderEndpointRawQueryCandidateA7V1, decisionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []exactPaidProviderEndpointRawCandidateA7V1
	for rows.Next() {
		value, scanErr := scanExactPaidProviderEndpointRawCandidateA7V1(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		result = append(result, value)
	}
	return result, rows.Err()
}

func exactPaidAssertA7ConfigUpdateBlockedV1(t *testing.T, ctx context.Context, dsn, relation, id string) {
	t.Helper()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	transaction, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback(context.Background())
	if _, err = transaction.Exec(ctx, `SET LOCAL lock_timeout = '250ms'`); err != nil {
		t.Fatal(err)
	}
	statement := "UPDATE chain." + relation + " SET config_version=config_version+1 WHERE id=$1"
	_, err = transaction.Exec(ctx, statement, id)
	var pgError *pgconn.PgError
	if !errors.As(err, &pgError) || pgError.Code != "55P03" {
		t.Fatalf("candidate A7 expected %s lock timeout, got %v", relation, err)
	}
}

func exactPaidCleanupA7FixtureV1(ctx context.Context, connection *pgx.Conn, decisionID, transactionID, assetID, currencyID string) error {
	transaction, err := connection.Begin(ctx)
	if err != nil {
		return err
	}
	defer transaction.Rollback(context.Background())
	// A valid SATISFIED baseline includes immutable snapshot, evidence, manifest,
	// binding and attestation rows. This disposable-superuser teardown suppresses
	// their deletion guards only inside this transaction; SET LOCAL restores
	// normal trigger behavior automatically when the transaction commits.
	if _, err = transaction.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		return err
	}
	if _, err = transaction.Exec(ctx, `DELETE FROM chain.chain_finality_decision_policy_snapshots WHERE finality_decision_id=$1`, decisionID); err != nil {
		return err
	}
	if _, err = transaction.Exec(ctx, `DELETE FROM chain.chain_finality_collector_bindings WHERE login_role_name::text LIKE 'w2cpay_finality_a7_%'`); err != nil {
		return err
	}
	if _, err = transaction.Exec(ctx, `DELETE FROM chain.chain_provider_manifests WHERE provider_group_id IN (SELECT id FROM chain.chain_provider_groups WHERE group_code LIKE 'A7_%')`); err != nil {
		return err
	}
	if _, err = transaction.Exec(ctx, `DELETE FROM chain.chain_finality_attestor_principals WHERE login_role_name::text LIKE 'w2cpay_finality_a7_%'`); err != nil {
		return err
	}
	statements := []struct {
		statement string
		argument  string
	}{
		{`DELETE FROM chain.chain_finality_decision_evidence WHERE decision_id=$1`, decisionID},
		{`DELETE FROM chain.chain_finality_decisions WHERE id=$1`, decisionID},
		{`DELETE FROM chain.chain_finality_attestations WHERE blockchain_transaction_id=$1`, transactionID},
		{`DELETE FROM chain.blockchain_transactions WHERE id=$1`, transactionID},
		{`DELETE FROM chain.chain_provider_endpoints WHERE endpoint_code LIKE $1`, "A7_%"},
		{`DELETE FROM chain.chain_providers WHERE provider_code LIKE $1`, "A7_%"},
		{`DELETE FROM chain.chain_provider_groups WHERE group_code LIKE $1`, "A7_%"},
		{`DELETE FROM chain.chain_finality_policies WHERE chain_asset_id=$1`, assetID},
		{`DELETE FROM chain.chain_assets WHERE id=$1`, assetID},
		{`DELETE FROM pricing.currencies WHERE id=$1`, currencyID},
	}
	for _, item := range statements {
		if _, err = transaction.Exec(ctx, item.statement, item.argument); err != nil {
			return err
		}
	}
	if err = transaction.Commit(ctx); err != nil {
		return err
	}
	for _, statement := range []string{
		`DROP ROLE IF EXISTS w2cpay_finality_a7_low_login`,
		`DROP ROLE IF EXISTS w2cpay_finality_a7_high_login`,
	} {
		if _, err = connection.Exec(ctx, statement); err != nil {
			return err
		}
	}
	return nil
}

func TestExactPaidProviderTopologyPGRawABICandidateA7PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_PROVIDER_TOPOLOGY_RAW_ABI_A7_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 provider-topology candidate DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())

	currencyID := "28000000-0000-7000-8000-000000000a71"
	assetID := "28000000-0000-7000-8000-000000000a72"
	transactionID := "28000000-0000-7000-8000-000000000a73"
	decisionID := "28000000-0000-7000-8000-000000000a74"
	groupIDs := []string{"28000000-0000-7000-8000-000000000a75", "28000000-0000-7000-8000-000000000a76"}
	providerIDs := []string{"28000000-0000-7000-8000-000000000a77", "28000000-0000-7000-8000-000000000a78"}
	endpointIDs := []string{"28000000-0000-7000-8000-000000000a79", "28000000-0000-7000-8000-000000000a7a"}
	attestationIDs := []string{"28000000-0000-7000-8000-000000000a7b", "28000000-0000-7000-8000-000000000a7c"}
	manifestIDs := []string{"28000000-0000-7000-8000-000000000a7d", "28000000-0000-7000-8000-000000000a7e"}
	createdAt := time.Now().UTC().Add(-time.Minute).Truncate(time.Millisecond)
	networkIdentity := "TRON/mainnet#7000000/00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5"

	setup, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	setupClosed := false
	defer func() {
		if !setupClosed {
			_ = setup.Rollback(context.Background())
		}
	}()
	if _, err = setup.Exec(ctx, `INSERT INTO pricing.currencies(id,code,kind,name,display_decimals,calculation_decimals) VALUES($1,'A7T','CRYPTO','A7 provider topology',6,6)`, currencyID); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_assets(id,currency_id,network,chain_id,asset_code,token_standard,contract_address,contract_address_canonical,decimals,finality_policy,status,config_version) VALUES($1,$2,'TRON','mainnet','USDT','TRC20','TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c','hex'),6,'SOLIDIFIED','ACTIVE',1)`, assetID, currencyID); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_finality_policies(chain_asset_id,policy_version,required_independent_groups) VALUES($1,11,2)`, assetID); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `INSERT INTO chain.blockchain_transactions(id,network,chain_asset_id,txid,event_index,block_number,block_hash,token_contract,from_address,to_address,from_address_canonical,to_address_canonical,amount,amount_atomic,transaction_status,confirmation_status,finality_status,match_status,block_timestamp,raw_payload,first_seen_at,confirmed_at,created_at,finality_decision_id) VALUES($1,'TRON',$2,repeat('a',64),7,72000000,(encode(pg_catalog.int8send(72000000),'hex')||repeat('b',48))::char(64),'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t','TA7From','TA7To',decode('41'||repeat('71',20),'hex'),decode('41'||repeat('72',20),'hex'),4.25,4250000,'SUCCESS','CONFIRMED','SATISFIED','UNMATCHED',$3,'{"source":"a7"}'::jsonb,$4,$5,$5,$6)`, transactionID, assetID, createdAt.Add(-time.Minute), createdAt.Add(-30*time.Second), createdAt, decisionID); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_provider_groups(id,group_code,network,chain_id,operator_key,operator_name,trust_domain,assurance_type,expected_network_identity,status,status_reason_code,config_version,public_metadata,created_at,updated_at,status_changed_at) VALUES
($2,'A7_HIGH','TRON','mainnet','a7-high','A7 high','high.a7.invalid','EXTERNAL_OPERATOR',$3,'ACTIVE',NULL,4,'{"slot":"high"}'::jsonb,$4,$5,$5),
($1,'A7_LOW','TRON','mainnet','a7-low','A7 low','low.a7.invalid','SELF_HOSTED',$3,'ACTIVE',NULL,3,'{"slot":"low"}'::jsonb,$4,$4,$4)`, groupIDs[0], groupIDs[1], networkIdentity, createdAt, createdAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `CREATE ROLE w2cpay_finality_a7_low_login LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `CREATE ROLE w2cpay_finality_a7_high_login LOGIN INHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `GRANT w2cpay_finality_attestor TO w2cpay_finality_a7_low_login,w2cpay_finality_a7_high_login WITH ADMIN FALSE, INHERIT TRUE, SET FALSE`); err != nil {
		t.Fatal(err)
	}
	for index := range groupIDs {
		principal := []string{"w2cpay_finality_a7_low_login", "w2cpay_finality_a7_high_login"}[index]
		if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_provider_manifests(id,provider_group_id,provider_group_config_version,manifest_version,operator_identity_sha256,trust_root_sha256,infrastructure_control_sha256,manifest_payload_sha256,approval_evidence_sha256,approved_at,valid_until,created_at)
VALUES($1,$2,$3,1,decode(repeat($4,32),'hex'),decode(repeat($5,32),'hex'),decode(repeat($6,32),'hex'),decode(repeat($7,32),'hex'),decode(repeat($8,32),'hex'),$9,$10,$9)`, manifestIDs[index], groupIDs[index], 3+index, []string{"11", "21"}[index], []string{"12", "22"}[index], []string{"13", "23"}[index], []string{"14", "24"}[index], []string{"15", "25"}[index], createdAt.Add(-time.Minute), createdAt.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_finality_attestor_principals(login_role_name,provider_group_id,provider_group_config_version,status,created_at,updated_at) VALUES($1,$2,$3,'ACTIVE',$4,$4)`, principal, groupIDs[index], 3+index, createdAt); err != nil {
			t.Fatal(err)
		}
		if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_finality_collector_bindings(login_role_name,provider_group_id,provider_group_config_version,provider_manifest_id,provider_manifest_version,collector_identity_sha256,credential_fingerprint_sha256,deployment_control_sha256,status,created_at,updated_at)
VALUES($1,$2,$3,$4,1,decode(repeat($5,32),'hex'),decode(repeat($6,32),'hex'),decode(repeat($7,32),'hex'),'ACTIVE',$8,$8)`, principal, groupIDs[index], 3+index, manifestIDs[index], []string{"31", "41"}[index], []string{"32", "42"}[index], []string{"33", "43"}[index], createdAt); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_providers(id,provider_group_id,provider_code,display_name,provider_type,purpose,priority,status,status_reason_code,config_version,public_metadata,created_at,updated_at,status_changed_at) VALUES
($2,$4,'A7_HIGH','A7 high provider','TRON_HTTP_API','FINALITY',220,'ACTIVE',NULL,6,'{"slot":"high"}'::jsonb,$5,$6,$6),
($1,$3,'A7_LOW','A7 low provider','TRON_SOLIDITY_NODE','BOTH',110,'ACTIVE',NULL,5,'{"slot":"low"}'::jsonb,$5,$5,$5)`, providerIDs[0], providerIDs[1], groupIDs[0], groupIDs[1], createdAt, createdAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_provider_endpoints(id,provider_id,endpoint_code,host,port,base_path,auth_scheme,credential_secret_ref,credential_fingerprint_sha256,tls_spki_sha256,priority,connect_timeout_ms,request_timeout_ms,max_response_bytes,max_redirects,status,status_reason_code,config_version,public_metadata,created_at,updated_at,status_changed_at) VALUES
($2,$4,'A7_HIGH','high.a7.invalid',443,'/','API_KEY_HEADER','vault://a7/high',decode(repeat('74',32),'hex'),NULL,240,2500,6500,2097152,0,'ACTIVE',NULL,8,'{"slot":"high"}'::jsonb,$5,$6,$6),
($1,$3,'A7_LOW','low.a7.invalid',443,'/','NONE',NULL,NULL,NULL,120,1500,5500,1048576,0,'ACTIVE',NULL,7,'{"slot":"low"}'::jsonb,$5,$5,$5)`, endpointIDs[0], endpointIDs[1], providerIDs[0], providerIDs[1], createdAt, createdAt.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_finality_decisions(id,blockchain_transaction_id,policy_version,required_independent_groups,agreed_event_fingerprint_sha256,status,decision_version,decided_at,created_at,updated_at)
SELECT $1,$2,11,2,chain.compute_tron_usdt_transfer_event_fingerprint_v1(transaction_state.txid::varchar,transaction_state.event_index,transaction_state.block_number,transaction_state.block_hash::varchar,transaction_state.block_timestamp,asset.contract_address_canonical,transaction_state.from_address_canonical,transaction_state.to_address_canonical,transaction_state.amount_atomic),'SATISFIED',9,$3,$3,$3
FROM chain.blockchain_transactions AS transaction_state
JOIN chain.chain_assets AS asset ON asset.id=transaction_state.chain_asset_id
WHERE transaction_state.id=$2`, decisionID, transactionID, createdAt); err != nil {
		t.Fatal(err)
	}
	for index := range groupIDs {
		headNumber := int64(72000020 + index)
		solidNumber := int64(72000010 + index)
		operatorKey := []string{"a7-low", "a7-high"}[index]
		trustDomain := []string{"low.a7.invalid", "high.a7.invalid"}[index]
		principal := []string{"w2cpay_finality_a7_low_login", "w2cpay_finality_a7_high_login"}[index]
		if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_finality_attestations(
id,blockchain_transaction_id,provider_group_id,provider_group_config_version,provider_id,provider_config_version,endpoint_id,endpoint_config_version,attestor_principal_name,probe_lease_owner,probe_lease_generation,operator_key_snapshot,trust_domain_snapshot,network_identity,observation_result,provider_head_number,provider_head_hash,solidified_head_number,solidified_head_hash,transaction_block_number,transaction_block_hash,block_timestamp,txid,event_index,receipt_success,transfer_topic,token_contract,token_contract_canonical,from_address_canonical,to_address_canonical,amount_atomic,external_attestation_id_sha256,event_fingerprint_sha256,content_fingerprint_sha256,receipt_digest_sha256,raw_response_sha256,observed_at,received_at,valid_until,created_at)
SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,3,$11,$12,$13,'PRESENT',$14,(encode(pg_catalog.int8send($14),'hex')||repeat('c',48))::char(64),$15,(encode(pg_catalog.int8send($15),'hex')||repeat('d',48))::char(64),transaction_state.block_number,transaction_state.block_hash,transaction_state.block_timestamp,transaction_state.txid,transaction_state.event_index,true,decode(repeat('dd',32),'hex'),transaction_state.token_contract,asset.contract_address_canonical,transaction_state.from_address_canonical,transaction_state.to_address_canonical,transaction_state.amount_atomic,decode(repeat($16,32),'hex'),decision.agreed_event_fingerprint_sha256,decode(repeat($17,32),'hex'),decode(repeat($18,32),'hex'),decode(repeat($19,32),'hex'),$20,$20,$21,$20
FROM chain.blockchain_transactions AS transaction_state
JOIN chain.chain_assets AS asset ON asset.id=transaction_state.chain_asset_id
JOIN chain.chain_finality_decisions AS decision ON decision.id=$22
		WHERE transaction_state.id=$2`, attestationIDs[index], transactionID, groupIDs[index], 3+index, providerIDs[index], 5+index, endpointIDs[index], 7+index, principal, "28000000-0000-7000-8000-000000000b7"+string(rune('1'+index)), operatorKey, trustDomain, networkIdentity, headNumber, solidNumber, []string{"81", "82"}[index], []string{"91", "92"}[index], []string{"51", "52"}[index], []string{"a1", "a2"}[index], createdAt.Add(-10*time.Second), createdAt.Add(10*time.Minute), decisionID); err != nil {
			t.Fatal(err)
		}
		if _, err = setup.Exec(ctx, `INSERT INTO chain.chain_finality_decision_evidence(decision_id,blockchain_transaction_id,provider_group_id,attestation_id,event_fingerprint_sha256,created_at)
SELECT $1,$2,$3,$4,agreed_event_fingerprint_sha256,$5 FROM chain.chain_finality_decisions WHERE id=$1`, decisionID, transactionID, groupIDs[index], attestationIDs[index], createdAt); err != nil {
			t.Fatal(err)
		}
	}
	if err = setup.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	setupClosed = true
	cleanupNeeded := true
	defer func() {
		if cleanupNeeded {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cleanupCancel()
			_ = exactPaidCleanupA7FixtureV1(cleanupCtx, connection, decisionID, transactionID, assetID, currencyID)
		}
	}()

	transaction, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	closed := false
	defer func() {
		if !closed {
			_ = transaction.Rollback(context.Background())
		}
	}()
	var recovery bool
	var isolation string
	if err = transaction.QueryRow(ctx, `SELECT pg_is_in_recovery(), current_setting('transaction_isolation')`).Scan(&recovery, &isolation); err != nil {
		t.Fatal(err)
	}
	if recovery || isolation != "serializable" {
		t.Fatalf("candidate A7 is not on current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}

	exactPaidAssertA7CatalogV1(t, transaction, "chain.chain_provider_groups", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"group_code", "character varying(40)", "NOT_NULL"}, {"network", "character varying(20)", "NOT_NULL"}, {"chain_id", "character varying(64)", "NOT_NULL"},
		{"operator_key", "character varying(80)", "NOT_NULL"}, {"operator_name", "character varying(160)", "NOT_NULL"}, {"trust_domain", "character varying(120)", "NOT_NULL"}, {"assurance_type", "character varying(24)", "NOT_NULL"},
		{"expected_network_identity", "character varying(128)", "NOT_NULL"}, {"status", "character varying(20)", "NOT_NULL"}, {"status_reason_code", "character varying(64)", "NULLABLE"}, {"config_version", "integer", "NOT_NULL"},
		{"public_metadata", "jsonb", "NOT_NULL"}, {"created_at", "timestamp with time zone", "NOT_NULL"}, {"updated_at", "timestamp with time zone", "NOT_NULL"}, {"status_changed_at", "timestamp with time zone", "NOT_NULL"},
	})
	exactPaidAssertA7CatalogV1(t, transaction, "chain.chain_providers", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"provider_group_id", "uuid", "NOT_NULL"}, {"provider_code", "character varying(40)", "NOT_NULL"}, {"display_name", "character varying(120)", "NOT_NULL"},
		{"provider_type", "character varying(32)", "NOT_NULL"}, {"purpose", "character varying(20)", "NOT_NULL"}, {"priority", "smallint", "NOT_NULL"}, {"status", "character varying(20)", "NOT_NULL"},
		{"status_reason_code", "character varying(64)", "NULLABLE"}, {"config_version", "integer", "NOT_NULL"}, {"public_metadata", "jsonb", "NOT_NULL"}, {"created_at", "timestamp with time zone", "NOT_NULL"},
		{"updated_at", "timestamp with time zone", "NOT_NULL"}, {"status_changed_at", "timestamp with time zone", "NOT_NULL"},
	})
	exactPaidAssertA7CatalogV1(t, transaction, "chain.chain_provider_endpoints", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"provider_id", "uuid", "NOT_NULL"}, {"endpoint_code", "character varying(40)", "NOT_NULL"}, {"host", "character varying(253)", "NOT_NULL"},
		{"port", "integer", "NOT_NULL"}, {"base_path", "text", "NOT_NULL"}, {"auth_scheme", "character varying(24)", "NOT_NULL"}, {"credential_secret_ref", "text", "NULLABLE"},
		{"credential_fingerprint_sha256", "bytea", "NULLABLE"}, {"tls_spki_sha256", "bytea", "NULLABLE"}, {"priority", "smallint", "NOT_NULL"}, {"connect_timeout_ms", "integer", "NOT_NULL"},
		{"request_timeout_ms", "integer", "NOT_NULL"}, {"max_response_bytes", "integer", "NOT_NULL"}, {"max_redirects", "smallint", "NOT_NULL"}, {"status", "character varying(20)", "NOT_NULL"},
		{"status_reason_code", "character varying(64)", "NULLABLE"}, {"config_version", "integer", "NOT_NULL"}, {"public_metadata", "jsonb", "NOT_NULL"}, {"created_at", "timestamp with time zone", "NOT_NULL"},
		{"updated_at", "timestamp with time zone", "NOT_NULL"}, {"status_changed_at", "timestamp with time zone", "NOT_NULL"},
	})

	decision, err := scanExactPaidFinalityDecisionRawCandidateA6V1(transaction.QueryRow(ctx, exactPaidFinalityDecisionRawQueryCandidateA6V1, decisionID))
	if err != nil || !decision.ID.Valid || decision.ID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, decisionID) {
		t.Fatalf("candidate A7 did not establish its A6 decision lock first: value=%+v err=%v", decision, err)
	}
	groups, err := exactPaidQueryA7GroupsV1(ctx, transaction, decisionID)
	if err != nil {
		t.Fatal(err)
	}
	providers, err := exactPaidQueryA7ProvidersV1(ctx, transaction, decisionID)
	if err != nil {
		t.Fatal(err)
	}
	endpoints, err := exactPaidQueryA7EndpointsV1(ctx, transaction, decisionID)
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 || len(providers) != 2 || len(endpoints) != 2 {
		t.Fatalf("candidate A7 lost a selected topology row: %d/%d/%d", len(groups), len(providers), len(endpoints))
	}
	for index := range groupIDs {
		if !groups[index].ID.Valid || groups[index].ID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, groupIDs[index]) ||
			!providers[index].ID.Valid || providers[index].ID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, providerIDs[index]) ||
			!providers[index].ProviderGroupID.Valid || providers[index].ProviderGroupID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, groupIDs[index]) ||
			!endpoints[index].ID.Valid || endpoints[index].ID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, endpointIDs[index]) ||
			!endpoints[index].ProviderID.Valid || endpoints[index].ProviderID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, providerIDs[index]) {
			t.Fatalf("candidate A7 UUID order/topology drifted at %d", index)
		}
	}
	if groups[0].GroupCode != "A7_LOW" || groups[0].Network != "TRON" || groups[0].ChainID != "mainnet" || groups[0].OperatorKey != "a7-low" || groups[0].OperatorName != "A7 low" || groups[0].TrustDomain != "low.a7.invalid" || groups[0].AssuranceType != "SELF_HOSTED" || groups[0].ExpectedNetworkIdentity != networkIdentity || groups[0].Status != "ACTIVE" || groups[0].StatusReasonCode.Valid || groups[0].ConfigVersion != 3 || !bytes.Contains(groups[0].PublicMetadata, []byte(`"slot": "low"`)) || !groups[0].CreatedAt.Equal(createdAt) || !groups[0].UpdatedAt.Equal(createdAt) || !groups[0].StatusChangedAt.Equal(createdAt) {
		t.Fatalf("candidate A7 low group scan lost a physical cell: %+v", groups[0])
	}
	if groups[1].Status != "ACTIVE" || groups[1].StatusReasonCode.Valid || groups[1].ConfigVersion != 4 {
		t.Fatalf("candidate A7 high group nullable/version scan drifted: %+v", groups[1])
	}
	if providers[0].ProviderCode != "A7_LOW" || providers[0].DisplayName != "A7 low provider" || providers[0].ProviderType != "TRON_SOLIDITY_NODE" || providers[0].Purpose != "BOTH" || providers[0].Priority != 110 || providers[0].Status != "ACTIVE" || providers[0].StatusReasonCode.Valid || providers[0].ConfigVersion != 5 || !bytes.Contains(providers[0].PublicMetadata, []byte(`"slot": "low"`)) || !providers[0].CreatedAt.Equal(createdAt) || !providers[0].UpdatedAt.Equal(createdAt) || !providers[0].StatusChangedAt.Equal(createdAt) {
		t.Fatalf("candidate A7 low provider scan lost a physical cell: %+v", providers[0])
	}
	if providers[1].Status != "ACTIVE" || providers[1].StatusReasonCode.Valid || providers[1].ConfigVersion != 6 {
		t.Fatalf("candidate A7 high provider nullable/version scan drifted: %+v", providers[1])
	}
	if endpoints[0].EndpointCode != "A7_LOW" || endpoints[0].Host != "low.a7.invalid" || endpoints[0].Port != 443 || endpoints[0].BasePath != "/" || endpoints[0].AuthScheme != "NONE" || endpoints[0].CredentialSecretRef.Valid || endpoints[0].CredentialFingerprintSHA256 != nil || endpoints[0].TLSSPKISHA256 != nil || endpoints[0].Priority != 120 || endpoints[0].ConnectTimeoutMS != 1500 || endpoints[0].RequestTimeoutMS != 5500 || endpoints[0].MaxResponseBytes != 1048576 || endpoints[0].MaxRedirects != 0 || endpoints[0].Status != "ACTIVE" || endpoints[0].StatusReasonCode.Valid || endpoints[0].ConfigVersion != 7 || !bytes.Contains(endpoints[0].PublicMetadata, []byte(`"slot": "low"`)) || !endpoints[0].CreatedAt.Equal(createdAt) || !endpoints[0].UpdatedAt.Equal(createdAt) || !endpoints[0].StatusChangedAt.Equal(createdAt) {
		t.Fatalf("candidate A7 low endpoint scan lost a physical cell: %+v", endpoints[0])
	}
	if endpoints[1].AuthScheme != "API_KEY_HEADER" || !endpoints[1].CredentialSecretRef.Valid || endpoints[1].CredentialSecretRef.String != "vault://a7/high" || !bytes.Equal(endpoints[1].CredentialFingerprintSHA256, bytes.Repeat([]byte{0x74}, 32)) || endpoints[1].TLSSPKISHA256 != nil || endpoints[1].Status != "ACTIVE" || endpoints[1].StatusReasonCode.Valid || endpoints[1].ConfigVersion != 8 {
		t.Fatalf("candidate A7 high endpoint nullable/auth scan drifted: %+v", endpoints[1])
	}

	missingID := "28000000-0000-7000-8000-000000000aff"
	missingGroups, missingErr := exactPaidQueryA7GroupsV1(ctx, transaction, missingID)
	if missingErr != nil || len(missingGroups) != 0 {
		t.Fatalf("candidate A7 missing decision scope did not fail closed: rows=%d err=%v", len(missingGroups), missingErr)
	}
	exactPaidAssertA7ConfigUpdateBlockedV1(t, ctx, dsn, "chain_provider_groups", groupIDs[0])
	exactPaidAssertA7ConfigUpdateBlockedV1(t, ctx, dsn, "chain_providers", providerIDs[0])
	exactPaidAssertA7ConfigUpdateBlockedV1(t, ctx, dsn, "chain_provider_endpoints", endpointIDs[0])

	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	if err = exactPaidCleanupA7FixtureV1(ctx, connection, decisionID, transactionID, assetID, currencyID); err != nil {
		t.Fatal(err)
	}
	cleanupNeeded = false
	var residue int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM chain.chain_finality_decision_policy_snapshots WHERE finality_decision_id=$1) +
  (SELECT count(*) FROM chain.chain_finality_collector_bindings WHERE login_role_name::text LIKE 'w2cpay_finality_a7_%') +
  (SELECT count(*) FROM chain.chain_provider_manifests WHERE provider_group_id IN (SELECT id FROM chain.chain_provider_groups WHERE group_code LIKE 'A7_%')) +
  (SELECT count(*) FROM chain.chain_finality_attestor_principals WHERE login_role_name::text LIKE 'w2cpay_finality_a7_%') +
  (SELECT count(*) FROM chain.chain_finality_decision_evidence WHERE decision_id=$1) +
  (SELECT count(*) FROM chain.chain_finality_decisions WHERE id=$1) +
  (SELECT count(*) FROM chain.chain_finality_attestations WHERE blockchain_transaction_id=$2) +
  (SELECT count(*) FROM chain.blockchain_transactions WHERE id=$2) +
  (SELECT count(*) FROM chain.chain_provider_endpoints WHERE endpoint_code LIKE 'A7_%') +
  (SELECT count(*) FROM chain.chain_providers WHERE provider_code LIKE 'A7_%') +
  (SELECT count(*) FROM chain.chain_provider_groups WHERE group_code LIKE 'A7_%') +
  (SELECT count(*) FROM chain.chain_finality_policies WHERE chain_asset_id=$3) +
  (SELECT count(*) FROM chain.chain_assets WHERE id=$3) +
  (SELECT count(*) FROM pricing.currencies WHERE id=$4) +
  (SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname IN ('w2cpay_finality_a7_low_login','w2cpay_finality_a7_high_login'))`, decisionID, transactionID, assetID, currencyID).Scan(&residue); err != nil {
		t.Fatal(err)
	}
	if residue != 0 {
		t.Fatalf("candidate A7 cleanup left %d fixture rows", residue)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_PROVIDER_TOPOLOGY_RAW_ABI_A7_PG16_OK|1")
}

func TestExactPaidProviderTopologyPGRawABICandidateA7RemainsPartialAndTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("partial A7 raw ABI candidate changed a production approval")
	}
	root := assemblyRepositoryRootV2(t)
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry.IsDir() || strings.HasSuffix(path, "_test.go") ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return walkErr
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			for _, forbidden := range []string{
				"exactPaidProviderGroupRawQueryCandidateA7V1",
				"exactPaidProviderRawQueryCandidateA7V1",
				"exactPaidProviderEndpointRawQueryCandidateA7V1",
				"W2CPAY_EXACT_PAID_PROVIDER_TOPOLOGY_RAW_ABI_A7_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("partial A7 raw ABI candidate acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
