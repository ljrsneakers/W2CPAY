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
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// Candidate A9 is a new test-only proposal for the already ordered
// observations-groups-manifests family. Observation A and B are intentionally
// separate queries because their order is semantic, not UUID or caller order.
const exactPaidObservationARawQueryCandidateA9V1 = `SELECT
  observation_a.id,
  observation_a.window_id,
  observation_a.chain_asset_id,
  observation_a.provider_group_id,
  observation_a.provider_manifest_id,
  observation_a.collector_login_role,
  observation_a.scan_from_block,
  observation_a.scan_through_block,
  observation_a.manifest,
  observation_a.events,
  observation_a.payload_sha256,
  observation_a.observed_at,
  observation_a.created_at
FROM chain.chain_discovery_observations_v3 AS observation_a
WHERE observation_a.id = $1
ORDER BY observation_a.id
FOR SHARE OF observation_a`

const exactPaidObservationBRawQueryCandidateA9V1 = `SELECT
  observation_b.id,
  observation_b.window_id,
  observation_b.chain_asset_id,
  observation_b.provider_group_id,
  observation_b.provider_manifest_id,
  observation_b.collector_login_role,
  observation_b.scan_from_block,
  observation_b.scan_through_block,
  observation_b.manifest,
  observation_b.events,
  observation_b.payload_sha256,
  observation_b.observed_at,
  observation_b.created_at
FROM chain.chain_discovery_observations_v3 AS observation_b
WHERE observation_b.id = $1
ORDER BY observation_b.id
FOR SHARE OF observation_b`

const exactPaidObservationProviderGroupsRawQueryCandidateA9V1 = `SELECT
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
WHERE provider_group.id IN ($1, $2)
ORDER BY provider_group.id
FOR SHARE OF provider_group`

const exactPaidProviderManifestsRawQueryCandidateA9V1 = `SELECT
  provider_manifest.id,
  provider_manifest.provider_group_id,
  provider_manifest.provider_group_config_version,
  provider_manifest.manifest_version,
  provider_manifest.operator_identity_sha256,
  provider_manifest.trust_root_sha256,
  provider_manifest.infrastructure_control_sha256,
  provider_manifest.manifest_payload_sha256,
  provider_manifest.approval_evidence_sha256,
  provider_manifest.approved_at,
  provider_manifest.valid_until,
  provider_manifest.created_at
FROM chain.chain_provider_manifests AS provider_manifest
WHERE provider_manifest.id IN ($1, $2)
ORDER BY provider_manifest.id
FOR UPDATE OF provider_manifest`

type exactPaidObservationRawCandidateA9V1 struct {
	ID                 pgtype.UUID
	WindowID           pgtype.UUID
	ChainAssetID       pgtype.UUID
	ProviderGroupID    pgtype.UUID
	ProviderManifestID pgtype.UUID
	CollectorLoginRole string
	ScanFromBlock      int64
	ScanThroughBlock   int64
	Manifest           []byte
	Events             []byte
	PayloadSHA256      []byte
	ObservedAt         time.Time
	CreatedAt          time.Time
}

type exactPaidProviderManifestRawCandidateA9V1 struct {
	ID                          pgtype.UUID
	ProviderGroupID             pgtype.UUID
	ProviderGroupConfigVersion  int32
	ManifestVersion             int32
	OperatorIdentitySHA256      []byte
	TrustRootSHA256             []byte
	InfrastructureControlSHA256 []byte
	ManifestPayloadSHA256       []byte
	ApprovalEvidenceSHA256      []byte
	ApprovedAt                  time.Time
	ValidUntil                  time.Time
	CreatedAt                   time.Time
}

type exactPaidRawScannerCandidateA9V1 interface{ Scan(...any) error }

func scanExactPaidObservationRawCandidateA9V1(row exactPaidRawScannerCandidateA9V1) (exactPaidObservationRawCandidateA9V1, error) {
	var value exactPaidObservationRawCandidateA9V1
	err := row.Scan(
		&value.ID, &value.WindowID, &value.ChainAssetID,
		&value.ProviderGroupID, &value.ProviderManifestID,
		&value.CollectorLoginRole, &value.ScanFromBlock,
		&value.ScanThroughBlock, &value.Manifest, &value.Events,
		&value.PayloadSHA256, &value.ObservedAt, &value.CreatedAt,
	)
	return value, err
}

func scanExactPaidProviderManifestRawCandidateA9V1(row exactPaidRawScannerCandidateA9V1) (exactPaidProviderManifestRawCandidateA9V1, error) {
	var value exactPaidProviderManifestRawCandidateA9V1
	err := row.Scan(
		&value.ID, &value.ProviderGroupID, &value.ProviderGroupConfigVersion,
		&value.ManifestVersion, &value.OperatorIdentitySHA256,
		&value.TrustRootSHA256, &value.InfrastructureControlSHA256,
		&value.ManifestPayloadSHA256, &value.ApprovalEvidenceSHA256,
		&value.ApprovedAt, &value.ValidUntil, &value.CreatedAt,
	)
	return value, err
}

type exactPaidRawScanShapeCandidateA9V1 struct{ want []reflect.Type }

func (value exactPaidRawScanShapeCandidateA9V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errors.New("exact-paid A9 raw scan destination count drift")
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errors.New("exact-paid A9 raw scan destination type drift")
		}
	}
	return nil
}

func TestExactPaidObservationsGroupsManifestsPGRawABICandidateA9ShapeV1(t *testing.T) {
	uuidPointer := reflect.TypeOf((*pgtype.UUID)(nil))
	stringPointer := reflect.TypeOf((*string)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	int32Pointer := reflect.TypeOf((*int32)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	observationWant := []reflect.Type{
		uuidPointer, uuidPointer, uuidPointer, uuidPointer, uuidPointer,
		stringPointer, int64Pointer, int64Pointer, bytesPointer, bytesPointer,
		bytesPointer, timePointer, timePointer,
	}
	manifestWant := []reflect.Type{
		uuidPointer, uuidPointer, int32Pointer, int32Pointer, bytesPointer,
		bytesPointer, bytesPointer, bytesPointer, bytesPointer, timePointer,
		timePointer, timePointer,
	}
	if len(observationWant) != 13 || len(manifestWant) != 12 {
		t.Fatal("candidate A9 physical type inventory lost its 13/12 shape")
	}
	if _, err := scanExactPaidObservationRawCandidateA9V1(exactPaidRawScanShapeCandidateA9V1{want: observationWant}); err != nil {
		t.Fatal(err)
	}
	if _, err := scanExactPaidProviderManifestRawCandidateA9V1(exactPaidRawScanShapeCandidateA9V1{want: manifestWant}); err != nil {
		t.Fatal(err)
	}

	queries := []struct {
		family     string
		query      string
		from       string
		where      string
		orderLock  string
		parameters int
		wantDigest string
	}{
		{"OBSERVATION_A", exactPaidObservationARawQueryCandidateA9V1, "FROM chain.chain_discovery_observations_v3 AS observation_a", "WHERE observation_a.id = $1", "ORDER BY observation_a.id\nFOR SHARE OF observation_a", 1, "dfe798c9750e88ff9dd48f6aee27153b4b5b2feb81a5642f9211fe2c9ba9be0a"},
		{"OBSERVATION_B", exactPaidObservationBRawQueryCandidateA9V1, "FROM chain.chain_discovery_observations_v3 AS observation_b", "WHERE observation_b.id = $1", "ORDER BY observation_b.id\nFOR SHARE OF observation_b", 1, "9dc3d7546f9a41194070a64fca4141baa023e710c8017375e6b4a41572c05f30"},
		{"PROVIDER_GROUPS", exactPaidObservationProviderGroupsRawQueryCandidateA9V1, "FROM chain.chain_provider_groups AS provider_group", "WHERE provider_group.id IN ($1, $2)", "ORDER BY provider_group.id\nFOR SHARE OF provider_group", 2, "72842472d75e0de83f3fc63bff82135804c6240e9eaabb5478492c11f979675a"},
		{"PROVIDER_MANIFESTS", exactPaidProviderManifestsRawQueryCandidateA9V1, "FROM chain.chain_provider_manifests AS provider_manifest", "WHERE provider_manifest.id IN ($1, $2)", "ORDER BY provider_manifest.id\nFOR UPDATE OF provider_manifest", 2, "b9b0e7657002eb5add6b400f0b91941d5919b314770971cd02a7cfc1f8f80e5f"},
	}
	for index, item := range queries {
		lower := strings.ToLower(item.query)
		for _, forbidden := range []string{"select *", "::text", "row_to_json", "json_build", " join ", " any(", "unnest(", "clock_timestamp", "statement_timestamp", "current_timestamp", " status =", " with "} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A9 %s query contains forbidden mechanism %q", item.family, forbidden)
			}
		}
		for _, required := range []string{item.from, item.where, item.orderLock} {
			if !strings.Contains(item.query, required) {
				t.Fatalf("candidate A9 %s query lost %q", item.family, required)
			}
		}
		if strings.Count(item.query, "$1") != 1 || (strings.Contains(item.query, "$2") != (item.parameters == 2)) || strings.Contains(item.query, "$3") {
			t.Fatalf("candidate A9 %s query parameter shape drifted", item.family)
		}
		if got := exactPaidRawQueryDigestCandidateA9V1(item.family, item.query); got != item.wantDigest {
			t.Fatalf("candidate A9 query %d/%s digest drifted: got %s want %s", index+1, item.family, got, item.wantDigest)
		}
	}
}

func exactPaidRawQueryDigestCandidateA9V1(family, query string) string {
	prefix := "W2CPAY_V28_EXACT_PAID_RAW_QUERY_A9_" + family + "_V1\x00"
	digest := sha256.Sum256(append([]byte(prefix), []byte(query)...))
	return hex.EncodeToString(digest[:])
}

var (
	errExactPaidA9DerivedPairV1 = errors.New("exact-paid A9 derived UUID pair is not canonical")
	errExactPaidA9DerivedSetV1  = errors.New("exact-paid A9 derived UUID set is incomplete or spliced")
)

func exactPaidQueryA9ProviderGroupsV1(ctx context.Context, transaction pgx.Tx, first, second string) ([]exactPaidProviderGroupRawCandidateA7V1, error) {
	if first == "" || first >= second {
		return nil, errExactPaidA9DerivedPairV1
	}
	rows, err := transaction.Query(ctx, exactPaidObservationProviderGroupsRawQueryCandidateA9V1, first, second)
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
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(result) != 2 || exactPaidUUIDTextCandidateA8V1(result[0].ID) != first || exactPaidUUIDTextCandidateA8V1(result[1].ID) != second {
		return nil, errExactPaidA9DerivedSetV1
	}
	return result, nil
}

func exactPaidQueryA9ProviderManifestsV1(ctx context.Context, transaction pgx.Tx, first, second string) ([]exactPaidProviderManifestRawCandidateA9V1, error) {
	if first == "" || first >= second {
		return nil, errExactPaidA9DerivedPairV1
	}
	rows, err := transaction.Query(ctx, exactPaidProviderManifestsRawQueryCandidateA9V1, first, second)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []exactPaidProviderManifestRawCandidateA9V1
	for rows.Next() {
		value, scanErr := scanExactPaidProviderManifestRawCandidateA9V1(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		result = append(result, value)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if len(result) != 2 || exactPaidUUIDTextCandidateA8V1(result[0].ID) != first || exactPaidUUIDTextCandidateA8V1(result[1].ID) != second {
		return nil, errExactPaidA9DerivedSetV1
	}
	return result, nil
}

func exactPaidAssertA9ManifestRevocationBlockedV1(t *testing.T, ctx context.Context, dsn, manifestID, evidenceOctet string) {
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
	_, err = transaction.Exec(ctx, `INSERT INTO chain.chain_provider_manifest_revocations(provider_manifest_id,reason_code,evidence_sha256)
VALUES($1,'A9_LOCK_PROOF',decode(repeat($2,32),'hex'))`, manifestID, evidenceOctet)
	var pgError *pgconn.PgError
	if !errors.As(err, &pgError) || pgError.Code != "55P03" {
		t.Fatalf("candidate A9 expected manifest revocation FK lock timeout, got %v", err)
	}
}

func TestExactPaidObservationsGroupsManifestsPGRawABICandidateA9PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_OBSERVATIONS_GROUPS_MANIFESTS_RAW_ABI_A9_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 observations/groups/manifests candidate DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())

	var transactionID string
	if err = connection.QueryRow(ctx, `SELECT id::text FROM chain.blockchain_transactions WHERE txid=repeat('6',64) AND event_index=0`).Scan(&transactionID); err != nil {
		t.Fatalf("candidate A9 legal SQL069 V3 fixture is unavailable: %v", err)
	}
	assetID := "68000000-0000-7000-8000-000000000002"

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
		t.Fatalf("candidate A9 is not on current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}

	exactPaidAssertA8CatalogV1(t, transaction, "chain.chain_discovery_observations_v3", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"window_id", "uuid", "NOT_NULL"}, {"chain_asset_id", "uuid", "NOT_NULL"},
		{"provider_group_id", "uuid", "NOT_NULL"}, {"provider_manifest_id", "uuid", "NOT_NULL"}, {"collector_login_role", "name", "NOT_NULL"},
		{"scan_from_block", "bigint", "NOT_NULL"}, {"scan_through_block", "bigint", "NOT_NULL"}, {"manifest", "jsonb", "NOT_NULL"},
		{"events", "jsonb", "NOT_NULL"}, {"payload_sha256", "bytea", "NOT_NULL"}, {"observed_at", "timestamp with time zone", "NOT_NULL"},
		{"created_at", "timestamp with time zone", "NOT_NULL"},
	})
	exactPaidAssertA8CatalogV1(t, transaction, "chain.chain_provider_groups", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"group_code", "character varying(40)", "NOT_NULL"}, {"network", "character varying(20)", "NOT_NULL"}, {"chain_id", "character varying(64)", "NOT_NULL"},
		{"operator_key", "character varying(80)", "NOT_NULL"}, {"operator_name", "character varying(160)", "NOT_NULL"}, {"trust_domain", "character varying(120)", "NOT_NULL"}, {"assurance_type", "character varying(24)", "NOT_NULL"},
		{"expected_network_identity", "character varying(128)", "NOT_NULL"}, {"status", "character varying(20)", "NOT_NULL"}, {"status_reason_code", "character varying(64)", "NULLABLE"}, {"config_version", "integer", "NOT_NULL"},
		{"public_metadata", "jsonb", "NOT_NULL"}, {"created_at", "timestamp with time zone", "NOT_NULL"}, {"updated_at", "timestamp with time zone", "NOT_NULL"}, {"status_changed_at", "timestamp with time zone", "NOT_NULL"},
	})
	exactPaidAssertA8CatalogV1(t, transaction, "chain.chain_provider_manifests", [][3]string{
		{"id", "uuid", "NOT_NULL"}, {"provider_group_id", "uuid", "NOT_NULL"}, {"provider_group_config_version", "integer", "NOT_NULL"},
		{"manifest_version", "integer", "NOT_NULL"}, {"operator_identity_sha256", "bytea", "NOT_NULL"}, {"trust_root_sha256", "bytea", "NOT_NULL"},
		{"infrastructure_control_sha256", "bytea", "NOT_NULL"}, {"manifest_payload_sha256", "bytea", "NOT_NULL"}, {"approval_evidence_sha256", "bytea", "NOT_NULL"},
		{"approved_at", "timestamp with time zone", "NOT_NULL"}, {"valid_until", "timestamp with time zone", "NOT_NULL"}, {"created_at", "timestamp with time zone", "NOT_NULL"},
	})

	lockedTransaction, err := scanExactPaidTransactionRawCandidateA5V1(transaction.QueryRow(ctx, exactPaidTransactionRawQueryCandidateA5V1, transactionID))
	if err != nil || !lockedTransaction.ID.Valid || lockedTransaction.ID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, transactionID) {
		t.Fatalf("candidate A9 did not establish its transaction root lock: value=%+v err=%v", lockedTransaction, err)
	}
	provenance, err := scanExactPaidProvenanceRawCandidateA8V1(transaction.QueryRow(ctx, exactPaidProvenanceRawQueryCandidateA8V1, transactionID))
	if err != nil {
		t.Fatal(err)
	}
	aggregation, err := scanExactPaidAggregationRawCandidateA8V1(transaction.QueryRow(ctx, exactPaidAggregationRawQueryCandidateA8V1, provenance.AggregationID))
	if err != nil {
		t.Fatal(err)
	}
	promotion, err := scanExactPaidPromotionRawCandidateA8V1(transaction.QueryRow(ctx, exactPaidPromotionRawQueryCandidateA8V1, aggregation.ID))
	if err != nil || !promotion.AggregationID.Valid || promotion.AggregationID.Bytes != aggregation.ID.Bytes {
		t.Fatalf("candidate A9 did not retain the A8 lock chain: promotion=%+v err=%v", promotion, err)
	}

	observationA, err := scanExactPaidObservationRawCandidateA9V1(transaction.QueryRow(ctx, exactPaidObservationARawQueryCandidateA9V1, aggregation.SourceAObservationID))
	if err != nil {
		t.Fatal(err)
	}
	observationB, err := scanExactPaidObservationRawCandidateA9V1(transaction.QueryRow(ctx, exactPaidObservationBRawQueryCandidateA9V1, aggregation.SourceBObservationID))
	if err != nil {
		t.Fatal(err)
	}
	groupIDs := []string{exactPaidUUIDTextCandidateA8V1(observationA.ProviderGroupID), exactPaidUUIDTextCandidateA8V1(observationB.ProviderGroupID)}
	manifestIDs := []string{exactPaidUUIDTextCandidateA8V1(observationA.ProviderManifestID), exactPaidUUIDTextCandidateA8V1(observationB.ProviderManifestID)}
	sort.Strings(groupIDs)
	sort.Strings(manifestIDs)
	groups, err := exactPaidQueryA9ProviderGroupsV1(ctx, transaction, groupIDs[0], groupIDs[1])
	if err != nil {
		t.Fatal(err)
	}
	manifests, err := exactPaidQueryA9ProviderManifestsV1(ctx, transaction, manifestIDs[0], manifestIDs[1])
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 || len(manifests) != 2 {
		t.Fatalf("candidate A9 lost a derived group/manifest row: %d/%d", len(groups), len(manifests))
	}

	observations := []exactPaidObservationRawCandidateA9V1{observationA, observationB}
	expectedObservationIDs := [][16]byte{
		aggregation.SourceAObservationID.Bytes,
		aggregation.SourceBObservationID.Bytes,
	}
	for index, observation := range observations {
		if !observation.ID.Valid || observation.ID.Bytes != expectedObservationIDs[index] ||
			!observation.WindowID.Valid || !observation.ChainAssetID.Valid || observation.ChainAssetID.Bytes != exactPaidUUIDBytesCandidateA4V1(t, assetID) ||
			!observation.ProviderGroupID.Valid || !observation.ProviderManifestID.Valid || observation.CollectorLoginRole != []string{"sql049_collector_a", "sql049_collector_b"}[index] ||
			observation.ScanFromBlock != 98000000 || observation.ScanThroughBlock != 98000000 ||
			!bytes.Contains(observation.Manifest, []byte(`"scan_from_block": 98000000`)) || !bytes.Contains(observation.Events, []byte(`"txid": "`+strings.Repeat("6", 64)+`"`)) ||
			len(observation.PayloadSHA256) != sha256.Size || observation.ObservedAt.IsZero() || observation.CreatedAt.IsZero() {
			t.Fatalf("candidate A9 semantic observation %d lost a physical cell: %+v", index, observation)
		}
	}
	for index, group := range groups {
		if !group.ID.Valid || exactPaidUUIDTextCandidateA8V1(group.ID) != groupIDs[index] || group.GroupCode != []string{"SQL049_A", "SQL049_B"}[index] ||
			group.Network != "TRON" || group.ChainID != "mainnet" || group.Status != "ACTIVE" || group.StatusReasonCode.Valid || group.ConfigVersion != 1 ||
			group.PublicMetadata == nil || group.CreatedAt.IsZero() || group.UpdatedAt.IsZero() || group.StatusChangedAt.IsZero() {
			t.Fatalf("candidate A9 provider group %d lost a physical cell: %+v", index, group)
		}
	}
	for index, manifest := range manifests {
		if !manifest.ID.Valid || exactPaidUUIDTextCandidateA8V1(manifest.ID) != manifestIDs[index] || !manifest.ProviderGroupID.Valid ||
			exactPaidUUIDTextCandidateA8V1(manifest.ProviderGroupID) != groupIDs[index] || manifest.ProviderGroupConfigVersion != 1 || manifest.ManifestVersion != 1 ||
			len(manifest.OperatorIdentitySHA256) != sha256.Size || len(manifest.TrustRootSHA256) != sha256.Size || len(manifest.InfrastructureControlSHA256) != sha256.Size ||
			len(manifest.ManifestPayloadSHA256) != sha256.Size || len(manifest.ApprovalEvidenceSHA256) != sha256.Size ||
			manifest.ApprovedAt.IsZero() || !manifest.ValidUntil.After(manifest.CreatedAt) || manifest.CreatedAt.IsZero() {
			t.Fatalf("candidate A9 provider manifest %d lost a physical cell: %+v", index, manifest)
		}
	}

	missingID := "f8000000-0000-7000-8000-000000000aff"
	if _, missingErr := scanExactPaidObservationRawCandidateA9V1(transaction.QueryRow(ctx, exactPaidObservationARawQueryCandidateA9V1, missingID)); !errors.Is(missingErr, pgx.ErrNoRows) {
		t.Fatalf("candidate A9 missing observation did not fail closed: %v", missingErr)
	}
	if partialGroups, partialErr := exactPaidQueryA9ProviderGroupsV1(ctx, transaction, groupIDs[0], missingID); !errors.Is(partialErr, errExactPaidA9DerivedSetV1) || partialGroups != nil {
		t.Fatalf("candidate A9 accepted a partial group set: rows=%v err=%v", partialGroups, partialErr)
	}
	if partialManifests, partialErr := exactPaidQueryA9ProviderManifestsV1(ctx, transaction, manifestIDs[0], missingID); !errors.Is(partialErr, errExactPaidA9DerivedSetV1) || partialManifests != nil {
		t.Fatalf("candidate A9 accepted a partial manifest set: rows=%v err=%v", partialManifests, partialErr)
	}
	if _, pairErr := exactPaidQueryA9ProviderGroupsV1(ctx, transaction, groupIDs[1], groupIDs[0]); !errors.Is(pairErr, errExactPaidA9DerivedPairV1) {
		t.Fatalf("candidate A9 accepted unsorted group pair: %v", pairErr)
	}
	if _, pairErr := exactPaidQueryA9ProviderManifestsV1(ctx, transaction, manifestIDs[0], manifestIDs[0]); !errors.Is(pairErr, errExactPaidA9DerivedPairV1) {
		t.Fatalf("candidate A9 accepted duplicate manifest pair: %v", pairErr)
	}

	exactPaidAssertA8ForUpdateBlockedV1(t, ctx, dsn, "chain_discovery_observations_v3", "id", exactPaidUUIDTextCandidateA8V1(observationA.ID))
	exactPaidAssertA8ForUpdateBlockedV1(t, ctx, dsn, "chain_discovery_observations_v3", "id", exactPaidUUIDTextCandidateA8V1(observationB.ID))
	exactPaidAssertA7ConfigUpdateBlockedV1(t, ctx, dsn, "chain_provider_groups", groupIDs[0])
	exactPaidAssertA7ConfigUpdateBlockedV1(t, ctx, dsn, "chain_provider_groups", groupIDs[1])
	exactPaidAssertA9ManifestRevocationBlockedV1(t, ctx, dsn, manifestIDs[0], "a9")
	exactPaidAssertA9ManifestRevocationBlockedV1(t, ctx, dsn, manifestIDs[1], "b9")

	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	var authoritativeRows, revocations, allocations int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM chain.chain_discovery_observations_v3 WHERE id IN ($1,$2)) +
  (SELECT count(*) FROM chain.chain_provider_groups WHERE id IN ($3,$4)) +
  (SELECT count(*) FROM chain.chain_provider_manifests WHERE id IN ($5,$6)),
  (SELECT count(*) FROM chain.chain_provider_manifest_revocations WHERE provider_manifest_id IN ($5,$6)),
  (SELECT count(*) FROM payments.payment_allocations)`,
		exactPaidUUIDTextCandidateA8V1(observationA.ID), exactPaidUUIDTextCandidateA8V1(observationB.ID),
		groupIDs[0], groupIDs[1], manifestIDs[0], manifestIDs[1]).Scan(&authoritativeRows, &revocations, &allocations); err != nil {
		t.Fatal(err)
	}
	if authoritativeRows != 6 || revocations != 0 || allocations != 0 {
		t.Fatalf("candidate A9 changed its legal read-only fixture: authority=%d revocations=%d allocations=%d", authoritativeRows, revocations, allocations)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_OBSERVATIONS_GROUPS_MANIFESTS_RAW_ABI_A9_PG16_OK|1")
}

func TestExactPaidObservationsGroupsManifestsPGRawABICandidateA9RemainsPartialAndTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("partial A9 raw ABI candidate changed a production approval")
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
				"exactPaidObservationARawQueryCandidateA9V1",
				"exactPaidObservationBRawQueryCandidateA9V1",
				"exactPaidObservationProviderGroupsRawQueryCandidateA9V1",
				"exactPaidProviderManifestsRawQueryCandidateA9V1",
				"W2CPAY_EXACT_PAID_OBSERVATIONS_GROUPS_MANIFESTS_RAW_ABI_A9_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("partial A9 raw ABI candidate acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
