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
	intent "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"
)

const exactPaidOwnerSourceRawQueryCandidateA2V1 = `SELECT
  e.effect_id,
  e.intent_id,
  e.principal_id,
  e.state_namespace,
  e.operation,
  e.idempotency_key,
  e.mutation_request_sha256,
  e.canonical_request_raw,
  e.policy_revision,
  e.endpoint_manifest_sha256,
  e.effect_payload_operation_id,
  e.effect_payload_target_aggregate_id,
  e.effect_payload_expected_aggregate_version,
  e.effect_payload_expected_aggregate_state_sha256,
  e.effect_payload_next_aggregate_version,
  e.effect_payload_next_aggregate_state_sha256,
  e.active,
  d.intent_id,
  d.effect_id,
  d.principal_id,
  d.state_namespace,
  d.operation,
  d.idempotency_key,
  d.mutation_request_sha256,
  d.canonical_request_raw,
  d.endpoint_manifest_sha256,
  d.policy_revision,
  d.phase,
  d.canonical_intent_sha256,
  d.canonical_intent_raw,
  d.created_at
FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations AS e
JOIN w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents AS d
  ON d.effect_id = e.effect_id AND d.intent_id = e.intent_id
WHERE e.effect_id = $1
ORDER BY e.effect_id
FOR UPDATE OF e, d`

const exactPaidCarrierRawQueryCandidateA2V1 = `SELECT
  effect_id,
  intent_id,
  outbox_id,
  payload_raw,
  payload_sha256
FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities
WHERE effect_id = $1
ORDER BY effect_id
FOR UPDATE`

type exactPaidOwnerSourceRawCandidateA2V1 struct {
	EffectID                    string
	EffectIntentID              string
	EffectPrincipalID           string
	EffectStateNamespace        string
	EffectOperation             string
	EffectIdempotencyKey        string
	EffectMutationRequestSHA256 string
	EffectCanonicalRequestRaw   []byte
	EffectPolicyRevision        int64
	EffectEndpointManifestSHA   string
	MechanicsOperationID        string
	MechanicsTargetAggregateID  string
	MechanicsExpectedVersion    int64
	MechanicsExpectedStateSHA   string
	MechanicsNextVersion        int64
	MechanicsNextStateSHA       string
	EffectActive                bool
	DurableIntentID             string
	DurableEffectID             string
	DurablePrincipalID          string
	DurableStateNamespace       string
	DurableOperation            string
	DurableIdempotencyKey       string
	DurableMutationRequestSHA   string
	DurableCanonicalRequestRaw  []byte
	DurableEndpointManifestSHA  string
	DurablePolicyRevision       int64
	DurablePhase                string
	DurableCanonicalSHA256      string
	DurableCanonicalRaw         []byte
	DurableCreatedAt            time.Time
}

type exactPaidCarrierRawCandidateA2V1 struct {
	EffectID      string
	IntentID      string
	OutboxID      string
	PayloadRaw    []byte
	PayloadSHA256 string
}

type exactPaidRawScannerCandidateA2V1 interface {
	Scan(...any) error
}

func scanExactPaidOwnerSourceRawCandidateA2V1(row exactPaidRawScannerCandidateA2V1) (exactPaidOwnerSourceRawCandidateA2V1, error) {
	var value exactPaidOwnerSourceRawCandidateA2V1
	err := row.Scan(
		&value.EffectID,
		&value.EffectIntentID,
		&value.EffectPrincipalID,
		&value.EffectStateNamespace,
		&value.EffectOperation,
		&value.EffectIdempotencyKey,
		&value.EffectMutationRequestSHA256,
		&value.EffectCanonicalRequestRaw,
		&value.EffectPolicyRevision,
		&value.EffectEndpointManifestSHA,
		&value.MechanicsOperationID,
		&value.MechanicsTargetAggregateID,
		&value.MechanicsExpectedVersion,
		&value.MechanicsExpectedStateSHA,
		&value.MechanicsNextVersion,
		&value.MechanicsNextStateSHA,
		&value.EffectActive,
		&value.DurableIntentID,
		&value.DurableEffectID,
		&value.DurablePrincipalID,
		&value.DurableStateNamespace,
		&value.DurableOperation,
		&value.DurableIdempotencyKey,
		&value.DurableMutationRequestSHA,
		&value.DurableCanonicalRequestRaw,
		&value.DurableEndpointManifestSHA,
		&value.DurablePolicyRevision,
		&value.DurablePhase,
		&value.DurableCanonicalSHA256,
		&value.DurableCanonicalRaw,
		&value.DurableCreatedAt,
	)
	return value, err
}

func scanExactPaidCarrierRawCandidateA2V1(row exactPaidRawScannerCandidateA2V1) (exactPaidCarrierRawCandidateA2V1, error) {
	var value exactPaidCarrierRawCandidateA2V1
	err := row.Scan(&value.EffectID, &value.IntentID, &value.OutboxID, &value.PayloadRaw, &value.PayloadSHA256)
	return value, err
}

type exactPaidRawScanShapeCandidateA2V1 struct {
	want []reflect.Type
}

func (value exactPaidRawScanShapeCandidateA2V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errors.New("exact-paid raw scan destination count drift")
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errors.New("exact-paid raw scan destination type drift")
		}
	}
	return nil
}

func TestExactPaidOwnerSourceCarrierPGRawABICandidateA2ShapeV1(t *testing.T) {
	stringPointer := reflect.TypeOf((*string)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	boolPointer := reflect.TypeOf((*bool)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	sourceTypes := []reflect.Type{
		stringPointer, stringPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, bytesPointer, int64Pointer, stringPointer, stringPointer, stringPointer,
		int64Pointer, stringPointer, int64Pointer, stringPointer, boolPointer,
		stringPointer, stringPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, bytesPointer, stringPointer, int64Pointer, stringPointer, stringPointer,
		bytesPointer, timePointer,
	}
	if _, err := scanExactPaidOwnerSourceRawCandidateA2V1(exactPaidRawScanShapeCandidateA2V1{want: sourceTypes}); err != nil {
		t.Fatal(err)
	}
	carrierTypes := []reflect.Type{stringPointer, stringPointer, stringPointer, bytesPointer, stringPointer}
	if _, err := scanExactPaidCarrierRawCandidateA2V1(exactPaidRawScanShapeCandidateA2V1{want: carrierTypes}); err != nil {
		t.Fatal(err)
	}

	for name, query := range map[string]string{
		"owner source": exactPaidOwnerSourceRawQueryCandidateA2V1,
		"carrier":      exactPaidCarrierRawQueryCandidateA2V1,
	} {
		lower := strings.ToLower(query)
		for _, forbidden := range []string{"select *", "::text", "row_to_json", "json_build", "execute ", "format("} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("%s query contains forbidden projection mechanism %q", name, forbidden)
			}
		}
		if strings.Count(query, "$1") != 1 || !strings.Contains(query, "FOR UPDATE") {
			t.Fatalf("%s query lost its sole lookup or lock mode", name)
		}
	}
	if got, want := exactPaidRawQueryDigestCandidateA2V1(exactPaidOwnerSourceRawQueryCandidateA2V1), "a564d93954b454d0b1c120bb2fa9fb49a6084694275f7437310936144ac87533"; got != want {
		t.Fatalf("owner-source raw query digest drifted: got %s want %s", got, want)
	}
	if got, want := exactPaidRawQueryDigestCandidateA2V1(exactPaidCarrierRawQueryCandidateA2V1), "83a356efb86c14020f511e446bf7ad2b313e22caed9699519f6d7b9f630b5e7c"; got != want {
		t.Fatalf("carrier raw query digest drifted: got %s want %s", got, want)
	}
}

func exactPaidRawQueryDigestCandidateA2V1(query string) string {
	digest := sha256.Sum256(append([]byte("W2CPAY_V28_EXACT_PAID_RAW_QUERY_A2_V1\x00"), []byte(query)...))
	return hex.EncodeToString(digest[:])
}

func TestExactPaidOwnerSourceCarrierPGRawABICandidateA2PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_RAW_ABI_A2_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed PG16 candidate DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())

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
		t.Fatalf("raw ABI proof is not on a current-primary SERIALIZABLE transaction: recovery=%v isolation=%s", recovery, isolation)
	}

	effectID := strings.Repeat("a", 64)
	intentID := "intent.raw-abi.a2"
	fixture := exactPaidA1ConformanceFixture(t, intentID, effectID)
	var endpointManifestSHA string
	if err = transaction.QueryRow(ctx, `SELECT endpoint_manifest_sha256 FROM w2cpay_finality_anchor_witness_intent_pg_v2.policy_roots WHERE principal_id='principal.candidate' FOR UPDATE`).Scan(&endpointManifestSHA); err != nil {
		t.Fatal(err)
	}
	durableRaw, err := fixture.durable.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	durableRaw = bytes.Replace(durableRaw, []byte(strings.Repeat("f", 64)), []byte(endpointManifestSHA), 1)
	durable, err := intent.ParseCanonicalDurableIntentV2(durableRaw)
	if err != nil {
		t.Fatal(err)
	}
	durableFields, err := durable.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	durableSHA, err := durable.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}

	_, err = transaction.Exec(ctx, `INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations(
effect_id,intent_id,principal_id,idempotency_key,state_namespace,operation,mutation_request_sha256,canonical_request_raw,
policy_revision,endpoint_manifest_sha256,effect_payload_operation_id,effect_payload_target_aggregate_id,
effect_payload_expected_aggregate_version,effect_payload_expected_aggregate_state_sha256,
effect_payload_next_aggregate_version,effect_payload_next_aggregate_state_sha256,active)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
		effectID, intentID, durableFields.PrincipalID, durableFields.IdempotencyKey,
		durableFields.StateNamespace, durableFields.Operation, durableFields.MutationRequestSHA256,
		durableFields.CanonicalRequestRaw, int64(durableFields.WitnessPolicyRevision), endpointManifestSHA,
		fixture.mechanics.OperationID, fixture.mechanics.TargetAggregateID,
		int64(fixture.mechanics.ExpectedAggregateVersion), fixture.mechanics.ExpectedAggregateStateSHA256,
		int64(fixture.mechanics.NextAggregateVersion), fixture.mechanics.NextAggregateStateSHA256, true,
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = transaction.Exec(ctx, `INSERT INTO w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents(
intent_id,effect_id,principal_id,state_namespace,operation,idempotency_key,mutation_request_sha256,canonical_request_raw,
endpoint_manifest_sha256,policy_revision,phase,canonical_intent_sha256,canonical_intent_raw)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		intentID, effectID, durableFields.PrincipalID, durableFields.StateNamespace,
		durableFields.Operation, durableFields.IdempotencyKey, durableFields.MutationRequestSHA256,
		durableFields.CanonicalRequestRaw, endpointManifestSHA, int64(durableFields.WitnessPolicyRevision),
		durableFields.Phase, durableSHA, durableRaw,
	)
	if err != nil {
		t.Fatal(err)
	}

	source, err := scanExactPaidOwnerSourceRawCandidateA2V1(transaction.QueryRow(ctx, exactPaidOwnerSourceRawQueryCandidateA2V1, effectID))
	if err != nil {
		t.Fatal(err)
	}
	if source.EffectID != effectID || source.EffectIntentID != intentID || source.DurableEffectID != effectID ||
		source.DurableIntentID != intentID || source.DurableCanonicalSHA256 != durableSHA ||
		!bytes.Equal(source.DurableCanonicalRaw, durableRaw) || source.MechanicsExpectedVersion != 7 ||
		source.MechanicsNextVersion != 8 || !source.EffectActive {
		t.Fatalf("owner-source raw scan lost an exact physical cell binding: %+v", source)
	}

	envelope, _, err := buildExactPaidOwnerSourceEnvelopeCandidateA1V1(
		exactPaidOwnerProvisionerCandidateA1LookupV1{BusinessRootID: "root.finality.primary", EffectID: effectID},
		fixture.handle,
		exactPaidOwnerProvisionerCandidateA1SourceV1{Durable: durable, Mechanics: fixture.mechanics},
		exactPaidProtectedInvoiceLocatorFieldsV1{
			IntentID: intentID, InvoiceID: mustExactPaidProjectionUUIDV1(t, "28000000-0000-7000-8000-000000000604"), ExpectedInvoiceVersion: 7,
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	payloadRaw, err := envelope.canonicalCopyV1()
	if err != nil {
		t.Fatal(err)
	}
	payloadSHA, err := envelope.sha256V1()
	if err != nil {
		t.Fatal(err)
	}
	_, err = transaction.Exec(ctx, `INSERT INTO w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities(effect_id,intent_id,outbox_id,payload_raw,payload_sha256) VALUES($1,$2,$3,$4,$5)`,
		effectID, intentID, "outbox.raw-abi.a2", payloadRaw, payloadSHA)
	if err != nil {
		t.Fatal(err)
	}
	carrier, err := scanExactPaidCarrierRawCandidateA2V1(transaction.QueryRow(ctx, exactPaidCarrierRawQueryCandidateA2V1, effectID))
	if err != nil {
		t.Fatal(err)
	}
	if carrier.EffectID != effectID || carrier.IntentID != intentID || carrier.OutboxID != "outbox.raw-abi.a2" ||
		!bytes.Equal(carrier.PayloadRaw, payloadRaw) || carrier.PayloadSHA256 != payloadSHA {
		t.Fatalf("carrier raw scan lost an exact physical cell binding: %+v", carrier)
	}

	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	var residue int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*) FROM w2cpay_finality_anchor_witness_intent_pg_v2.effect_authorizations WHERE effect_id=$1) +
  (SELECT count(*) FROM w2cpay_finality_anchor_witness_intent_pg_v2.durable_intents WHERE effect_id=$1) +
  (SELECT count(*) FROM w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumer_authorities WHERE effect_id=$1)`, effectID).Scan(&residue); err != nil {
		t.Fatal(err)
	}
	if residue != 0 {
		t.Fatalf("rollback-only raw ABI proof left %d rows", residue)
	}
}

func TestExactPaidOwnerSourceCarrierPGRawABICandidateA2RemainsPartialAndTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("partial A2 raw ABI candidate changed a production approval")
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
				"exactPaidOwnerSourceRawQueryCandidateA2V1",
				"exactPaidCarrierRawQueryCandidateA2V1",
				"W2CPAY_EXACT_PAID_RAW_ABI_A2_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("partial A2 raw ABI candidate acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
