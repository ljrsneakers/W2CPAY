package finalityanchorwitnessconsumptionassemblyv2

import (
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
)

// This query deliberately freezes only the complete positive Admission and
// CONSUMED-fence observation. BusinessRoot, absence/conflict classification,
// money-family rows, and any production loader remain outside candidate A3.
const exactPaidAdmissionFenceRawQueryCandidateA3V1 = `SELECT
  j.intent_id,
  j.durable_intent_sha256,
  j.locked_intent_sha256,
  j.effect_id,
  j.principal_id,
  j.state_namespace,
  j.operation,
  j.idempotency_key,
  j.mutation_request_sha256,
  j.endpoint_policy_sha256,
  j.policy_revision,
  j.record_raw,
  j.record_sha256,
  j.verified_at,
  j.valid_through,
  j.admitted_at,
  j.outcome_sha256,
  t.effect_id,
  t.intent_id,
  t.record_sha256,
  t.outcome_sha256,
  s.intent_id,
  s.state_namespace,
  s.before_state_raw,
  s.before_state_sha256,
  s.after_state_raw,
  s.after_state_sha256,
  s.record_sha256,
  o.outbox_id,
  o.intent_id,
  o.effect_id,
  o.record_sha256,
  o.policy_revision,
  o.before_state_sha256,
  o.after_state_sha256,
  o.payload_raw,
  o.payload_sha256,
  f.armed_fence_sha256,
  f.armed_fence_raw,
  f.fence_spec_sha256,
  f.fence_spec_raw,
  f.phase,
  f.durable_intent_sha256,
  f.intent_id,
  f.effect_id,
  f.principal_id,
  f.witness_namespace,
  f.operation,
  f.idempotency_key,
  f.mutation_request_sha256,
  f.endpoint_manifest_sha256,
  f.policy_revision,
  f.current_witness_policy_sha256,
  f.principal_binding_sha256,
  f.server_ca_generation,
  f.server_ca_bundle_sha256,
  f.mapping_generation,
  f.client_certificate_spki_sha256,
  f.consumed_fence_raw,
  f.consumed_fence_sha256,
  f.consumed_record_sha256,
  f.stored_consumption_outcome_sha256,
  f.armed_at,
  f.consumed_at
FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals AS j
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.effect_consumption_tombstones AS t
  ON t.effect_id = j.effect_id AND t.intent_id = j.intent_id
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.state_transition_associations AS s
  ON s.intent_id = j.intent_id
JOIN w2cpay_finality_anchor_witness_admission_pg_v2.consumer_outbox AS o
  ON o.intent_id = j.intent_id AND o.effect_id = j.effect_id
JOIN w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences AS f
  ON f.intent_id = j.intent_id AND f.effect_id = j.effect_id
WHERE j.effect_id = $1 AND f.phase = 'CONSUMED'
ORDER BY j.effect_id
FOR SHARE OF j, t, s, o
FOR UPDATE OF f`

type exactPaidAdmissionFenceRawCandidateA3V1 struct {
	JournalIntentID              string
	JournalDurableIntentSHA256   string
	JournalLockedIntentSHA256    string
	JournalEffectID              string
	JournalPrincipalID           string
	JournalStateNamespace        string
	JournalOperation             string
	JournalIdempotencyKey        string
	JournalMutationRequestSHA256 string
	JournalEndpointPolicySHA256  string
	JournalPolicyRevision        int64
	JournalRecordRaw             []byte
	JournalRecordSHA256          string
	JournalVerifiedAt            time.Time
	JournalValidThrough          time.Time
	JournalAdmittedAt            time.Time
	JournalOutcomeSHA256         string
	TombstoneEffectID            string
	TombstoneIntentID            string
	TombstoneRecordSHA256        string
	TombstoneOutcomeSHA256       string
	TransitionIntentID           string
	TransitionStateNamespace     string
	TransitionBeforeStateRaw     []byte
	TransitionBeforeStateSHA256  string
	TransitionAfterStateRaw      []byte
	TransitionAfterStateSHA256   string
	TransitionRecordSHA256       string
	OutboxID                     string
	OutboxIntentID               string
	OutboxEffectID               string
	OutboxRecordSHA256           string
	OutboxPolicyRevision         int64
	OutboxBeforeStateSHA256      string
	OutboxAfterStateSHA256       string
	OutboxPayloadRaw             []byte
	OutboxPayloadSHA256          string
	FenceArmedSHA256             string
	FenceArmedRaw                []byte
	FenceSpecSHA256              string
	FenceSpecRaw                 []byte
	FencePhase                   string
	FenceDurableIntentSHA256     string
	FenceIntentID                string
	FenceEffectID                string
	FencePrincipalID             string
	FenceWitnessNamespace        string
	FenceOperation               string
	FenceIdempotencyKey          string
	FenceMutationRequestSHA256   string
	FenceEndpointManifestSHA256  string
	FencePolicyRevision          int64
	FenceCurrentPolicySHA256     string
	FencePrincipalBindingSHA256  string
	FenceServerCAGeneration      int64
	FenceServerCABundleSHA256    string
	FenceMappingGeneration       int64
	FenceClientSPKISHA256        string
	FenceConsumedRaw             []byte
	FenceConsumedSHA256          string
	FenceConsumedRecordSHA256    string
	FenceStoredOutcomeSHA256     string
	FenceArmedAt                 time.Time
	FenceConsumedAt              time.Time
}

type exactPaidRawScannerCandidateA3V1 interface {
	Scan(...any) error
}

func scanExactPaidAdmissionFenceRawCandidateA3V1(row exactPaidRawScannerCandidateA3V1) (exactPaidAdmissionFenceRawCandidateA3V1, error) {
	var value exactPaidAdmissionFenceRawCandidateA3V1
	err := row.Scan(
		&value.JournalIntentID, &value.JournalDurableIntentSHA256, &value.JournalLockedIntentSHA256,
		&value.JournalEffectID, &value.JournalPrincipalID, &value.JournalStateNamespace,
		&value.JournalOperation, &value.JournalIdempotencyKey, &value.JournalMutationRequestSHA256,
		&value.JournalEndpointPolicySHA256, &value.JournalPolicyRevision, &value.JournalRecordRaw,
		&value.JournalRecordSHA256, &value.JournalVerifiedAt, &value.JournalValidThrough,
		&value.JournalAdmittedAt, &value.JournalOutcomeSHA256,
		&value.TombstoneEffectID, &value.TombstoneIntentID, &value.TombstoneRecordSHA256,
		&value.TombstoneOutcomeSHA256,
		&value.TransitionIntentID, &value.TransitionStateNamespace, &value.TransitionBeforeStateRaw,
		&value.TransitionBeforeStateSHA256, &value.TransitionAfterStateRaw,
		&value.TransitionAfterStateSHA256, &value.TransitionRecordSHA256,
		&value.OutboxID, &value.OutboxIntentID, &value.OutboxEffectID, &value.OutboxRecordSHA256,
		&value.OutboxPolicyRevision, &value.OutboxBeforeStateSHA256, &value.OutboxAfterStateSHA256,
		&value.OutboxPayloadRaw, &value.OutboxPayloadSHA256,
		&value.FenceArmedSHA256, &value.FenceArmedRaw, &value.FenceSpecSHA256, &value.FenceSpecRaw,
		&value.FencePhase, &value.FenceDurableIntentSHA256, &value.FenceIntentID, &value.FenceEffectID,
		&value.FencePrincipalID, &value.FenceWitnessNamespace, &value.FenceOperation,
		&value.FenceIdempotencyKey, &value.FenceMutationRequestSHA256,
		&value.FenceEndpointManifestSHA256, &value.FencePolicyRevision,
		&value.FenceCurrentPolicySHA256, &value.FencePrincipalBindingSHA256,
		&value.FenceServerCAGeneration, &value.FenceServerCABundleSHA256,
		&value.FenceMappingGeneration, &value.FenceClientSPKISHA256,
		&value.FenceConsumedRaw, &value.FenceConsumedSHA256, &value.FenceConsumedRecordSHA256,
		&value.FenceStoredOutcomeSHA256, &value.FenceArmedAt, &value.FenceConsumedAt,
	)
	return value, err
}

type exactPaidRawScanShapeCandidateA3V1 struct {
	want []reflect.Type
}

func (value exactPaidRawScanShapeCandidateA3V1) Scan(destinations ...any) error {
	if len(destinations) != len(value.want) {
		return errors.New("exact-paid A3 raw scan destination count drift")
	}
	for index := range destinations {
		if reflect.TypeOf(destinations[index]) != value.want[index] {
			return errors.New("exact-paid A3 raw scan destination type drift")
		}
	}
	return nil
}

func TestExactPaidAdmissionFencePGRawABICandidateA3ShapeV1(t *testing.T) {
	stringPointer := reflect.TypeOf((*string)(nil))
	bytesPointer := reflect.TypeOf((*[]byte)(nil))
	int64Pointer := reflect.TypeOf((*int64)(nil))
	timePointer := reflect.TypeOf((*time.Time)(nil))
	want := []reflect.Type{
		stringPointer, stringPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, stringPointer, stringPointer, stringPointer, int64Pointer, bytesPointer,
		stringPointer, timePointer, timePointer, timePointer, stringPointer,
		stringPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, stringPointer, bytesPointer, stringPointer, bytesPointer, stringPointer, stringPointer,
		stringPointer, stringPointer, stringPointer, stringPointer, int64Pointer, stringPointer, stringPointer,
		bytesPointer, stringPointer,
		stringPointer, bytesPointer, stringPointer, bytesPointer, stringPointer, stringPointer,
		stringPointer, stringPointer, stringPointer, stringPointer, stringPointer, stringPointer,
		stringPointer, stringPointer, int64Pointer, stringPointer, stringPointer, int64Pointer,
		stringPointer, int64Pointer, stringPointer, bytesPointer, stringPointer, stringPointer,
		stringPointer, timePointer, timePointer,
	}
	if len(want) != 64 {
		t.Fatalf("candidate A3 type inventory has %d cells, want 64", len(want))
	}
	if _, err := scanExactPaidAdmissionFenceRawCandidateA3V1(exactPaidRawScanShapeCandidateA3V1{want: want}); err != nil {
		t.Fatal(err)
	}

	lower := strings.ToLower(exactPaidAdmissionFenceRawQueryCandidateA3V1)
	for _, forbidden := range []string{"select *", "::text", "row_to_json", "json_build", "execute ", "format("} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("candidate A3 query contains forbidden projection mechanism %q", forbidden)
		}
	}
	for _, required := range []string{
		"WHERE j.effect_id = $1 AND f.phase = 'CONSUMED'",
		"FOR SHARE OF j, t, s, o",
		"FOR UPDATE OF f",
		"w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals",
		"w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.dispatch_fences",
	} {
		if !strings.Contains(exactPaidAdmissionFenceRawQueryCandidateA3V1, required) {
			t.Fatalf("candidate A3 query lost required positive-lock fragment %q", required)
		}
	}
	if strings.Count(exactPaidAdmissionFenceRawQueryCandidateA3V1, "$1") != 1 {
		t.Fatal("candidate A3 query lost its sole effect lookup")
	}
	if got, wantDigest := exactPaidRawQueryDigestCandidateA3V1(exactPaidAdmissionFenceRawQueryCandidateA3V1), "e36df1d4f0c90129b8f5d55ba43e2eb55ff36ccb11ebb3d29384b3a13b79dcfb"; got != wantDigest {
		t.Fatalf("Admission/fence raw query digest drifted: got %s want %s", got, wantDigest)
	}
}

func exactPaidRawQueryDigestCandidateA3V1(query string) string {
	digest := sha256.Sum256(append([]byte("W2CPAY_V28_EXACT_PAID_RAW_QUERY_A3_V1\x00"), []byte(query)...))
	return hex.EncodeToString(digest[:])
}

func exactPaidRawBytesSHA256CandidateA3V1(raw []byte) string {
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func TestExactPaidAdmissionFencePGRawABICandidateA3PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_ADMISSION_FENCE_RAW_ABI_A3_ADMIN_DSN")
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
		t.Fatalf("candidate A3 proof is not on a current-primary SERIALIZABLE transaction: recovery=%v isolation=%s", recovery, isolation)
	}

	var effectID string
	if err = transaction.QueryRow(ctx, `SELECT effect_id FROM w2cpay_finality_anchor_witness_admission_pg_v2.consumption_journals WHERE intent_id='intent.admission.pg.real' FOR UPDATE`).Scan(&effectID); err != nil {
		t.Fatal(err)
	}
	value, err := scanExactPaidAdmissionFenceRawCandidateA3V1(transaction.QueryRow(ctx, exactPaidAdmissionFenceRawQueryCandidateA3V1, effectID))
	if err != nil {
		t.Fatal(err)
	}
	if value.JournalEffectID != effectID || value.TombstoneEffectID != effectID || value.OutboxEffectID != effectID || value.FenceEffectID != effectID ||
		value.TombstoneIntentID != value.JournalIntentID || value.TransitionIntentID != value.JournalIntentID ||
		value.OutboxIntentID != value.JournalIntentID || value.FenceIntentID != value.JournalIntentID ||
		value.TombstoneRecordSHA256 != value.JournalRecordSHA256 || value.TransitionRecordSHA256 != value.JournalRecordSHA256 ||
		value.OutboxRecordSHA256 != value.JournalRecordSHA256 || value.FenceConsumedRecordSHA256 != value.JournalRecordSHA256 ||
		value.TombstoneOutcomeSHA256 != value.JournalOutcomeSHA256 || value.FenceStoredOutcomeSHA256 != value.JournalOutcomeSHA256 ||
		value.TransitionStateNamespace != value.JournalStateNamespace || value.FenceWitnessNamespace != value.JournalStateNamespace ||
		value.OutboxPolicyRevision != value.JournalPolicyRevision || value.FencePolicyRevision != value.JournalPolicyRevision ||
		value.OutboxBeforeStateSHA256 != value.TransitionBeforeStateSHA256 || value.OutboxAfterStateSHA256 != value.TransitionAfterStateSHA256 ||
		value.FencePrincipalID != value.JournalPrincipalID || value.FenceOperation != value.JournalOperation ||
		value.FenceIdempotencyKey != value.JournalIdempotencyKey || value.FenceMutationRequestSHA256 != value.JournalMutationRequestSHA256 ||
		value.FenceDurableIntentSHA256 != value.JournalDurableIntentSHA256 || value.FencePhase != "CONSUMED" {
		t.Fatalf("candidate A3 raw scan lost an exact positive Admission/fence cell binding: %+v", value)
	}
	for name, rawAndSHA := range map[string]struct {
		raw []byte
		sha string
	}{
		"journal record": {value.JournalRecordRaw, value.JournalRecordSHA256},
		"before state":   {value.TransitionBeforeStateRaw, value.TransitionBeforeStateSHA256},
		"after state":    {value.TransitionAfterStateRaw, value.TransitionAfterStateSHA256},
		"outbox payload": {value.OutboxPayloadRaw, value.OutboxPayloadSHA256},
		"armed fence":    {value.FenceArmedRaw, value.FenceArmedSHA256},
		"fence spec":     {value.FenceSpecRaw, value.FenceSpecSHA256},
		"consumed fence": {value.FenceConsumedRaw, value.FenceConsumedSHA256},
	} {
		if len(rawAndSHA.raw) == 0 || exactPaidRawBytesSHA256CandidateA3V1(rawAndSHA.raw) != rawAndSHA.sha {
			t.Fatalf("candidate A3 %s raw/digest binding failed", name)
		}
	}
	if value.JournalVerifiedAt.IsZero() || value.JournalValidThrough.IsZero() || value.JournalAdmittedAt.IsZero() ||
		value.FenceArmedAt.IsZero() || value.FenceConsumedAt.IsZero() {
		t.Fatal("candidate A3 raw scan lost a protected timestamp")
	}

	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_ADMISSION_FENCE_RAW_ABI_A3_PG16_OK|1")
}

func TestExactPaidAdmissionFencePGRawABICandidateA3RemainsPartialAndTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("partial A3 raw ABI candidate changed a production approval")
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
				"exactPaidAdmissionFenceRawQueryCandidateA3V1",
				"scanExactPaidAdmissionFenceRawCandidateA3V1",
				"W2CPAY_EXACT_PAID_ADMISSION_FENCE_RAW_ABI_A3_ADMIN_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("partial A3 raw ABI candidate acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
