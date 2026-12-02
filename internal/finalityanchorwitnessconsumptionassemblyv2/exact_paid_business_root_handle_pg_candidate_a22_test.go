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
	"github.com/jackc/pgx/v5/pgconn"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

const exactPaidBusinessRootHandleCandidateA22V1 = "A22_TEST_ONLY_SESSION_BOUND_ROOT_PLUS_A2_LOCKED_EFFECT_HANDLE_V1"

const exactPaidBusinessRootBindingRawQueryCandidateA22V1 = `SELECT
  database_role::text,
  business_root_id::text,
  runtime_mode,
  active
FROM w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings
WHERE database_role = session_user
ORDER BY database_role
FOR SHARE`

type exactPaidBusinessRootBindingRawCandidateA22V1 struct {
	DatabaseRole   string
	BusinessRootID string
	RuntimeMode    string
	Active         bool
}

type exactPaidBusinessRootHandleCandidateA22ResultV1 struct {
	Binding exactPaidBusinessRootBindingRawCandidateA22V1
	Prefix  exactPaidAuthorityMoneyPrefixA20V1
	Anchor  exactPaidSealedAuthorityAnchorV1
	Session string
}

var errExactPaidBusinessRootHandleCandidateA22V1 = errors.New("exact-paid A22 business-root binding or effect handle invariant")

func scanExactPaidBusinessRootBindingRawCandidateA22V1(row exactPaidRawScannerCandidateA2V1) (exactPaidBusinessRootBindingRawCandidateA22V1, error) {
	var value exactPaidBusinessRootBindingRawCandidateA22V1
	err := row.Scan(&value.DatabaseRole, &value.BusinessRootID, &value.RuntimeMode, &value.Active)
	return value, err
}

func deriveExactPaidBusinessRootHandleCandidateA22V1(
	binding exactPaidBusinessRootBindingRawCandidateA22V1,
	claimedBusinessRoot string,
	lockedEffectID string,
) (workflow.EffectHandleV2, error) {
	if binding.DatabaseRole == "" || binding.RuntimeMode != "WORKFLOW_AUTHORITY" || !binding.Active ||
		!exactPaidA1ConstantStringV1(binding.BusinessRootID, claimedBusinessRoot) {
		return workflow.EffectHandleV2{}, errExactPaidBusinessRootHandleCandidateA22V1
	}
	handle, err := workflow.NewEffectHandleV2(binding.BusinessRootID, lockedEffectID)
	if err != nil {
		return workflow.EffectHandleV2{}, errExactPaidBusinessRootHandleCandidateA22V1
	}
	root, effect, fieldsErr := handle.FieldsV2()
	if fieldsErr != nil || !exactPaidA1ConstantStringV1(root, binding.BusinessRootID) ||
		!exactPaidA1ConstantStringV1(effect, lockedEffectID) {
		return workflow.EffectHandleV2{}, errExactPaidBusinessRootHandleCandidateA22V1
	}
	return handle, nil
}

func acquireExactPaidBusinessRootHandleCandidateA22V1(
	t *testing.T,
	ctx context.Context,
	transaction pgx.Tx,
	keys exactPaidCandidateKeysA20V1,
	claimedBusinessRoot string,
) (exactPaidBusinessRootHandleCandidateA22ResultV1, error) {
	t.Helper()
	binding, err := scanExactPaidBusinessRootBindingRawCandidateA22V1(
		transaction.QueryRow(ctx, exactPaidBusinessRootBindingRawQueryCandidateA22V1),
	)
	if err != nil {
		return exactPaidBusinessRootHandleCandidateA22ResultV1{}, err
	}
	var session string
	if err = transaction.QueryRow(ctx, `SELECT session_user::text`).Scan(&session); err != nil || session != binding.DatabaseRole {
		return exactPaidBusinessRootHandleCandidateA22ResultV1{}, errExactPaidBusinessRootHandleCandidateA22V1
	}
	prefix, seam := exactPaidAcquireStoredConsumedA21V1(t, ctx, transaction, keys)
	handle, err := deriveExactPaidBusinessRootHandleCandidateA22V1(binding, claimedBusinessRoot, prefix.OwnerSource.EffectID)
	if err != nil {
		return exactPaidBusinessRootHandleCandidateA22ResultV1{}, err
	}
	envelope, err := parseCanonicalExactPaidProtectedEffectEnvelopeV1(prefix.Carrier.PayloadRaw)
	if err != nil {
		return exactPaidBusinessRootHandleCandidateA22ResultV1{}, errExactPaidBusinessRootHandleCandidateA22V1
	}
	payload, err := envelope.effectPayloadV1()
	if err != nil {
		return exactPaidBusinessRootHandleCandidateA22ResultV1{}, errExactPaidBusinessRootHandleCandidateA22V1
	}
	payloadFields, err := payload.FieldsV2()
	if err != nil || payloadFields.BusinessRootID != binding.BusinessRootID ||
		payloadFields.EffectID != prefix.OwnerSource.EffectID {
		return exactPaidBusinessRootHandleCandidateA22ResultV1{}, errExactPaidBusinessRootHandleCandidateA22V1
	}
	storedFields, storedErr := seam.Stored.FieldsV2()
	consumedFields, consumedErr := seam.Consumed.FieldsV2()
	if storedErr != nil || consumedErr != nil || payloadFields.EffectID != storedFields.EffectID ||
		payloadFields.EffectID != consumedFields.EffectID || payloadFields.IntentID != storedFields.IntentID ||
		payloadFields.IntentID != consumedFields.IntentID {
		return exactPaidBusinessRootHandleCandidateA22ResultV1{}, errExactPaidBusinessRootHandleCandidateA22V1
	}
	anchor := exactPaidSealedAuthorityAnchorV1{Handle: handle, Stored: seam.Stored, Consumed: seam.Consumed}
	return exactPaidBusinessRootHandleCandidateA22ResultV1{
		Binding: binding, Prefix: prefix, Anchor: anchor, Session: session,
	}, nil
}

func exactPaidRawQueryDigestCandidateA22V1(query string) string {
	digest := sha256.Sum256([]byte(query))
	return hex.EncodeToString(digest[:])
}

func TestExactPaidBusinessRootHandleCandidateA22ShapeV1(t *testing.T) {
	if exactPaidBusinessRootHandleCandidateA22V1 != "A22_TEST_ONLY_SESSION_BOUND_ROOT_PLUS_A2_LOCKED_EFFECT_HANDLE_V1" {
		t.Fatal("candidate A22 identity drifted")
	}
	want := []reflect.Type{
		reflect.TypeOf((*string)(nil)), reflect.TypeOf((*string)(nil)),
		reflect.TypeOf((*string)(nil)), reflect.TypeOf((*bool)(nil)),
	}
	if _, err := scanExactPaidBusinessRootBindingRawCandidateA22V1(exactPaidRawScanShapeCandidateA2V1{want: want}); err != nil {
		t.Fatal(err)
	}
	query := exactPaidBusinessRootBindingRawQueryCandidateA22V1
	for _, required := range []string{
		"database_role::text", "business_root_id::text", "runtime_mode", "active",
		"WHERE database_role = session_user", "ORDER BY database_role", "FOR SHARE",
	} {
		if strings.Count(query, required) != 1 {
			t.Fatalf("candidate A22 binding query must contain %q exactly once", required)
		}
	}
	for _, forbidden := range []string{"$1", "current_user", "SET ROLE", "claimed_business_root"} {
		if strings.Contains(query, forbidden) {
			t.Fatalf("candidate A22 binding query contains caller or role override mechanism %q", forbidden)
		}
	}
	if got, wantDigest := exactPaidRawQueryDigestCandidateA22V1(query), "d2e1c0350b05554a9bfd1102ee4a6570e78d53d500cd82adb3f8697ee40925de"; got != wantDigest {
		t.Fatalf("candidate A22 binding query digest drifted: got %s want %s", got, wantDigest)
	}
}

func TestExactPaidBusinessRootHandleCandidateA22SourceOrderV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_business_root_handle_pg_candidate_a22_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "acquireExactPaidBusinessRootHandleCandidateA22V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, source,
		"exactPaidBusinessRootBindingRawQueryCandidateA22V1",
		"exactPaidAcquireStoredConsumedA21V1",
		"deriveExactPaidBusinessRootHandleCandidateA22V1",
		"exactPaidSealedAuthorityAnchorV1{Handle: handle, Stored: seam.Stored, Consumed: seam.Consumed}",
	)
	deriveSource := exactPaidFunctionSourceCandidateA18V1(t, path, "deriveExactPaidBusinessRootHandleCandidateA22V1")
	if strings.Count(deriveSource, "workflow.NewEffectHandleV2(binding.BusinessRootID, lockedEffectID)") != 1 {
		t.Fatal("candidate A22 must construct the handle exactly once from the locked binding root and A2 effect")
	}
	for _, forbidden := range []string{
		"clock_timestamp", "statement_timestamp", "mapV28ExactPaidSealedEffectInvoiceV1", ".Commit(",
		"INSERT ", "UPDATE ", "DELETE ",
	} {
		if strings.Contains(source, forbidden) || strings.Contains(deriveSource, forbidden) {
			t.Fatalf("candidate A22 contains forbidden mechanism %q", forbidden)
		}
	}
}

func TestExactPaidBusinessRootHandleCandidateA22RejectsComparatorAndBindingSplicesV1(t *testing.T) {
	valid := exactPaidBusinessRootBindingRawCandidateA22V1{
		DatabaseRole: "runtime.a", BusinessRootID: "root.finality.primary", RuntimeMode: "WORKFLOW_AUTHORITY", Active: true,
	}
	effect := strings.Repeat("a", 64)
	if _, err := deriveExactPaidBusinessRootHandleCandidateA22V1(valid, valid.BusinessRootID, effect); err != nil {
		t.Fatal(err)
	}
	mutations := []exactPaidBusinessRootBindingRawCandidateA22V1{valid, valid, valid, valid}
	mutations[0].DatabaseRole = ""
	mutations[1].BusinessRootID = "root.other"
	mutations[2].RuntimeMode = "OTHER"
	mutations[3].Active = false
	for index, mutation := range mutations {
		if _, err := deriveExactPaidBusinessRootHandleCandidateA22V1(mutation, valid.BusinessRootID, effect); !errors.Is(err, errExactPaidBusinessRootHandleCandidateA22V1) {
			t.Fatalf("candidate A22 accepted binding splice %d: %v", index, err)
		}
	}
	if _, err := deriveExactPaidBusinessRootHandleCandidateA22V1(valid, valid.BusinessRootID, "not-a-digest"); !errors.Is(err, errExactPaidBusinessRootHandleCandidateA22V1) {
		t.Fatalf("candidate A22 accepted an invalid locked effect: %v", err)
	}
}

func TestExactPaidBusinessRootHandleCandidateA22PG16V1(t *testing.T) {
	runtimeDSN := os.Getenv("W2CPAY_EXACT_PAID_BUSINESS_ROOT_HANDLE_A22_RUNTIME_DSN")
	adminDSN := os.Getenv("W2CPAY_EXACT_PAID_BUSINESS_ROOT_HANDLE_A22_ADMIN_DSN")
	if runtimeDSN == "" || adminDSN == "" {
		t.Skip("managed Schema54 PG16 business-root-handle A22 candidate DSNs are not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, runtimeDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA21V1(t, ctx, connection)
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
	var isolation, session, current string
	if err = transaction.QueryRow(ctx, `SELECT pg_is_in_recovery(),current_setting('transaction_isolation'),session_user::text,current_user::text`).Scan(&recovery, &isolation, &session, &current); err != nil {
		t.Fatal(err)
	}
	if recovery || isolation != "serializable" || session != "w2cpay_fa_witness_workflow_authority_pg_v2_runtime_a" || current != session {
		t.Fatalf("candidate A22 did not use the current-primary SERIALIZABLE runtime session: recovery=%v isolation=%s session=%s current=%s", recovery, isolation, session, current)
	}
	result, err := acquireExactPaidBusinessRootHandleCandidateA22V1(t, ctx, transaction, keys, "root.finality.primary")
	if err != nil {
		t.Fatal(err)
	}
	root, effect, err := result.Anchor.Handle.FieldsV2()
	if err != nil || root != result.Binding.BusinessRootID || effect != result.Prefix.OwnerSource.EffectID ||
		result.Session != result.Binding.DatabaseRole {
		t.Fatalf("candidate A22 handle did not retain the independent binding/effect chain: %v", err)
	}
	storedFields, storedErr := result.Anchor.Stored.FieldsV2()
	consumedFields, consumedErr := result.Anchor.Consumed.FieldsV2()
	if storedErr != nil || consumedErr != nil || effect != storedFields.EffectID || effect != consumedFields.EffectID {
		t.Fatal("candidate A22 handle is not cross-bound to A21 StoredConsumption and ConsumedFence")
	}

	admin, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	if _, err = admin.Exec(ctx, `SET lock_timeout='250ms'`); err != nil {
		t.Fatal(err)
	}
	_, lockErr := admin.Exec(ctx, `UPDATE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings SET active=active WHERE database_role=$1`, session)
	var pgError *pgconn.PgError
	if !errors.As(lockErr, &pgError) || pgError.Code != "55P03" {
		t.Fatalf("candidate A22 binding FOR SHARE did not block a second-session update: %v", lockErr)
	}
	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true
	if _, err = admin.Exec(ctx, `SET lock_timeout='2s'`); err != nil {
		t.Fatal(err)
	}
	if _, err = admin.Exec(ctx, `UPDATE w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings SET active=active WHERE database_role=$1`, session); err != nil {
		t.Fatalf("candidate A22 binding lock survived rollback: %v", err)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_BUSINESS_ROOT_HANDLE_A22_PG16_OK|1")
}

func TestExactPaidBusinessRootHandleCandidateA22RemainsTestOnlyV1(t *testing.T) {
	if !errors.Is(exactPaidLockedFactsPGRowABILoaderApprovalV1(), errExactPaidLockedFactsPGRowABILoaderUnassignedV1) ||
		!errors.Is(exactPaidOwnerDerivedEnvelopeSourceApprovalV1(), errExactPaidOwnerDerivedEnvelopeSourceUnassignedV1) ||
		!errors.Is(exactPaidProtectedEffectEnvelopeCarrierApprovalV1(), errExactPaidProtectedEffectEnvelopeCarrierUnassignedV1) ||
		!errors.Is(exactPaidOwnerOnlyProvisionerApprovalV1(), errExactPaidOwnerOnlyProvisionerUnassignedV1) ||
		!errors.Is(exactPaidSQLSourceApprovalV1(), errExactPaidSQLSourceUnassignedV1) {
		t.Fatal("test-only A22 business-root/handle candidate changed a production approval")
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
				"exactPaidBusinessRootHandleCandidateA22V1",
				"W2CPAY_EXACT_PAID_BUSINESS_ROOT_HANDLE_A22_RUNTIME_DSN",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A22 acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
