package finalityanchorexactledgerpgv2

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorexactledgerv2"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityv5fixture"
)

func TestTransactionProtectedScanClockStateAndAncestorCallOrder(t *testing.T) {
	now := time.Date(2026, 8, 9, 14, 0, 0, 123456000, time.UTC)
	chain, err := finalityv5fixture.BuildExactResultAnchorChain(now, 8, 7)
	if err != nil {
		t.Fatalf("build Trust fixture: %v", err)
	}
	current := testStateV2(t, 2, strings.Repeat("b", 64))
	currentRaw, err := current.CanonicalCopyV2()
	if err != nil {
		t.Fatal(err)
	}
	historical := testStateV2(t, 1, strings.Repeat("a", 64))
	clockReads := 0
	db := &fakeDatabaseTransactionV2{queryRow: func(sql string, arguments []any) pgx.Row {
		switch sql {
		case loadPolicySQLV2:
			return scanRowV2(func(destinations ...any) error {
				*(destinations[0].(*string)) = "principal.candidate"
				*(destinations[1].(*string)) = "floor.integration"
				*(destinations[2].(*string)) = testDigestV2("principal-binding")
				*(destinations[3].(*int64)) = 3
				*(destinations[4].(*int64)) = 7
				*(destinations[5].(*int64)) = 1
				*(destinations[6].(*[]byte)) = append([]byte(nil), chain.TrustRaw...)
				*(destinations[7].(*string)) = chain.TrustPin
				return nil
			})
		case protectedNowSQLV2:
			clockReads++
			observed := now.Add(time.Duration(clockReads-1) * 75 * time.Millisecond)
			return scanRowV2(func(destinations ...any) error {
				*(destinations[0].(*time.Time)) = observed
				return nil
			})
		case lookupSlotSQLV2:
			return scanRowV2(func(destinations ...any) error {
				*(destinations[0].(*string)) = string(finalityanchorexactledgerv2.SlotMissingV2)
				*(destinations[1].(*[]byte)) = nil
				return nil
			})
		case loadStateSQLV2:
			return scanRowV2(func(destinations ...any) error {
				*(destinations[0].(*[]byte)) = append([]byte(nil), currentRaw...)
				return nil
			})
		case reserveSQLV2, ancestorSQLV2:
			return scanRowV2(func(destinations ...any) error {
				*(destinations[0].(*bool)) = true
				return nil
			})
		default:
			return scanRowV2(func(...any) error { return errors.New("unexpected SQL: " + sql) })
		}
	}}
	tx := &transactionV2{
		db: db, principalID: "principal.candidate", idempotencyKey: "idem.transaction", mode: ModeMutatorV2,
	}
	call, err := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: "principal.candidate"},
	)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.LoadProtectedVerificationForShare(context.Background(), call)
	if err != nil {
		t.Fatalf("load protected verification: %v", err)
	}
	first, err := tx.ProtectedNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := tx.ProtectedNow(context.Background())
	if err != nil || second.Sub(first) != 75*time.Millisecond {
		t.Fatalf("protected clock mismatch: first=%s second=%s err=%v", first, second, err)
	}
	key := testKeyV2(t, "idem.transaction")
	slot, err := tx.LookupSlot(context.Background(), key)
	if err != nil || slot.KindV2() != finalityanchorexactledgerv2.SlotMissingV2 {
		t.Fatalf("missing slot: kind=%s err=%v", slot.KindV2(), err)
	}
	loaded, err := tx.LoadStateForUpdate(context.Background(), "floor.integration")
	if err != nil {
		t.Fatalf("load state: %v", err)
	}
	loadedRaw, _ := loaded.CanonicalCopyV2()
	if !bytes.Equal(loadedRaw, currentRaw) {
		t.Fatal("loaded state bytes drifted")
	}
	if err = tx.ReserveMissingKey(context.Background(), key); err != nil {
		t.Fatalf("reserve missing key: %v", err)
	}
	if err = tx.AssertStateVersionAncestor(context.Background(), historical, current); err != nil {
		t.Fatalf("assert ancestor: %v", err)
	}
	if !tx.policyLoaded || !tx.lookedUp || !tx.loadedState || !tx.reserved || clockReads != 2 {
		t.Fatalf("transaction state drifted: %#v clock_reads=%d", tx, clockReads)
	}
}

func TestTransactionRejectsRollbackClockMalformedRowsAndFalseProofs(t *testing.T) {
	ctx := context.Background()
	key := testKeyV2(t, "idem.errors")

	clockTX := &transactionV2{
		db: &fakeDatabaseTransactionV2{queryRow: func(string, []any) pgx.Row {
			return scanRowV2(func(destinations ...any) error {
				*(destinations[0].(*time.Time)) = time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
				return nil
			})
		}},
		principalID: "principal.candidate", idempotencyKey: "idem.errors", mode: ModeMutatorV2,
		policyLoaded: true, lastProtectedNow: time.Date(2026, 8, 9, 12, 0, 1, 0, time.UTC),
	}
	if _, err := clockTX.ProtectedNow(ctx); !errors.Is(err, finalityanchorexactledgerv2.ErrStoreInvariant) {
		t.Fatalf("rollback clock accepted: %v", err)
	}

	lookupTX := &transactionV2{
		db: &fakeDatabaseTransactionV2{queryRow: func(string, []any) pgx.Row {
			return scanRowV2(func(destinations ...any) error {
				*(destinations[0].(*string)) = string(finalityanchorexactledgerv2.SlotMissingV2)
				*(destinations[1].(*[]byte)) = []byte("unexpected")
				return nil
			})
		}},
		principalID: "principal.candidate", idempotencyKey: "idem.errors", mode: ModeMutatorV2, policyLoaded: true,
	}
	if _, err := lookupTX.LookupSlot(ctx, key); !errors.Is(err, finalityanchorexactledgerv2.ErrStoreInvariant) {
		t.Fatalf("nonempty missing slot accepted: %v", err)
	}

	stateTX := &transactionV2{
		db: &fakeDatabaseTransactionV2{queryRow: func(string, []any) pgx.Row {
			return scanRowV2(func(destinations ...any) error {
				*(destinations[0].(*[]byte)) = []byte("not canonical state")
				return nil
			})
		}},
		principalID: "principal.candidate", idempotencyKey: "idem.errors", mode: ModeMutatorV2,
		policyLoaded: true, lookedUp: true,
	}
	if _, err := stateTX.LoadStateForUpdate(ctx, "floor.integration"); !errors.Is(err, finalityanchorexactledgerv2.ErrStoreInvariant) {
		t.Fatalf("malformed state accepted: %v", err)
	}

	current := testStateV2(t, 2, strings.Repeat("b", 64))
	currentSHA, _ := current.SHA256V2()
	ancestorTX := &transactionV2{
		db: &fakeDatabaseTransactionV2{queryRow: func(string, []any) pgx.Row {
			return scanRowV2(func(destinations ...any) error {
				*(destinations[0].(*bool)) = false
				return nil
			})
		}},
		principalID: "principal.candidate", idempotencyKey: "idem.errors", mode: ModeMutatorV2,
		policyLoaded: true, lookedUp: true, loadedState: true,
		stateNamespace: "floor.integration", beforeState: currentSHA,
	}
	if err := ancestorTX.AssertStateVersionAncestor(ctx, testStateV2(t, 1, strings.Repeat("a", 64)), current); !errors.Is(err, finalityanchorexactledgerv2.ErrStoreInvariant) {
		t.Fatalf("false ancestry proof accepted: %v", err)
	}

	reserveTX := &transactionV2{
		db: &fakeDatabaseTransactionV2{queryRow: func(string, []any) pgx.Row {
			return scanRowV2(func(destinations ...any) error {
				*(destinations[0].(*bool)) = false
				return nil
			})
		}},
		principalID: "principal.candidate", idempotencyKey: "idem.errors", mode: ModeMutatorV2,
		policyLoaded: true, lookedUp: true, loadedState: true,
	}
	if err := reserveTX.ReserveMissingKey(ctx, key); !errors.Is(err, finalityanchorexactledgerv2.ErrStateCASConflict) {
		t.Fatalf("false reservation classification: %v", err)
	}
}

func TestTransactionGuardsInvalidOrderAndPublishIdentity(t *testing.T) {
	ctx := context.Background()
	key := testKeyV2(t, "idem.order")
	tx := &transactionV2{
		db: &fakeDatabaseTransactionV2{}, principalID: "principal.candidate", idempotencyKey: "idem.order", mode: ModeMutatorV2,
	}
	call, _ := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: "principal.candidate"},
	)
	if _, err := tx.ProtectedNow(ctx); !errors.Is(err, ErrModeViolationV2) {
		t.Fatalf("clock before policy accepted: %v", err)
	}
	if _, err := tx.LookupSlot(ctx, key); !errors.Is(err, ErrModeViolationV2) {
		t.Fatalf("lookup before policy accepted: %v", err)
	}
	if _, err := tx.LoadStateForUpdate(ctx, "floor.integration"); !errors.Is(err, ErrModeViolationV2) {
		t.Fatalf("state before lookup accepted: %v", err)
	}
	if err := tx.ReserveMissingKey(ctx, key); !errors.Is(err, ErrModeViolationV2) {
		t.Fatalf("reserve before state accepted: %v", err)
	}
	if err := tx.Publish(ctx,
		finalityanchorexactledgerv2.StateV2{}, finalityanchorexactledgerv2.StateV2{},
		finalityanchorexactledgerv2.RecordV2{}, finalityanchorexactledgerv2.TransitionV2{},
	); !errors.Is(err, ErrModeViolationV2) {
		t.Fatalf("publish before reservation accepted: %v", err)
	}

	wrongCall, _ := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: "principal.other"},
	)
	if _, err := tx.LoadProtectedVerificationForShare(ctx, wrongCall); !errors.Is(err, finalityanchorexactledgerv2.ErrStoreInvariant) {
		t.Fatalf("cross-principal policy read accepted: %v", err)
	}
	if _, err := tx.LoadProtectedVerificationForShare(ctx, call); err == nil {
		t.Fatal("unexpected fake policy scan success")
	}

	before := testStateV2(t, 1, strings.Repeat("a", 64))
	after := testStateV2(t, 2, strings.Repeat("b", 64))
	beforeSHA, _ := before.SHA256V2()
	publishTX := &transactionV2{
		db: &fakeDatabaseTransactionV2{}, principalID: "principal.candidate", idempotencyKey: "idem.order", mode: ModeMutatorV2,
		policyLoaded: true, lookedUp: true, loadedState: true, reserved: true,
		stateNamespace: "floor.integration", beforeState: beforeSHA,
	}
	if err := publishTX.Publish(
		ctx, before, after, finalityanchorexactledgerv2.RecordV2{}, finalityanchorexactledgerv2.TransitionV2{},
	); !errors.Is(err, finalityanchorexactledgerv2.ErrStoreInvariant) {
		t.Fatalf("unsealed Record accepted: %v", err)
	}
	foreignBefore, err := finalityanchorexactledgerv2.NewStateV2(finalityanchorexactledgerv2.StateFieldsV2{
		StateNamespace: "floor.foreign", Sequence: 1,
		CurrentCheckpointSHA256: strings.Repeat("c", 64),
		PendingPrepareSHA256:    strings.Repeat("0", 64), PendingStateSHA256: strings.Repeat("0", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = publishTX.Publish(
		ctx, foreignBefore, after, finalityanchorexactledgerv2.RecordV2{}, finalityanchorexactledgerv2.TransitionV2{},
	); !errors.Is(err, finalityanchorexactledgerv2.ErrStoreInvariant) {
		t.Fatalf("foreign before state accepted: %v", err)
	}
}

func TestTransactionMapsPostgreSQLScanFailures(t *testing.T) {
	ctx := context.Background()
	key := testKeyV2(t, "idem.scan")
	pgErr := &pgconn.PgError{Severity: "ERROR", Code: "40001"}
	row := scanRowV2(func(...any) error { return pgErr })
	db := &fakeDatabaseTransactionV2{queryRow: func(string, []any) pgx.Row { return row }}

	policyTX := &transactionV2{db: db, principalID: "principal.candidate", idempotencyKey: "idem.scan", mode: ModeMutatorV2}
	call, _ := finalityanchorexactledgerv2.NewAuthenticatedCallV2(
		finalityanchorexactledgerv2.AuthenticatedCallFieldsV2{PrincipalID: "principal.candidate"},
	)
	if _, err := policyTX.LoadProtectedVerificationForShare(ctx, call); !errors.Is(err, finalityanchorexactledgerv2.ErrStateCASConflict) {
		t.Fatalf("policy scan classification: %v", err)
	}
	clockTX := &transactionV2{db: db, principalID: "principal.candidate", idempotencyKey: "idem.scan", mode: ModeMutatorV2, policyLoaded: true}
	if _, err := clockTX.ProtectedNow(ctx); !errors.Is(err, finalityanchorexactledgerv2.ErrStateCASConflict) {
		t.Fatalf("clock scan classification: %v", err)
	}
	lookupTX := &transactionV2{db: db, principalID: "principal.candidate", idempotencyKey: "idem.scan", mode: ModeMutatorV2, policyLoaded: true}
	if _, err := lookupTX.LookupSlot(ctx, key); !errors.Is(err, finalityanchorexactledgerv2.ErrStateCASConflict) {
		t.Fatalf("lookup scan classification: %v", err)
	}
	stateTX := &transactionV2{
		db: db, principalID: "principal.candidate", idempotencyKey: "idem.scan", mode: ModeMutatorV2,
		policyLoaded: true, lookedUp: true,
	}
	if _, err := stateTX.LoadStateForUpdate(ctx, "floor.integration"); !errors.Is(err, finalityanchorexactledgerv2.ErrStateCASConflict) {
		t.Fatalf("state scan classification: %v", err)
	}
	reserveTX := &transactionV2{
		db: db, principalID: "principal.candidate", idempotencyKey: "idem.scan", mode: ModeMutatorV2,
		policyLoaded: true, lookedUp: true, loadedState: true,
	}
	if err := reserveTX.ReserveMissingKey(ctx, key); !errors.Is(err, finalityanchorexactledgerv2.ErrStateCASConflict) {
		t.Fatalf("reserve scan classification: %v", err)
	}
}

func testStateV2(t *testing.T, sequence uint64, checkpoint string) finalityanchorexactledgerv2.StateV2 {
	t.Helper()
	state, err := finalityanchorexactledgerv2.NewStateV2(finalityanchorexactledgerv2.StateFieldsV2{
		StateNamespace: "floor.integration", Sequence: sequence,
		CurrentCheckpointSHA256: checkpoint,
		PendingPrepareSHA256:    strings.Repeat("0", 64), PendingStateSHA256: strings.Repeat("0", 64),
	})
	if err != nil {
		t.Fatalf("construct state: %v", err)
	}
	return state
}

func testKeyV2(t *testing.T, idempotencyKey string) finalityanchorexactledgerv2.KeyV2 {
	t.Helper()
	key, err := finalityanchorexactledgerv2.NewKeyV2(finalityanchorexactledgerv2.KeyFieldsV2{
		PrincipalID: "principal.candidate", IdempotencyKey: idempotencyKey,
	})
	if err != nil {
		t.Fatalf("construct key: %v", err)
	}
	return key
}

func testDigestV2(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
