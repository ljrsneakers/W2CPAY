package finalityanchorwitnessworkflowauthorityexactpaidpgv1

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	assembly "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessconsumptionassemblyv2"
	workflow "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessworkflowauthorityv2"
)

type fakeRow struct {
	status         string
	receipt        []byte
	commitRequired bool
	err            error
}

func (row fakeRow) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	if len(destinations) != 3 {
		return errors.New("unexpected scan shape")
	}
	*destinations[0].(*string) = row.status
	*destinations[1].(*[]byte) = append([]byte(nil), row.receipt...)
	*destinations[2].(*bool) = row.commitRequired
	return nil
}

type fakeTransaction struct {
	row         pgx.Row
	calls       []string
	query       string
	arguments   []any
	execErr     error
	commitErr   error
	rollbackErr error
}

func (tx *fakeTransaction) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	tx.calls = append(tx.calls, "settings")
	return pgconn.NewCommandTag("SELECT 1"), tx.execErr
}

func (tx *fakeTransaction) QueryRow(_ context.Context, query string, arguments ...any) pgx.Row {
	tx.calls = append(tx.calls, "facade")
	tx.query = query
	tx.arguments = append([]any(nil), arguments...)
	return tx.row
}

func (tx *fakeTransaction) Commit(context.Context) error {
	tx.calls = append(tx.calls, "commit")
	return tx.commitErr
}

func (tx *fakeTransaction) Rollback(context.Context) error {
	tx.calls = append(tx.calls, "rollback")
	return tx.rollbackErr
}

type fakeStarter struct {
	tx      *fakeTransaction
	options pgx.TxOptions
	err     error
}

func (starter *fakeStarter) BeginTx(_ context.Context, options pgx.TxOptions) (exactPaidTransaction, error) {
	starter.options = options
	return starter.tx, starter.err
}

func TestStoreFreshCommitAndReplayRollbackUseSoleFacadeV1(t *testing.T) {
	for _, test := range []struct {
		name           string
		commitRequired bool
		finalCall      string
	}{
		{name: "fresh", commitRequired: true, finalCall: "commit"},
		{name: "replay", commitRequired: false, finalCall: "rollback"},
	} {
		t.Run(test.name, func(t *testing.T) {
			receipt := exactPaidReceipt(t)
			raw, _ := receipt.CanonicalCopyV1()
			starter := &fakeStarter{tx: &fakeTransaction{row: fakeRow{
				status: string(assembly.ExactPaidAppliedV1), receipt: raw,
				commitRequired: test.commitRequired,
			}}}
			store, err := newStore(starter, ConfigV1{
				BusinessRootID: "root.finality.primary", Mode: ModeV28ExactPaidV1,
			})
			if err != nil {
				t.Fatal(err)
			}
			handle, _ := workflow.NewEffectHandleV2("root.finality.primary", strings.Repeat("a", 64))
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			result := store.ApplyOrResolveExactPaid(ctx, handle)
			status, statusErr := result.StatusV1()
			returned, receiptErr := result.ReceiptV1()
			returnedSHA, shaErr := returned.SHA256V1()
			wantSHA, _ := receipt.SHA256V1()
			if statusErr != nil || receiptErr != nil || shaErr != nil ||
				status != assembly.ExactPaidAppliedV1 || returnedSHA != wantSHA {
				t.Fatalf("result status=%s sha=%s errors=%v/%v/%v", status, returnedSHA, statusErr, receiptErr, shaErr)
			}
			if strings.Join(starter.tx.calls, ",") != "settings,facade,"+test.finalCall ||
				starter.tx.query != exactPaidFacadeSQL || len(starter.tx.arguments) != 2 ||
				starter.tx.arguments[0] != "root.finality.primary" || starter.tx.arguments[1] != strings.Repeat("a", 64) {
				t.Fatalf("calls=%v query=%q arguments=%v", starter.tx.calls, starter.tx.query, starter.tx.arguments)
			}
			if starter.options.IsoLevel != pgx.Serializable || starter.options.AccessMode != pgx.ReadWrite {
				t.Fatalf("transaction options=%+v", starter.options)
			}
		})
	}
}

func TestStoreCommitAmbiguityHidesReceiptAndDoesNotRetryV1(t *testing.T) {
	receipt := exactPaidReceipt(t)
	raw, _ := receipt.CanonicalCopyV1()
	starter := &fakeStarter{tx: &fakeTransaction{
		row:       fakeRow{status: string(assembly.ExactPaidAppliedV1), receipt: raw, commitRequired: true},
		commitErr: io.EOF,
	}}
	store, _ := newStore(starter, ConfigV1{BusinessRootID: "root.finality.primary", Mode: ModeV28ExactPaidV1})
	handle, _ := workflow.NewEffectHandleV2("root.finality.primary", strings.Repeat("a", 64))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result := store.ApplyOrResolveExactPaid(ctx, handle)
	status, err := result.StatusV1()
	if err != nil || status != assembly.ExactPaidUnknownCommitV1 ||
		strings.Join(starter.tx.calls, ",") != "settings,facade,commit" {
		t.Fatalf("status=%s calls=%v err=%v", status, starter.tx.calls, err)
	}
	if _, err := result.ReceiptV1(); err == nil {
		t.Fatal("unknown commit exposed receipt")
	}
}

func TestStoreRejectsCallerAndFacadeDriftV1(t *testing.T) {
	starter := &fakeStarter{tx: &fakeTransaction{row: fakeRow{err: &pgconn.PgError{Code: "42501"}}}}
	store, _ := newStore(starter, ConfigV1{BusinessRootID: "root.finality.primary", Mode: ModeV28ExactPaidV1})
	wrong, _ := workflow.NewEffectHandleV2("root.finality.other", strings.Repeat("a", 64))
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	result := store.ApplyOrResolveExactPaid(ctx, wrong)
	status, _ := result.StatusV1()
	if status != assembly.ExactPaidManualConflictV1 || len(starter.tx.calls) != 0 {
		t.Fatalf("wrong root status=%s calls=%v", status, starter.tx.calls)
	}

	valid, _ := workflow.NewEffectHandleV2("root.finality.primary", strings.Repeat("a", 64))
	result = store.ApplyOrResolveExactPaid(ctx, valid)
	status, _ = result.StatusV1()
	if status != assembly.ExactPaidManualConflictV1 || strings.Join(starter.tx.calls, ",") != "settings,facade,rollback" {
		t.Fatalf("facade refusal status=%s calls=%v", status, starter.tx.calls)
	}
}

func TestStoreClassifiesRolledBackConcurrencySeparatelyFromAuthorityConflictV1(t *testing.T) {
	for _, test := range []struct {
		name string
		code string
		want assembly.ExactPaidApplyStatusV1
	}{
		{name: "serialization", code: "40001", want: assembly.ExactPaidUnavailableV1},
		{name: "deadlock", code: "40P01", want: assembly.ExactPaidUnavailableV1},
		{name: "bundle-conflict", code: "23514", want: assembly.ExactPaidManualConflictV1},
	} {
		t.Run(test.name, func(t *testing.T) {
			starter := &fakeStarter{tx: &fakeTransaction{row: fakeRow{err: &pgconn.PgError{Code: test.code}}}}
			store, _ := newStore(starter, ConfigV1{BusinessRootID: "root.finality.primary", Mode: ModeV28ExactPaidV1})
			handle, _ := workflow.NewEffectHandleV2("root.finality.primary", strings.Repeat("a", 64))
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			result := store.ApplyOrResolveExactPaid(ctx, handle)
			status, err := result.StatusV1()
			if err != nil || status != test.want || strings.Join(starter.tx.calls, ",") != "settings,facade,rollback" {
				t.Fatalf("code=%s status=%s want=%s calls=%v err=%v", test.code, status, test.want, starter.tx.calls, err)
			}
		})
	}
}

func exactPaidReceipt(t *testing.T) assembly.ExactPaidReceiptV1 {
	t.Helper()
	fields := assembly.ExactPaidReceiptFieldsV1{
		Schema: assembly.ExactPaidReceiptSchemaV1, BusinessRootID: "root.finality.primary",
		EffectID: strings.Repeat("a", 64), IntentID: "intent.v28.exact-paid",
		DurableIntentSHA256: strings.Repeat("b", 64), MutationRequestSHA256: strings.Repeat("c", 64),
		ProtectedEffectPayloadSHA256: strings.Repeat("4", 64), RecordSHA256: strings.Repeat("d", 64),
		StoredConsumptionOutcomeSHA256: strings.Repeat("e", 64), ConsumedFenceSHA256: strings.Repeat("f", 64),
		OperationKind: assembly.ExactPaidOperationKindV1,
		InvoiceID:     "28000000-0000-7000-8000-000000000601", InvoiceNo: "inv_01ARZ3NDEKTSV4RRFFQ69G5FAV",
		InvoiceBeforeSHA256: strings.Repeat("5", 64), InvoicePaidSHA256: strings.Repeat("6", 64),
		PreviousInvoiceVersion: 7, DetectedInvoiceVersion: 8, ConfirmingInvoiceVersion: 9, PaidInvoiceVersion: 10,
		AllocationID: "28000000-0000-7000-8000-000000000701", AllocationSHA256: strings.Repeat("7", 64),
		BlockchainTransactionID: "28000000-0000-7000-8000-000000000801", MatchEvidenceSHA256: strings.Repeat("1", 64),
		DetectedHistoryID: "28000000-0000-7000-8000-000000000901", DetectedHistorySHA256: strings.Repeat("8", 64),
		ConfirmingHistoryID: "28000000-0000-7000-8000-000000000902", ConfirmingHistorySHA256: strings.Repeat("9", 64),
		PaidHistoryID: "28000000-0000-7000-8000-000000000903", PaidHistorySHA256: strings.Repeat("a", 64),
		DetectedOutboxID: "28000000-0000-7000-8000-000000001001", DetectedOutboxEventID: "evt_28000000000070008000000000001001", DetectedOutboxSHA256: strings.Repeat("b", 64),
		ConfirmingOutboxID: "28000000-0000-7000-8000-000000001002", ConfirmingOutboxEventID: "evt_28000000000070008000000000001002", ConfirmingOutboxSHA256: strings.Repeat("c", 64),
		PaidOutboxID: "28000000-0000-7000-8000-000000001003", PaidOutboxEventID: "evt_28000000000070008000000000001003", PaidOutboxSHA256: strings.Repeat("d", 64),
		PaidPayloadSHA256: strings.Repeat("2", 64), FulfillmentHoldID: "28000000-0000-7000-8000-000000001101",
		FulfillmentAckID: "fack_" + strings.Repeat("3", 64), FulfillmentHoldSHA256: strings.Repeat("e", 64),
		FulfillmentHoldDeadline: "2026-08-22T12:34:56.123456Z", ProtectedConsumerOutboxID: "outbox.v28.exact-paid",
		ProtectedConsumerOutboxPayloadSHA256: strings.Repeat("f", 64), PaidAt: "2026-08-21T12:34:56.123456Z",
	}
	receipt, err := assembly.NewExactPaidReceiptV1(fields)
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}
