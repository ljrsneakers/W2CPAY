package finalityanchorwitnessdispatchfencepgv2

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessadmissionv2"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessdispatchfencev2"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityanchorwitnessfixture"
)

func TestConsumptionStoreCompletionBoundariesV2(t *testing.T) {
	sentinel := errors.New("callback")
	tests := []struct {
		name     string
		starter  transactionStarterV2
		ctx      func() (context.Context, context.CancelFunc)
		callback error
		consumed bool
		want     error
	}{
		{"begin", &noBeginStarterV2{}, deadlineContextV2, nil, false, finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2},
		{"configure", &flowStarterV2{transactions: []*flowTransactionV2{{execErr: sentinel}}}, deadlineContextV2, nil, false, finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2},
		{"callback", &flowStarterV2{transactions: []*flowTransactionV2{{}}}, deadlineContextV2, sentinel, false, sentinel},
		{"incomplete", &flowStarterV2{transactions: []*flowTransactionV2{{}}}, deadlineContextV2, nil, false, finalityanchorwitnessdispatchfencev2.ErrStoreInvariantV2},
		{"no-deadline", &flowStarterV2{transactions: []*flowTransactionV2{{}}}, backgroundContextV2, nil, true, finalityanchorwitnessdispatchfencev2.ErrPreCommitUnavailableV2},
		{"commit-unknown", &flowStarterV2{transactions: []*flowTransactionV2{{commitErr: errors.New("ack lost")}}}, deadlineContextV2, nil, true, finalityanchorwitnessdispatchfencev2.ErrCommitUnknownV2},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := test.ctx()
			defer cancel()
			store := &consumptionStoreV2{starter: test.starter, principalID: "principal.primary", mode: ModeFencedDispatcherV2}
			err := store.WithLinearizableFenceConsumption(ctx,
				finalityanchorwitnessdispatchfencev2.ConsumptionExpectationV2{},
				func(value finalityanchorwitnessdispatchfencev2.ConsumptionTransactionV2) error {
					if tx, ok := value.(*consumptionTransactionV2); ok {
						tx.consumed = test.consumed
					}
					return test.callback
				})
			if !errors.Is(err, test.want) {
				t.Fatalf("err=%v want=%v", err, test.want)
			}
		})
	}
}

func deadlineContextV2() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 10*time.Second)
}

func backgroundContextV2() (context.Context, context.CancelFunc) {
	return context.Background(), func() {}
}

func TestSharedStoredConsumptionFixtureIsExactForPGAdapterV2(t *testing.T) {
	selector, stored := finalityanchorwitnessfixture.StoredConsumptionV2(t, "pg-adapter")
	fields, err := stored.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	record, err := stored.RecordV2()
	if err != nil {
		t.Fatal(err)
	}
	recordSHA, err := record.SHA256V2()
	if err != nil {
		t.Fatal(err)
	}
	if fields.IntentID != selector.IntentID || fields.EffectID != selector.EffectID ||
		fields.PrincipalID != selector.PrincipalID || fields.StateNamespace != selector.WitnessNamespace ||
		fields.Operation != selector.Operation || fields.IdempotencyKey != selector.IdempotencyKey ||
		fields.DurableIntentSHA256 != selector.DurableIntentSHA256 ||
		fields.MutationRequestSHA256 != selector.MutationRequestSHA256 ||
		fields.WitnessPolicyRevision != selector.WitnessPolicyRevision ||
		fields.RecordSHA256 != recordSHA || fields.OutcomeSHA256 == "" {
		t.Fatalf("shared fixture binding drifted: %+v selector=%+v", fields, selector)
	}
}

func TestConsumptionStoreLoadsExactJoinAndCommitsTerminalV2(t *testing.T) {
	selector, stored := finalityanchorwitnessfixture.StoredConsumptionV2(t, "pg-consume")
	fields, _ := stored.FieldsV2()
	engine, err := finalityanchorwitnessdispatchfencev2.NewArmEngineV2(permitArmStoreV2{
		currentWitnessPolicySHA256: fields.WitnessEndpointPolicySHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := finalityanchorwitnessdispatchfencev2.NewFenceSpecV2(selector)
	if err != nil {
		t.Fatal(err)
	}
	armResult := engine.Arm(context.Background(), spec)
	armed, err := armResult.ArmedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	armedRaw, _ := armed.CanonicalCopyV2()
	candidate, err := finalityanchorwitnessdispatchfencev2.NewConsumedFenceV2(armed, stored)
	if err != nil {
		t.Fatal(err)
	}
	consumedRaw, _ := candidate.CanonicalCopyV2()

	tx := &flowTransactionV2{}
	tx.queryHook = func(sql string, _ []any) (pgx.Rows, error) {
		switch sql {
		case loadExactStoredConsumptionSQLV2:
			return &flowRowsV2{values: storedConsumptionValuesV2(t, stored), count: 1}, nil
		case loadFenceForConsumptionSQLV2:
			return &flowRowsV2{values: []any{finalityanchorwitnessdispatchfencev2.FencePhaseArmedV2, armedRaw, []byte(nil)}, count: 1}, nil
		case consumeArmedFenceSQLV2:
			return &flowRowsV2{values: []any{consumedRaw}, count: 1}, nil
		default:
			t.Fatalf("unexpected SQL %s", sql)
			return nil, nil
		}
	}
	resolver, err := finalityanchorwitnessdispatchfencev2.NewConsumptionResolverV2(&consumptionStoreV2{
		starter:     &flowStarterV2{transactions: []*flowTransactionV2{tx}},
		principalID: selector.PrincipalID, mode: ModeFencedDispatcherV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := resolver.ResolveConsumption(ctx, stored)
	status, err := result.StatusV2()
	if err != nil || status != finalityanchorwitnessdispatchfencev2.ConsumptionKnownNewV2 || tx.commitCalls != 1 || tx.rollbackCalls != 0 {
		t.Fatalf("status=%s err=%v commit=%d rollback=%d", status, err, tx.commitCalls, tx.rollbackCalls)
	}
}

func TestConsumptionStoreRollsBackExistingExactWithoutLosingResultV2(t *testing.T) {
	selector, stored := finalityanchorwitnessfixture.StoredConsumptionV2(t, "pg-existing")
	fields, _ := stored.FieldsV2()
	engine, err := finalityanchorwitnessdispatchfencev2.NewArmEngineV2(permitArmStoreV2{
		currentWitnessPolicySHA256: fields.WitnessEndpointPolicySHA256,
	})
	if err != nil {
		t.Fatal(err)
	}
	spec, err := finalityanchorwitnessdispatchfencev2.NewFenceSpecV2(selector)
	if err != nil {
		t.Fatal(err)
	}
	armed, err := engine.Arm(context.Background(), spec).ArmedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	armedRaw, _ := armed.CanonicalCopyV2()
	consumed, err := finalityanchorwitnessdispatchfencev2.NewConsumedFenceV2(armed, stored)
	if err != nil {
		t.Fatal(err)
	}
	consumedRaw, _ := consumed.CanonicalCopyV2()

	tx := &flowTransactionV2{rollbackErrors: []error{errors.New("rollback acknowledgement lost"), pgx.ErrTxClosed}}
	tx.queryHook = func(sql string, _ []any) (pgx.Rows, error) {
		switch sql {
		case loadExactStoredConsumptionSQLV2:
			return &flowRowsV2{values: storedConsumptionValuesV2(t, stored), count: 1}, nil
		case loadFenceForConsumptionSQLV2:
			return &flowRowsV2{values: []any{finalityanchorwitnessdispatchfencev2.FencePhaseConsumedV2, armedRaw, consumedRaw}, count: 1}, nil
		default:
			t.Fatalf("unexpected SQL %s", sql)
			return nil, nil
		}
	}
	resolver, err := finalityanchorwitnessdispatchfencev2.NewConsumptionResolverV2(&consumptionStoreV2{
		starter:     &flowStarterV2{transactions: []*flowTransactionV2{tx}},
		principalID: selector.PrincipalID, mode: ModeFencedDispatcherV2,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result := resolver.ResolveConsumption(ctx, stored)
	status, err := result.StatusV2()
	if err != nil || status != finalityanchorwitnessdispatchfencev2.ConsumptionExistingExactV2 ||
		tx.commitCalls != 0 || tx.rollbackCalls != 2 {
		t.Fatalf("status=%s err=%v commit=%d rollback=%d", status, err, tx.commitCalls, tx.rollbackCalls)
	}
	resultFence, err := result.ConsumedFenceV2()
	if err != nil {
		t.Fatal(err)
	}
	resultSHA, resultErr := resultFence.SHA256V2()
	wantSHA, wantErr := consumed.SHA256V2()
	if resultErr != nil || wantErr != nil || resultSHA != wantSHA {
		t.Fatalf("result=%s want=%s resultErr=%v wantErr=%v", resultSHA, wantSHA, resultErr, wantErr)
	}
}

func storedConsumptionValuesV2(t *testing.T, stored finalityanchorwitnessadmissionv2.StoredConsumptionV2) []any {
	t.Helper()
	f, err := stored.FieldsV2()
	if err != nil {
		t.Fatal(err)
	}
	record, _ := stored.RecordV2()
	before, _ := stored.BeforeStateV2()
	after, _ := stored.AfterStateV2()
	f.RecordRaw, _ = record.CanonicalCopyV2()
	f.BeforeStateRaw, _ = before.CanonicalCopyV2()
	f.AfterStateRaw, _ = after.CanonicalCopyV2()
	f.OutboxPayloadRaw, _ = stored.OutboxPayloadCopyV2()
	return []any{f.Schema, f.IntentID, f.DurableIntentSHA256, f.IntentSHA256, f.EffectID,
		f.PrincipalID, f.StateNamespace, f.Operation, f.IdempotencyKey, f.MutationRequestSHA256,
		f.WitnessEndpointPolicySHA256, int64(f.WitnessPolicyRevision), f.RecordRaw, f.RecordSHA256,
		f.BeforeStateRaw, f.BeforeStateSHA256, f.AfterStateRaw, f.AfterStateSHA256, f.OutboxID,
		f.OutboxIntentID, f.OutboxEffectID, f.OutboxRecordSHA256, int64(f.OutboxPolicyRevision),
		f.OutboxBeforeStateSHA256, f.OutboxAfterStateSHA256, f.OutboxPayloadRaw, f.OutboxPayloadSHA256,
		f.VerifiedAt, f.ValidThrough, f.AdmittedAt, f.OutcomeSHA256}
}
