package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

type exactPaidWholeTransactionStarterFakeV1 struct {
	preReads, begins, rollbacks int
}

func (*exactPaidWholeTransactionStarterFakeV1) InvocationTokenProductionA31V1() exactPaidWholeTransactionInvocationProductionA31V1 {
	var token exactPaidWholeTransactionInvocationProductionA31V1
	token[0] = 1
	return token
}

func (value *exactPaidWholeTransactionStarterFakeV1) PreReadA2A19V1(_ context.Context, attempt uint32) (exactPaidWholeTransactionArtifactProductionA31V1, error) {
	value.preReads++
	return exactPaidWholeTransactionArtifactProductionA31V1{Attempt: attempt, Kind: "candidate-pre-read-a2-a19"}, nil
}

func (value *exactPaidWholeTransactionStarterFakeV1) BeginPinnedCurrentPrimarySerializableV1(_ context.Context, preRead exactPaidWholeTransactionArtifactProductionA31V1) (exactPaidWholeTransactionTxProductionA31V1, error) {
	value.begins++
	return &exactPaidWholeTransactionTxFakeV1{attempt: preRead.Attempt, owner: value}, nil
}

type exactPaidWholeTransactionTxFakeV1 struct {
	attempt uint32
	owner   *exactPaidWholeTransactionStarterFakeV1
}

func (value *exactPaidWholeTransactionTxFakeV1) artifact(kind string) exactPaidWholeTransactionArtifactProductionA31V1 {
	return exactPaidWholeTransactionArtifactProductionA31V1{Attempt: value.attempt, Kind: kind}
}

func (value *exactPaidWholeTransactionTxFakeV1) LockAndRereadA2A25V1(context.Context, exactPaidWholeTransactionArtifactProductionA31V1) (exactPaidWholeTransactionArtifactProductionA31V1, error) {
	if value.attempt == 1 {
		return exactPaidWholeTransactionArtifactProductionA31V1{}, &pgconn.PgError{Code: "40001"}
	}
	return value.artifact("locked-reread-a2-a25"), nil
}
func (value *exactPaidWholeTransactionTxFakeV1) TakeOwnerClockA26V1(context.Context, exactPaidWholeTransactionArtifactProductionA31V1) (exactPaidWholeTransactionArtifactProductionA31V1, error) {
	return value.artifact("owner-clock-a26"), nil
}
func (value *exactPaidWholeTransactionTxFakeV1) GenerateOwnerIdentitiesA28V1(context.Context, exactPaidWholeTransactionArtifactProductionA31V1) (exactPaidWholeTransactionArtifactProductionA31V1, error) {
	return value.artifact("owner-identities-a28"), nil
}
func (value *exactPaidWholeTransactionTxFakeV1) MaterializeFrozenPlanA30V1(context.Context, exactPaidWholeTransactionArtifactProductionA31V1) (exactPaidWholeTransactionArtifactProductionA31V1, error) {
	return value.artifact("frozen-plan-a30"), nil
}
func (value *exactPaidWholeTransactionTxFakeV1) JoinAuthoritativeConsumptionA32V1(context.Context, exactPaidWholeTransactionArtifactProductionA31V1) (exactPaidWholeTransactionArtifactProductionA31V1, error) {
	result := value.artifact("authoritative-consumption-join-a32")
	result.ReceiptSHA256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	return result, nil
}
func (*exactPaidWholeTransactionTxFakeV1) ForceDeferredConstraintsV1(context.Context, exactPaidWholeTransactionArtifactProductionA31V1) error {
	return nil
}
func (*exactPaidWholeTransactionTxFakeV1) CommitV1(context.Context) error { return nil }
func (value *exactPaidWholeTransactionTxFakeV1) RollbackV1(context.Context) error {
	value.owner.rollbacks++
	return nil
}

func TestExactPaidWholeTransactionRetryRestartsEntireSerializableAttemptV1(t *testing.T) {
	starter := new(exactPaidWholeTransactionStarterFakeV1)
	result, err := runExactPaidWholeTransactionRetryProductionA31V1(context.Background(), starter)
	if err != nil {
		t.Fatal(err)
	}
	if result.Attempts != 2 || result.PreRead.Attempt != 2 || result.JoinA32.Attempt != 2 ||
		starter.preReads != 2 || starter.begins != 2 || starter.rollbacks != 1 {
		t.Fatalf("whole transaction was not restarted cleanly: result=%+v starter=%+v", result, starter)
	}
	if exactPaidWholeTransactionRetryAbortProductionA31V1(&pgconn.PgError{Code: "23505"}) ||
		!exactPaidWholeTransactionRetryAbortProductionA31V1(&pgconn.PgError{Code: "40P01"}) {
		t.Fatal("whole transaction retry SQLSTATE classification drifted")
	}
}
