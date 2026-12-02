package finalityanchorwitnessconsumptionassemblyv2

import (
	context "context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	exactPaidWholeTransactionRetryCandidateA31V1  = "A31_TEST_ONLY_FRESH_SERIALIZABLE_ATTEMPT_DISCARD_V1"
	exactPaidWholeTransactionMaximumAttemptsA31V1 = 3
	exactPaidWholeTransactionRollbackTimeoutA31V1 = 2 * time.Second
	exactPaidWholeTransactionMaximumJitterA31V1   = 8 * time.Millisecond
)

var (
	errExactPaidWholeTransactionInvariantA31V1      = errors.New("exact-paid A31 whole-transaction invariant")
	errExactPaidWholeTransactionUnavailableA31V1    = errors.New("exact-paid A31 whole-transaction unavailable")
	errExactPaidWholeTransactionCommitUnknownA31V1  = errors.New("exact-paid A31 whole-transaction commit unknown")
	errExactPaidWholeTransactionRetryExhaustedA31V1 = errors.New("exact-paid A31 whole-transaction retry exhausted")
)

// exactPaidWholeTransactionArtifactCandidateA31V1 is deliberately semantic.
// It carries only the attempt generation needed to prove that an aborted
// snapshot, owner clock, identity bundle, and A30 plan never cross attempts.
// It is not a business-row ABI or a caller-populated write payload.
type exactPaidWholeTransactionArtifactCandidateA31V1 struct {
	Attempt       uint32
	Kind          string
	ReceiptSHA256 string
}

type exactPaidWholeTransactionInvocationCandidateA31V1 [32]byte

type exactPaidWholeTransactionResultCandidateA31V1 struct {
	Invocation  exactPaidWholeTransactionInvocationCandidateA31V1
	Attempts    uint32
	PreRead     exactPaidWholeTransactionArtifactCandidateA31V1
	LockedA2A25 exactPaidWholeTransactionArtifactCandidateA31V1
	OwnerClock  exactPaidWholeTransactionArtifactCandidateA31V1
	Identities  exactPaidWholeTransactionArtifactCandidateA31V1
	PlanA30     exactPaidWholeTransactionArtifactCandidateA31V1
	JoinA32     exactPaidWholeTransactionArtifactCandidateA31V1
	unknownSeal string
}

type exactPaidWholeTransactionStarterCandidateA31V1 interface {
	InvocationTokenA31V1() exactPaidWholeTransactionInvocationCandidateA31V1
	CandidatePreReadA2A19V1(context.Context, uint32) (exactPaidWholeTransactionArtifactCandidateA31V1, error)
	BeginPinnedCurrentPrimarySerializableV1(context.Context, exactPaidWholeTransactionArtifactCandidateA31V1) (exactPaidWholeTransactionTxCandidateA31V1, error)
}

type exactPaidWholeTransactionTxCandidateA31V1 interface {
	LockAndRereadA2A25V1(context.Context, exactPaidWholeTransactionArtifactCandidateA31V1) (exactPaidWholeTransactionArtifactCandidateA31V1, error)
	TakeOwnerClockA26V1(context.Context, exactPaidWholeTransactionArtifactCandidateA31V1) (exactPaidWholeTransactionArtifactCandidateA31V1, error)
	GenerateOwnerIdentitiesA28V1(context.Context, exactPaidWholeTransactionArtifactCandidateA31V1) (exactPaidWholeTransactionArtifactCandidateA31V1, error)
	MaterializeFrozenPlanA30V1(context.Context, exactPaidWholeTransactionArtifactCandidateA31V1) (exactPaidWholeTransactionArtifactCandidateA31V1, error)
	JoinAuthoritativeConsumptionA32V1(context.Context, exactPaidWholeTransactionArtifactCandidateA31V1) (exactPaidWholeTransactionArtifactCandidateA31V1, error)
	ForceDeferredConstraintsV1(context.Context, exactPaidWholeTransactionArtifactCandidateA31V1) error
	CommitV1(context.Context) error
	RollbackV1(context.Context) error
}

// runExactPaidWholeTransactionRetryCandidateA31V1 owns only the retry boundary.
// Every retry starts at the candidate pre-read, opens a new pinned-primary
// SERIALIZABLE transaction, and reacquires A2-A32. Only an error tree composed
// entirely of PostgreSQL 40001/40P01 leaves authorizes retry. This candidate
// has no business writer, SQL source, production route, or commit resolver.
func runExactPaidWholeTransactionRetryCandidateA31V1(
	ctx context.Context,
	starter exactPaidWholeTransactionStarterCandidateA31V1,
) (exactPaidWholeTransactionResultCandidateA31V1, error) {
	if ctx == nil || starter == nil {
		return exactPaidWholeTransactionResultCandidateA31V1{}, errExactPaidWholeTransactionInvariantA31V1
	}
	invocation := starter.InvocationTokenA31V1()
	if invocation == (exactPaidWholeTransactionInvocationCandidateA31V1{}) {
		return exactPaidWholeTransactionResultCandidateA31V1{}, errExactPaidWholeTransactionInvariantA31V1
	}
	for attempt := uint32(1); attempt <= exactPaidWholeTransactionMaximumAttemptsA31V1; attempt++ {
		if err := ctx.Err(); err != nil {
			return exactPaidWholeTransactionResultCandidateA31V1{}, err
		}
		preRead, err := starter.CandidatePreReadA2A19V1(ctx, attempt)
		if err != nil {
			return exactPaidWholeTransactionResultCandidateA31V1{}, exactPaidWholeTransactionClassifyPreCommitA31V1(err)
		}
		if !exactPaidWholeTransactionArtifactExactA31V1(preRead, attempt, "candidate-pre-read-a2-a19") {
			return exactPaidWholeTransactionResultCandidateA31V1{}, errExactPaidWholeTransactionInvariantA31V1
		}
		tx, err := starter.BeginPinnedCurrentPrimarySerializableV1(ctx, preRead)
		if err != nil || tx == nil {
			return exactPaidWholeTransactionResultCandidateA31V1{}, errExactPaidWholeTransactionUnavailableA31V1
		}
		result := exactPaidWholeTransactionResultCandidateA31V1{Invocation: invocation, Attempts: attempt, PreRead: preRead}
		result.LockedA2A25, err = tx.LockAndRereadA2A25V1(ctx, preRead)
		if err == nil && !exactPaidWholeTransactionArtifactExactA31V1(result.LockedA2A25, attempt, "locked-reread-a2-a25") {
			err = errExactPaidWholeTransactionInvariantA31V1
		}
		if err == nil {
			result.OwnerClock, err = tx.TakeOwnerClockA26V1(ctx, result.LockedA2A25)
			if err == nil && !exactPaidWholeTransactionArtifactExactA31V1(result.OwnerClock, attempt, "owner-clock-a26") {
				err = errExactPaidWholeTransactionInvariantA31V1
			}
		}
		if err == nil {
			result.Identities, err = tx.GenerateOwnerIdentitiesA28V1(ctx, result.OwnerClock)
			if err == nil && !exactPaidWholeTransactionArtifactExactA31V1(result.Identities, attempt, "owner-identities-a28") {
				err = errExactPaidWholeTransactionInvariantA31V1
			}
		}
		if err == nil {
			result.PlanA30, err = tx.MaterializeFrozenPlanA30V1(ctx, result.Identities)
			if err == nil && !exactPaidWholeTransactionArtifactExactA31V1(result.PlanA30, attempt, "frozen-plan-a30") {
				err = errExactPaidWholeTransactionInvariantA31V1
			}
		}
		if err == nil {
			result.JoinA32, err = tx.JoinAuthoritativeConsumptionA32V1(ctx, result.PlanA30)
			if err == nil && !exactPaidWholeTransactionArtifactExactA31V1(result.JoinA32, attempt, "authoritative-consumption-join-a32") {
				err = errExactPaidWholeTransactionInvariantA31V1
			}
		}
		if err == nil {
			err = tx.ForceDeferredConstraintsV1(ctx, result.JoinA32)
		}
		if err != nil {
			rollbackErr := exactPaidWholeTransactionRollbackCandidateA31V1(ctx, tx)
			if rollbackErr != nil {
				return exactPaidWholeTransactionResultCandidateA31V1{}, errExactPaidWholeTransactionCommitUnknownA31V1
			}
			if contextErr := ctx.Err(); contextErr != nil {
				return exactPaidWholeTransactionResultCandidateA31V1{}, contextErr
			}
			if !exactPaidWholeTransactionRetryAbortCandidateA31V1(err) {
				return exactPaidWholeTransactionResultCandidateA31V1{}, exactPaidWholeTransactionClassifyPreCommitA31V1(err)
			}
			if attempt == exactPaidWholeTransactionMaximumAttemptsA31V1 {
				return exactPaidWholeTransactionResultCandidateA31V1{}, errExactPaidWholeTransactionRetryExhaustedA31V1
			}
			if waitErr := exactPaidWholeTransactionRetryWaitCandidateA31V1(ctx, attempt); waitErr != nil {
				return exactPaidWholeTransactionResultCandidateA31V1{}, waitErr
			}
			continue
		}

		commitErr := tx.CommitV1(ctx)
		if commitErr == nil {
			return result, nil
		}
		if !exactPaidWholeTransactionRetryAbortCandidateA31V1(commitErr) {
			sealed, sealErr := exactPaidWholeTransactionSealCommitUnknownCandidateA31V1(result)
			if sealErr != nil {
				return exactPaidWholeTransactionResultCandidateA31V1{}, sealErr
			}
			return sealed, errExactPaidWholeTransactionCommitUnknownA31V1
		}
		if attempt == exactPaidWholeTransactionMaximumAttemptsA31V1 {
			return exactPaidWholeTransactionResultCandidateA31V1{}, errExactPaidWholeTransactionRetryExhaustedA31V1
		}
		if waitErr := exactPaidWholeTransactionRetryWaitCandidateA31V1(ctx, attempt); waitErr != nil {
			return exactPaidWholeTransactionResultCandidateA31V1{}, waitErr
		}
	}
	return exactPaidWholeTransactionResultCandidateA31V1{}, errExactPaidWholeTransactionRetryExhaustedA31V1
}

func exactPaidWholeTransactionArtifactExactA31V1(
	value exactPaidWholeTransactionArtifactCandidateA31V1,
	attempt uint32,
	kind string,
) bool {
	if value.Attempt != attempt || value.Kind != kind {
		return false
	}
	if kind == "authoritative-consumption-join-a32" {
		return validExactPaidDigestV1(value.ReceiptSHA256)
	}
	return value.ReceiptSHA256 == ""
}

func exactPaidWholeTransactionSealCommitUnknownCandidateA31V1(
	value exactPaidWholeTransactionResultCandidateA31V1,
) (exactPaidWholeTransactionResultCandidateA31V1, error) {
	if value.Invocation == (exactPaidWholeTransactionInvocationCandidateA31V1{}) ||
		!exactPaidWholeTransactionArtifactExactA31V1(value.JoinA32, value.Attempts, "authoritative-consumption-join-a32") {
		return exactPaidWholeTransactionResultCandidateA31V1{}, errExactPaidWholeTransactionInvariantA31V1
	}
	material := append([]byte("W2CPAY_EXACT_PAID_A31_COMMIT_UNKNOWN_V1\x00"), value.Invocation[:]...)
	material = append(material, []byte(fmt.Sprintf("\x00%d\x00%s", value.Attempts, value.JoinA32.ReceiptSHA256))...)
	digest := sha256.Sum256(material)
	value.unknownSeal = hex.EncodeToString(digest[:])
	return value, nil
}

func exactPaidWholeTransactionCommitUnknownSnapshotCandidateA31V1(
	value exactPaidWholeTransactionResultCandidateA31V1,
	err error,
) (exactPaidWholeTransactionInvocationCandidateA31V1, uint32, string, error) {
	if !errors.Is(err, errExactPaidWholeTransactionCommitUnknownA31V1) || value.unknownSeal == "" {
		return exactPaidWholeTransactionInvocationCandidateA31V1{}, 0, "", errExactPaidWholeTransactionInvariantA31V1
	}
	sealed, sealErr := exactPaidWholeTransactionSealCommitUnknownCandidateA31V1(
		exactPaidWholeTransactionResultCandidateA31V1{
			Invocation: value.Invocation, Attempts: value.Attempts, JoinA32: value.JoinA32,
		},
	)
	if sealErr != nil || subtle.ConstantTimeCompare([]byte(sealed.unknownSeal), []byte(value.unknownSeal)) != 1 {
		return exactPaidWholeTransactionInvocationCandidateA31V1{}, 0, "", errExactPaidWholeTransactionInvariantA31V1
	}
	return value.Invocation, value.Attempts, value.JoinA32.ReceiptSHA256, nil
}

func exactPaidWholeTransactionRollbackCandidateA31V1(
	ctx context.Context,
	tx exactPaidWholeTransactionTxCandidateA31V1,
) error {
	rollbackContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), exactPaidWholeTransactionRollbackTimeoutA31V1)
	defer cancel()
	return tx.RollbackV1(rollbackContext)
}

func exactPaidWholeTransactionRetryWaitCandidateA31V1(ctx context.Context, attempt uint32) error {
	ceiling := time.Millisecond << (attempt - 1)
	if ceiling > exactPaidWholeTransactionMaximumJitterA31V1 {
		ceiling = exactPaidWholeTransactionMaximumJitterA31V1
	}
	delay := ceiling / 2
	if random, err := cryptorand.Int(cryptorand.Reader, big.NewInt(int64(ceiling)+1)); err == nil {
		delay = time.Duration(random.Int64())
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func exactPaidWholeTransactionRetryAbortCandidateA31V1(err error) bool {
	return exactPaidWholeTransactionRetryAbortTreeCandidateA31V1(err, 0)
}

func exactPaidWholeTransactionRetryAbortTreeCandidateA31V1(err error, depth int) bool {
	if err == nil || depth >= 32 {
		return false
	}
	if multiple, ok := err.(interface{ Unwrap() []error }); ok {
		children := multiple.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !exactPaidWholeTransactionRetryAbortTreeCandidateA31V1(child, depth+1) {
				return false
			}
		}
		return true
	}
	if single, ok := err.(interface{ Unwrap() error }); ok {
		if child := single.Unwrap(); child != nil {
			return exactPaidWholeTransactionRetryAbortTreeCandidateA31V1(child, depth+1)
		}
	}
	var postgresError *pgconn.PgError
	return errors.As(err, &postgresError) && (postgresError.Code == "40001" || postgresError.Code == "40P01")
}

func exactPaidWholeTransactionClassifyPreCommitA31V1(err error) error {
	if errors.Is(err, errExactPaidWholeTransactionInvariantA31V1) {
		return errExactPaidWholeTransactionInvariantA31V1
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) && (strings.HasPrefix(postgresError.Code, "22") ||
		strings.HasPrefix(postgresError.Code, "23") || postgresError.Code == "42501") {
		return errExactPaidWholeTransactionInvariantA31V1
	}
	return errExactPaidWholeTransactionUnavailableA31V1
}

type exactPaidWholeTransactionFakeStarterCandidateA31V1 struct {
	calls        []string
	transactions []*exactPaidWholeTransactionFakeTxCandidateA31V1
	errors       map[uint32]map[string]error
	cancel       context.CancelFunc
	invocation   exactPaidWholeTransactionInvocationCandidateA31V1
	joinSHA256   string
}

func (value *exactPaidWholeTransactionFakeStarterCandidateA31V1) InvocationTokenA31V1() exactPaidWholeTransactionInvocationCandidateA31V1 {
	return value.invocation
}

func (value *exactPaidWholeTransactionFakeStarterCandidateA31V1) CandidatePreReadA2A19V1(
	_ context.Context,
	attempt uint32,
) (exactPaidWholeTransactionArtifactCandidateA31V1, error) {
	value.calls = append(value.calls, fmt.Sprintf("%d:candidate-pre-read-a2-a19", attempt))
	return exactPaidWholeTransactionArtifactCandidateA31V1{Attempt: attempt, Kind: "candidate-pre-read-a2-a19"}, value.errorV1(attempt, "pre-read")
}

func (value *exactPaidWholeTransactionFakeStarterCandidateA31V1) BeginPinnedCurrentPrimarySerializableV1(
	_ context.Context,
	preRead exactPaidWholeTransactionArtifactCandidateA31V1,
) (exactPaidWholeTransactionTxCandidateA31V1, error) {
	attempt := preRead.Attempt
	value.calls = append(value.calls, fmt.Sprintf("%d:begin-pinned-current-primary-serializable", attempt))
	if err := value.errorV1(attempt, "begin"); err != nil {
		return nil, err
	}
	tx := &exactPaidWholeTransactionFakeTxCandidateA31V1{starter: value, attempt: attempt}
	value.transactions = append(value.transactions, tx)
	return tx, nil
}

func (value *exactPaidWholeTransactionFakeStarterCandidateA31V1) errorV1(attempt uint32, step string) error {
	if value.errors == nil || value.errors[attempt] == nil {
		return nil
	}
	return value.errors[attempt][step]
}

type exactPaidWholeTransactionFakeTxCandidateA31V1 struct {
	starter  *exactPaidWholeTransactionFakeStarterCandidateA31V1
	attempt  uint32
	clock    exactPaidWholeTransactionArtifactCandidateA31V1
	identity exactPaidWholeTransactionArtifactCandidateA31V1
	plan     exactPaidWholeTransactionArtifactCandidateA31V1
	join     exactPaidWholeTransactionArtifactCandidateA31V1
}

func (value *exactPaidWholeTransactionFakeTxCandidateA31V1) stepV1(kind, errorKey string) (exactPaidWholeTransactionArtifactCandidateA31V1, error) {
	value.starter.calls = append(value.starter.calls, fmt.Sprintf("%d:%s", value.attempt, kind))
	return exactPaidWholeTransactionArtifactCandidateA31V1{Attempt: value.attempt, Kind: kind}, value.starter.errorV1(value.attempt, errorKey)
}

func (value *exactPaidWholeTransactionFakeTxCandidateA31V1) LockAndRereadA2A25V1(context.Context, exactPaidWholeTransactionArtifactCandidateA31V1) (exactPaidWholeTransactionArtifactCandidateA31V1, error) {
	return value.stepV1("locked-reread-a2-a25", "reread")
}

func (value *exactPaidWholeTransactionFakeTxCandidateA31V1) TakeOwnerClockA26V1(context.Context, exactPaidWholeTransactionArtifactCandidateA31V1) (exactPaidWholeTransactionArtifactCandidateA31V1, error) {
	value.clock, _ = value.stepV1("owner-clock-a26", "clock")
	return value.clock, value.starter.errorV1(value.attempt, "clock")
}

func (value *exactPaidWholeTransactionFakeTxCandidateA31V1) GenerateOwnerIdentitiesA28V1(context.Context, exactPaidWholeTransactionArtifactCandidateA31V1) (exactPaidWholeTransactionArtifactCandidateA31V1, error) {
	value.identity, _ = value.stepV1("owner-identities-a28", "identities")
	return value.identity, value.starter.errorV1(value.attempt, "identities")
}

func (value *exactPaidWholeTransactionFakeTxCandidateA31V1) MaterializeFrozenPlanA30V1(context.Context, exactPaidWholeTransactionArtifactCandidateA31V1) (exactPaidWholeTransactionArtifactCandidateA31V1, error) {
	value.plan, _ = value.stepV1("frozen-plan-a30", "materialize")
	return value.plan, value.starter.errorV1(value.attempt, "materialize")
}

func (value *exactPaidWholeTransactionFakeTxCandidateA31V1) JoinAuthoritativeConsumptionA32V1(context.Context, exactPaidWholeTransactionArtifactCandidateA31V1) (exactPaidWholeTransactionArtifactCandidateA31V1, error) {
	value.join, _ = value.stepV1("authoritative-consumption-join-a32", "join")
	value.join.ReceiptSHA256 = value.starter.joinSHA256
	return value.join, value.starter.errorV1(value.attempt, "join")
}

func (value *exactPaidWholeTransactionFakeTxCandidateA31V1) ForceDeferredConstraintsV1(context.Context, exactPaidWholeTransactionArtifactCandidateA31V1) error {
	value.starter.calls = append(value.starter.calls, fmt.Sprintf("%d:force-deferred-constraints", value.attempt))
	return value.starter.errorV1(value.attempt, "constraints")
}

func (value *exactPaidWholeTransactionFakeTxCandidateA31V1) CommitV1(context.Context) error {
	value.starter.calls = append(value.starter.calls, fmt.Sprintf("%d:commit", value.attempt))
	return value.starter.errorV1(value.attempt, "commit")
}

func (value *exactPaidWholeTransactionFakeTxCandidateA31V1) RollbackV1(ctx context.Context) error {
	value.starter.calls = append(value.starter.calls, fmt.Sprintf("%d:rollback", value.attempt))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if value.starter.cancel != nil {
		value.starter.cancel()
	}
	return value.starter.errorV1(value.attempt, "rollback")
}

func exactPaidWholeTransactionFakeStarterA31V1() *exactPaidWholeTransactionFakeStarterCandidateA31V1 {
	var invocation exactPaidWholeTransactionInvocationCandidateA31V1
	invocation[len(invocation)-1] = 1
	return &exactPaidWholeTransactionFakeStarterCandidateA31V1{
		errors: map[uint32]map[string]error{}, invocation: invocation, joinSHA256: strings.Repeat("a", 64),
	}
}

func TestExactPaidWholeTransactionRetryCandidateA31FreshAndDiscardV1(t *testing.T) {
	fresh := exactPaidWholeTransactionFakeStarterA31V1()
	result, err := runExactPaidWholeTransactionRetryCandidateA31V1(context.Background(), fresh)
	if err != nil || result.Attempts != 1 || result.PlanA30.Attempt != 1 || result.JoinA32.Attempt != 1 {
		t.Fatalf("fresh result=%+v err=%v", result, err)
	}
	wantFresh := "1:candidate-pre-read-a2-a19,1:begin-pinned-current-primary-serializable,1:locked-reread-a2-a25,1:owner-clock-a26,1:owner-identities-a28,1:frozen-plan-a30,1:authoritative-consumption-join-a32,1:force-deferred-constraints,1:commit"
	if got := strings.Join(fresh.calls, ","); got != wantFresh {
		t.Fatalf("fresh order=%s", got)
	}

	for _, code := range []string{"40001", "40P01"} {
		t.Run(code, func(t *testing.T) {
			candidate := exactPaidWholeTransactionFakeStarterA31V1()
			candidate.errors[1] = map[string]error{"constraints": &pgconn.PgError{Code: code}}
			result, err := runExactPaidWholeTransactionRetryCandidateA31V1(context.Background(), candidate)
			if err != nil || result.Attempts != 2 || result.OwnerClock.Attempt != 2 || result.Identities.Attempt != 2 || result.PlanA30.Attempt != 2 || result.JoinA32.Attempt != 2 {
				t.Fatalf("retry result=%+v err=%v", result, err)
			}
			if len(candidate.transactions) != 2 || candidate.transactions[0].clock.Attempt != 1 || candidate.transactions[1].clock.Attempt != 2 ||
				candidate.transactions[0].identity.Attempt != 1 || candidate.transactions[1].identity.Attempt != 2 ||
				candidate.transactions[0].plan.Attempt != 1 || candidate.transactions[1].plan.Attempt != 2 ||
				candidate.transactions[0].join.Attempt != 1 || candidate.transactions[1].join.Attempt != 2 {
				t.Fatal("aborted A26/A28/A30/A32 artifacts crossed into the fresh attempt")
			}
			joined := strings.Join(candidate.calls, ",")
			if strings.Count(joined, "candidate-pre-read-a2-a19") != 2 || strings.Count(joined, "begin-pinned-current-primary-serializable") != 2 ||
				strings.Count(joined, "rollback") != 1 || strings.Count(joined, "commit") != 1 {
				t.Fatalf("whole-attempt retry boundary drifted: %s", joined)
			}
		})
	}
}

func TestExactPaidWholeTransactionRetryCandidateA31CommitClassificationV1(t *testing.T) {
	retry := exactPaidWholeTransactionFakeStarterA31V1()
	retry.errors[1] = map[string]error{"commit": &pgconn.PgError{Code: "40001"}}
	result, err := runExactPaidWholeTransactionRetryCandidateA31V1(context.Background(), retry)
	if err != nil || result.Attempts != 2 || strings.Count(strings.Join(retry.calls, ","), "commit") != 2 || strings.Contains(strings.Join(retry.calls, ","), "rollback") {
		t.Fatalf("definite-abort commit was not retried as a fresh transaction: result=%+v calls=%v err=%v", result, retry.calls, err)
	}

	for name, commitErr := range map[string]error{
		"transport":  io.EOF,
		"mixed-tree": errors.Join(&pgconn.PgError{Code: "40001"}, io.EOF),
		"constraint": &pgconn.PgError{Code: "23514"},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := exactPaidWholeTransactionFakeStarterA31V1()
			candidate.errors[1] = map[string]error{"commit": commitErr}
			unknown, err := runExactPaidWholeTransactionRetryCandidateA31V1(context.Background(), candidate)
			if !errors.Is(err, errExactPaidWholeTransactionCommitUnknownA31V1) || len(candidate.transactions) != 1 || strings.Contains(strings.Join(candidate.calls, ","), "rollback") {
				t.Fatalf("ambiguous commit retried or rolled back: calls=%v err=%v", candidate.calls, err)
			}
			invocation, attempt, receiptSHA, snapshotErr := exactPaidWholeTransactionCommitUnknownSnapshotCandidateA31V1(unknown, err)
			if snapshotErr != nil || invocation != candidate.invocation || attempt != 1 || receiptSHA != candidate.joinSHA256 {
				t.Fatalf("commit UNKNOWN lost same-attempt A32 binding: invocation=%x attempt=%d sha=%s err=%v",
					invocation, attempt, receiptSHA, snapshotErr)
			}
			spliced := unknown
			spliced.JoinA32.Attempt++
			if _, _, _, spliceErr := exactPaidWholeTransactionCommitUnknownSnapshotCandidateA31V1(spliced, err); spliceErr == nil {
				t.Fatal("commit UNKNOWN seal accepted a cross-attempt A32 splice")
			}
		})
	}
}

func TestExactPaidWholeTransactionRetryCandidateA31FailuresExhaustionAndCancellationV1(t *testing.T) {
	for name, failure := range map[string]error{
		"constraint":    &pgconn.PgError{Code: "23514"},
		"authorization": &pgconn.PgError{Code: "42501"},
		"transport":     io.EOF,
		"mixed-tree":    errors.Join(&pgconn.PgError{Code: "40P01"}, io.EOF),
	} {
		t.Run(name, func(t *testing.T) {
			candidate := exactPaidWholeTransactionFakeStarterA31V1()
			candidate.errors[1] = map[string]error{"reread": failure}
			_, err := runExactPaidWholeTransactionRetryCandidateA31V1(context.Background(), candidate)
			if err == nil || len(candidate.transactions) != 1 || strings.Count(strings.Join(candidate.calls, ","), "rollback") != 1 {
				t.Fatalf("nonretryable failure escaped or retried: calls=%v err=%v", candidate.calls, err)
			}
		})
	}

	exhausted := exactPaidWholeTransactionFakeStarterA31V1()
	for attempt := uint32(1); attempt <= exactPaidWholeTransactionMaximumAttemptsA31V1; attempt++ {
		exhausted.errors[attempt] = map[string]error{"reread": &pgconn.PgError{Code: "40001"}}
	}
	_, err := runExactPaidWholeTransactionRetryCandidateA31V1(context.Background(), exhausted)
	if !errors.Is(err, errExactPaidWholeTransactionRetryExhaustedA31V1) || len(exhausted.transactions) != exactPaidWholeTransactionMaximumAttemptsA31V1 {
		t.Fatalf("retry exhaustion drifted: attempts=%d err=%v", len(exhausted.transactions), err)
	}

	rollbackUnknown := exactPaidWholeTransactionFakeStarterA31V1()
	rollbackUnknown.errors[1] = map[string]error{
		"reread": &pgconn.PgError{Code: "40001"}, "rollback": io.EOF,
	}
	_, err = runExactPaidWholeTransactionRetryCandidateA31V1(context.Background(), rollbackUnknown)
	if !errors.Is(err, errExactPaidWholeTransactionCommitUnknownA31V1) || len(rollbackUnknown.transactions) != 1 {
		t.Fatalf("rollback ambiguity retried: calls=%v err=%v", rollbackUnknown.calls, err)
	}

	canceledContext, cancel := context.WithCancel(context.Background())
	canceled := exactPaidWholeTransactionFakeStarterA31V1()
	canceled.cancel = cancel
	canceled.errors[1] = map[string]error{"reread": &pgconn.PgError{Code: "40001"}}
	_, err = runExactPaidWholeTransactionRetryCandidateA31V1(canceledContext, canceled)
	if !errors.Is(err, context.Canceled) || len(canceled.transactions) != 1 {
		t.Fatalf("backoff cancellation ignored: calls=%v err=%v", canceled.calls, err)
	}
}

type exactPaidWholeTransactionPGStarterCandidateA31V1 struct {
	connection *pgx.Conn
	code       string
	backends   []int32
	xids       []int64
	clocks     []time.Time
	identities []string
	plans      []uint32
	joins      []uint32
	invocation exactPaidWholeTransactionInvocationCandidateA31V1
	joinSHA256 string
}

func (value *exactPaidWholeTransactionPGStarterCandidateA31V1) InvocationTokenA31V1() exactPaidWholeTransactionInvocationCandidateA31V1 {
	return value.invocation
}

func (value *exactPaidWholeTransactionPGStarterCandidateA31V1) CandidatePreReadA2A19V1(
	ctx context.Context,
	attempt uint32,
) (exactPaidWholeTransactionArtifactCandidateA31V1, error) {
	var backend int32
	var primary bool
	if err := value.connection.QueryRow(ctx, `SELECT pg_catalog.pg_backend_pid(), NOT pg_catalog.pg_is_in_recovery()`).Scan(&backend, &primary); err != nil || !primary {
		if err == nil {
			err = errExactPaidWholeTransactionInvariantA31V1
		}
		return exactPaidWholeTransactionArtifactCandidateA31V1{}, err
	}
	value.backends = append(value.backends, backend)
	return exactPaidWholeTransactionArtifactCandidateA31V1{Attempt: attempt, Kind: "candidate-pre-read-a2-a19"}, nil
}

func (value *exactPaidWholeTransactionPGStarterCandidateA31V1) BeginPinnedCurrentPrimarySerializableV1(
	ctx context.Context,
	preRead exactPaidWholeTransactionArtifactCandidateA31V1,
) (exactPaidWholeTransactionTxCandidateA31V1, error) {
	tx, err := value.connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable, AccessMode: pgx.ReadWrite})
	if err != nil {
		return nil, err
	}
	return &exactPaidWholeTransactionPGTxCandidateA31V1{starter: value, tx: tx, attempt: preRead.Attempt}, nil
}

type exactPaidWholeTransactionPGTxCandidateA31V1 struct {
	starter *exactPaidWholeTransactionPGStarterCandidateA31V1
	tx      pgx.Tx
	attempt uint32
}

func (value *exactPaidWholeTransactionPGTxCandidateA31V1) LockAndRereadA2A25V1(
	ctx context.Context,
	_ exactPaidWholeTransactionArtifactCandidateA31V1,
) (exactPaidWholeTransactionArtifactCandidateA31V1, error) {
	var isolation string
	var xid int64
	if err := value.tx.QueryRow(ctx, `SELECT pg_catalog.current_setting('transaction_isolation'), pg_catalog.txid_current()::bigint`).Scan(&isolation, &xid); err != nil || isolation != "serializable" {
		if err == nil {
			err = errExactPaidWholeTransactionInvariantA31V1
		}
		return exactPaidWholeTransactionArtifactCandidateA31V1{}, err
	}
	value.starter.xids = append(value.starter.xids, xid)
	return exactPaidWholeTransactionArtifactCandidateA31V1{Attempt: value.attempt, Kind: "locked-reread-a2-a25"}, nil
}

func (value *exactPaidWholeTransactionPGTxCandidateA31V1) TakeOwnerClockA26V1(
	ctx context.Context,
	_ exactPaidWholeTransactionArtifactCandidateA31V1,
) (exactPaidWholeTransactionArtifactCandidateA31V1, error) {
	var clock time.Time
	if err := value.tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&clock); err != nil {
		return exactPaidWholeTransactionArtifactCandidateA31V1{}, err
	}
	value.starter.clocks = append(value.starter.clocks, clock.UTC().Truncate(time.Microsecond))
	return exactPaidWholeTransactionArtifactCandidateA31V1{Attempt: value.attempt, Kind: "owner-clock-a26"}, nil
}

func (value *exactPaidWholeTransactionPGTxCandidateA31V1) GenerateOwnerIdentitiesA28V1(
	ctx context.Context,
	_ exactPaidWholeTransactionArtifactCandidateA31V1,
) (exactPaidWholeTransactionArtifactCandidateA31V1, error) {
	var identity string
	if err := value.tx.QueryRow(ctx, `SELECT pg_catalog.gen_random_uuid()::text`).Scan(&identity); err != nil {
		return exactPaidWholeTransactionArtifactCandidateA31V1{}, err
	}
	value.starter.identities = append(value.starter.identities, identity)
	return exactPaidWholeTransactionArtifactCandidateA31V1{Attempt: value.attempt, Kind: "owner-identities-a28"}, nil
}

func (value *exactPaidWholeTransactionPGTxCandidateA31V1) MaterializeFrozenPlanA30V1(
	_ context.Context,
	_ exactPaidWholeTransactionArtifactCandidateA31V1,
) (exactPaidWholeTransactionArtifactCandidateA31V1, error) {
	value.starter.plans = append(value.starter.plans, value.attempt)
	return exactPaidWholeTransactionArtifactCandidateA31V1{Attempt: value.attempt, Kind: "frozen-plan-a30"}, nil
}

func (value *exactPaidWholeTransactionPGTxCandidateA31V1) JoinAuthoritativeConsumptionA32V1(
	_ context.Context,
	_ exactPaidWholeTransactionArtifactCandidateA31V1,
) (exactPaidWholeTransactionArtifactCandidateA31V1, error) {
	value.starter.joins = append(value.starter.joins, value.attempt)
	return exactPaidWholeTransactionArtifactCandidateA31V1{
		Attempt: value.attempt, Kind: "authoritative-consumption-join-a32", ReceiptSHA256: value.starter.joinSHA256,
	}, nil
}

func (value *exactPaidWholeTransactionPGTxCandidateA31V1) ForceDeferredConstraintsV1(
	ctx context.Context,
	_ exactPaidWholeTransactionArtifactCandidateA31V1,
) error {
	if value.attempt == 1 {
		var statement string
		switch value.starter.code {
		case "40001":
			statement = `DO LANGUAGE plpgsql $$ BEGIN RAISE EXCEPTION USING ERRCODE = '40001'; END $$`
		case "40P01":
			statement = `DO LANGUAGE plpgsql $$ BEGIN RAISE EXCEPTION USING ERRCODE = '40P01'; END $$`
		default:
			return errExactPaidWholeTransactionInvariantA31V1
		}
		_, err := value.tx.Exec(ctx, statement)
		return err
	}
	_, err := value.tx.Exec(ctx, `SET CONSTRAINTS ALL IMMEDIATE`)
	return err
}

func (value *exactPaidWholeTransactionPGTxCandidateA31V1) CommitV1(ctx context.Context) error {
	return value.tx.Commit(ctx)
}

func (value *exactPaidWholeTransactionPGTxCandidateA31V1) RollbackV1(ctx context.Context) error {
	return value.tx.Rollback(ctx)
}

func TestExactPaidWholeTransactionRetryCandidateA31PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_OWNER_IDENTITY_GENERATOR_A28_RUNTIME_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 exact-paid A31 runtime DSN is not set")
	}
	for _, code := range []string{"40001", "40P01"} {
		t.Run(code, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			connection, err := pgx.Connect(ctx, dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer connection.Close(context.Background())
			var invocation exactPaidWholeTransactionInvocationCandidateA31V1
			invocation[len(invocation)-1] = byte(len(code))
			starter := &exactPaidWholeTransactionPGStarterCandidateA31V1{
				connection: connection, code: code, invocation: invocation, joinSHA256: strings.Repeat("a", 64),
			}
			result, err := runExactPaidWholeTransactionRetryCandidateA31V1(ctx, starter)
			if err != nil || result.Attempts != 2 || len(starter.backends) != 2 || starter.backends[0] != starter.backends[1] ||
				len(starter.xids) != 2 || starter.xids[0] == starter.xids[1] || len(starter.clocks) != 2 ||
				len(starter.identities) != 2 || starter.identities[0] == starter.identities[1] ||
				len(starter.plans) != 2 || starter.plans[0] != 1 || starter.plans[1] != 2 ||
				len(starter.joins) != 2 || starter.joins[0] != 1 || starter.joins[1] != 2 {
				t.Fatalf("real PG whole-attempt retry drifted: result=%+v backends=%v txids=%v clocks=%v identities=%v plans=%v joins=%v err=%v",
					result, starter.backends, starter.xids, starter.clocks, starter.identities, starter.plans, starter.joins, err)
			}
		})
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_WHOLE_TRANSACTION_RETRY_A31_PG16_OK|1")
}

func TestExactPaidWholeTransactionRetryCandidateA31ShapeAndNonactivationV1(t *testing.T) {
	if exactPaidWholeTransactionRetryCandidateA31V1 != "A31_TEST_ONLY_FRESH_SERIALIZABLE_ATTEMPT_DISCARD_V1" {
		t.Fatal("candidate A31 identity drifted")
	}
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_whole_transaction_retry_candidate_a31_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "runExactPaidWholeTransactionRetryCandidateA31V1")
	positions := make([]int, 0, 8)
	for _, required := range []string{
		"CandidatePreReadA2A19V1", "BeginPinnedCurrentPrimarySerializableV1", "LockAndRereadA2A25V1",
		"TakeOwnerClockA26V1", "GenerateOwnerIdentitiesA28V1", "MaterializeFrozenPlanA30V1",
		"JoinAuthoritativeConsumptionA32V1", "ForceDeferredConstraintsV1",
	} {
		position := strings.Index(source, required)
		if position < 0 {
			t.Fatalf("candidate A31 lost whole-attempt step %q", required)
		}
		positions = append(positions, position)
	}
	for index := 1; index < len(positions); index++ {
		if positions[index-1] >= positions[index] {
			t.Fatal("candidate A31 whole-attempt order drifted")
		}
	}
	for _, forbidden := range []string{"go func(", "CompleteAndApply", "apply_or_resolve_v28_exact_paid_v1", "INSERT ", "UPDATE ", "DELETE "} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A31 acquired writer, facade, or production authority %q", forbidden)
		}
	}
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(candidatePath string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry.IsDir() || strings.HasSuffix(candidatePath, "_test.go") ||
				(!strings.HasSuffix(candidatePath, ".go") && !strings.HasSuffix(candidatePath, ".sql")) {
				return walkErr
			}
			raw, readErr := os.ReadFile(candidatePath)
			if readErr != nil {
				return readErr
			}
			if strings.Contains(string(raw), exactPaidWholeTransactionRetryCandidateA31V1) ||
				strings.Contains(string(raw), "runExactPaidWholeTransactionRetryCandidateA31V1") {
				t.Fatalf("test-only A31 acquired a production consumer: %s", candidatePath)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
