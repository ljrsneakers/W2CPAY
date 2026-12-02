package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	exactPaidWholeTransactionMaximumAttemptsProductionA31V1 = 3
	exactPaidWholeTransactionRollbackTimeoutProductionA31V1 = 2 * time.Second
	exactPaidWholeTransactionMaximumJitterProductionA31V1   = 8 * time.Millisecond
)

var (
	errExactPaidWholeTransactionInvariantProductionA31V1      = errors.New("exact-paid A31 whole-transaction invariant")
	errExactPaidWholeTransactionUnavailableProductionA31V1    = errors.New("exact-paid A31 whole-transaction unavailable")
	errExactPaidWholeTransactionCommitUnknownProductionA31V1  = errors.New("exact-paid A31 whole-transaction commit unknown")
	errExactPaidWholeTransactionRetryExhaustedProductionA31V1 = errors.New("exact-paid A31 whole-transaction retry exhausted")
)

// exactPaidWholeTransactionArtifactProductionA31V1 is deliberately semantic.
// It carries only the attempt generation needed to prove that an aborted
// snapshot, owner clock, identity bundle, and A30 plan never cross attempts.
// It is not a business-row ABI or a caller-populated write payload.
type exactPaidWholeTransactionArtifactProductionA31V1 struct {
	Attempt       uint32
	Kind          string
	ReceiptSHA256 string
}

type exactPaidWholeTransactionInvocationProductionA31V1 [32]byte

type exactPaidWholeTransactionResultProductionA31V1 struct {
	Invocation  exactPaidWholeTransactionInvocationProductionA31V1
	Attempts    uint32
	PreRead     exactPaidWholeTransactionArtifactProductionA31V1
	LockedA2A25 exactPaidWholeTransactionArtifactProductionA31V1
	OwnerClock  exactPaidWholeTransactionArtifactProductionA31V1
	Identities  exactPaidWholeTransactionArtifactProductionA31V1
	PlanA30     exactPaidWholeTransactionArtifactProductionA31V1
	JoinA32     exactPaidWholeTransactionArtifactProductionA31V1
	unknownSeal string
}

type exactPaidWholeTransactionStarterProductionA31V1 interface {
	InvocationTokenProductionA31V1() exactPaidWholeTransactionInvocationProductionA31V1
	PreReadA2A19V1(context.Context, uint32) (exactPaidWholeTransactionArtifactProductionA31V1, error)
	BeginPinnedCurrentPrimarySerializableV1(context.Context, exactPaidWholeTransactionArtifactProductionA31V1) (exactPaidWholeTransactionTxProductionA31V1, error)
}

type exactPaidWholeTransactionTxProductionA31V1 interface {
	LockAndRereadA2A25V1(context.Context, exactPaidWholeTransactionArtifactProductionA31V1) (exactPaidWholeTransactionArtifactProductionA31V1, error)
	TakeOwnerClockA26V1(context.Context, exactPaidWholeTransactionArtifactProductionA31V1) (exactPaidWholeTransactionArtifactProductionA31V1, error)
	GenerateOwnerIdentitiesA28V1(context.Context, exactPaidWholeTransactionArtifactProductionA31V1) (exactPaidWholeTransactionArtifactProductionA31V1, error)
	MaterializeFrozenPlanA30V1(context.Context, exactPaidWholeTransactionArtifactProductionA31V1) (exactPaidWholeTransactionArtifactProductionA31V1, error)
	JoinAuthoritativeConsumptionA32V1(context.Context, exactPaidWholeTransactionArtifactProductionA31V1) (exactPaidWholeTransactionArtifactProductionA31V1, error)
	ForceDeferredConstraintsV1(context.Context, exactPaidWholeTransactionArtifactProductionA31V1) error
	CommitV1(context.Context) error
	RollbackV1(context.Context) error
}

// runExactPaidWholeTransactionRetryProductionA31V1 owns only the retry boundary.
// Every retry starts at the candidate pre-read, opens a new pinned-primary
// SERIALIZABLE transaction, and reacquires A2-A32. Only an error tree composed
// entirely of PostgreSQL 40001/40P01 leaves authorizes retry. This candidate
// has no business writer, SQL source, production route, or commit resolver.
func runExactPaidWholeTransactionRetryProductionA31V1(
	ctx context.Context,
	starter exactPaidWholeTransactionStarterProductionA31V1,
) (exactPaidWholeTransactionResultProductionA31V1, error) {
	if ctx == nil || starter == nil {
		return exactPaidWholeTransactionResultProductionA31V1{}, errExactPaidWholeTransactionInvariantProductionA31V1
	}
	invocation := starter.InvocationTokenProductionA31V1()
	if invocation == (exactPaidWholeTransactionInvocationProductionA31V1{}) {
		return exactPaidWholeTransactionResultProductionA31V1{}, errExactPaidWholeTransactionInvariantProductionA31V1
	}
	for attempt := uint32(1); attempt <= exactPaidWholeTransactionMaximumAttemptsProductionA31V1; attempt++ {
		if err := ctx.Err(); err != nil {
			return exactPaidWholeTransactionResultProductionA31V1{}, err
		}
		preRead, err := starter.PreReadA2A19V1(ctx, attempt)
		if err != nil {
			return exactPaidWholeTransactionResultProductionA31V1{}, exactPaidWholeTransactionClassifyPreCommitProductionA31V1(err)
		}
		if !exactPaidWholeTransactionArtifactExactProductionA31V1(preRead, attempt, "candidate-pre-read-a2-a19") {
			return exactPaidWholeTransactionResultProductionA31V1{}, errExactPaidWholeTransactionInvariantProductionA31V1
		}
		tx, err := starter.BeginPinnedCurrentPrimarySerializableV1(ctx, preRead)
		if err != nil || tx == nil {
			return exactPaidWholeTransactionResultProductionA31V1{}, errExactPaidWholeTransactionUnavailableProductionA31V1
		}
		result := exactPaidWholeTransactionResultProductionA31V1{Invocation: invocation, Attempts: attempt, PreRead: preRead}
		result.LockedA2A25, err = tx.LockAndRereadA2A25V1(ctx, preRead)
		if err == nil && !exactPaidWholeTransactionArtifactExactProductionA31V1(result.LockedA2A25, attempt, "locked-reread-a2-a25") {
			err = errExactPaidWholeTransactionInvariantProductionA31V1
		}
		if err == nil {
			result.OwnerClock, err = tx.TakeOwnerClockA26V1(ctx, result.LockedA2A25)
			if err == nil && !exactPaidWholeTransactionArtifactExactProductionA31V1(result.OwnerClock, attempt, "owner-clock-a26") {
				err = errExactPaidWholeTransactionInvariantProductionA31V1
			}
		}
		if err == nil {
			result.Identities, err = tx.GenerateOwnerIdentitiesA28V1(ctx, result.OwnerClock)
			if err == nil && !exactPaidWholeTransactionArtifactExactProductionA31V1(result.Identities, attempt, "owner-identities-a28") {
				err = errExactPaidWholeTransactionInvariantProductionA31V1
			}
		}
		if err == nil {
			result.PlanA30, err = tx.MaterializeFrozenPlanA30V1(ctx, result.Identities)
			if err == nil && !exactPaidWholeTransactionArtifactExactProductionA31V1(result.PlanA30, attempt, "frozen-plan-a30") {
				err = errExactPaidWholeTransactionInvariantProductionA31V1
			}
		}
		if err == nil {
			result.JoinA32, err = tx.JoinAuthoritativeConsumptionA32V1(ctx, result.PlanA30)
			if err == nil && !exactPaidWholeTransactionArtifactExactProductionA31V1(result.JoinA32, attempt, "authoritative-consumption-join-a32") {
				err = errExactPaidWholeTransactionInvariantProductionA31V1
			}
		}
		if err == nil {
			err = tx.ForceDeferredConstraintsV1(ctx, result.JoinA32)
		}
		if err != nil {
			rollbackErr := exactPaidWholeTransactionRollbackProductionA31V1(ctx, tx)
			if rollbackErr != nil {
				return exactPaidWholeTransactionResultProductionA31V1{}, errExactPaidWholeTransactionCommitUnknownProductionA31V1
			}
			if contextErr := ctx.Err(); contextErr != nil {
				return exactPaidWholeTransactionResultProductionA31V1{}, contextErr
			}
			if !exactPaidWholeTransactionRetryAbortProductionA31V1(err) {
				return exactPaidWholeTransactionResultProductionA31V1{}, exactPaidWholeTransactionClassifyPreCommitProductionA31V1(err)
			}
			if attempt == exactPaidWholeTransactionMaximumAttemptsProductionA31V1 {
				return exactPaidWholeTransactionResultProductionA31V1{}, errExactPaidWholeTransactionRetryExhaustedProductionA31V1
			}
			if waitErr := exactPaidWholeTransactionRetryWaitProductionA31V1(ctx, attempt); waitErr != nil {
				return exactPaidWholeTransactionResultProductionA31V1{}, waitErr
			}
			continue
		}

		commitErr := tx.CommitV1(ctx)
		if commitErr == nil {
			return result, nil
		}
		if !exactPaidWholeTransactionRetryAbortProductionA31V1(commitErr) {
			sealed, sealErr := exactPaidWholeTransactionSealCommitUnknownProductionA31V1(result)
			if sealErr != nil {
				return exactPaidWholeTransactionResultProductionA31V1{}, sealErr
			}
			return sealed, errExactPaidWholeTransactionCommitUnknownProductionA31V1
		}
		if attempt == exactPaidWholeTransactionMaximumAttemptsProductionA31V1 {
			return exactPaidWholeTransactionResultProductionA31V1{}, errExactPaidWholeTransactionRetryExhaustedProductionA31V1
		}
		if waitErr := exactPaidWholeTransactionRetryWaitProductionA31V1(ctx, attempt); waitErr != nil {
			return exactPaidWholeTransactionResultProductionA31V1{}, waitErr
		}
	}
	return exactPaidWholeTransactionResultProductionA31V1{}, errExactPaidWholeTransactionRetryExhaustedProductionA31V1
}

func exactPaidWholeTransactionArtifactExactProductionA31V1(
	value exactPaidWholeTransactionArtifactProductionA31V1,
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

func exactPaidWholeTransactionSealCommitUnknownProductionA31V1(
	value exactPaidWholeTransactionResultProductionA31V1,
) (exactPaidWholeTransactionResultProductionA31V1, error) {
	if value.Invocation == (exactPaidWholeTransactionInvocationProductionA31V1{}) ||
		!exactPaidWholeTransactionArtifactExactProductionA31V1(value.JoinA32, value.Attempts, "authoritative-consumption-join-a32") {
		return exactPaidWholeTransactionResultProductionA31V1{}, errExactPaidWholeTransactionInvariantProductionA31V1
	}
	material := append([]byte("W2CPAY_EXACT_PAID_A31_COMMIT_UNKNOWN_V1\x00"), value.Invocation[:]...)
	material = append(material, []byte(fmt.Sprintf("\x00%d\x00%s", value.Attempts, value.JoinA32.ReceiptSHA256))...)
	digest := sha256.Sum256(material)
	value.unknownSeal = hex.EncodeToString(digest[:])
	return value, nil
}

func exactPaidWholeTransactionCommitUnknownSnapshotProductionA31V1(
	value exactPaidWholeTransactionResultProductionA31V1,
	err error,
) (exactPaidWholeTransactionInvocationProductionA31V1, uint32, string, error) {
	if !errors.Is(err, errExactPaidWholeTransactionCommitUnknownProductionA31V1) || value.unknownSeal == "" {
		return exactPaidWholeTransactionInvocationProductionA31V1{}, 0, "", errExactPaidWholeTransactionInvariantProductionA31V1
	}
	sealed, sealErr := exactPaidWholeTransactionSealCommitUnknownProductionA31V1(
		exactPaidWholeTransactionResultProductionA31V1{
			Invocation: value.Invocation, Attempts: value.Attempts, JoinA32: value.JoinA32,
		},
	)
	if sealErr != nil || subtle.ConstantTimeCompare([]byte(sealed.unknownSeal), []byte(value.unknownSeal)) != 1 {
		return exactPaidWholeTransactionInvocationProductionA31V1{}, 0, "", errExactPaidWholeTransactionInvariantProductionA31V1
	}
	return value.Invocation, value.Attempts, value.JoinA32.ReceiptSHA256, nil
}

func exactPaidWholeTransactionRollbackProductionA31V1(
	ctx context.Context,
	tx exactPaidWholeTransactionTxProductionA31V1,
) error {
	rollbackContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), exactPaidWholeTransactionRollbackTimeoutProductionA31V1)
	defer cancel()
	return tx.RollbackV1(rollbackContext)
}

func exactPaidWholeTransactionRetryWaitProductionA31V1(ctx context.Context, attempt uint32) error {
	ceiling := time.Millisecond << (attempt - 1)
	if ceiling > exactPaidWholeTransactionMaximumJitterProductionA31V1 {
		ceiling = exactPaidWholeTransactionMaximumJitterProductionA31V1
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

func exactPaidWholeTransactionRetryAbortProductionA31V1(err error) bool {
	return exactPaidWholeTransactionRetryAbortTreeProductionA31V1(err, 0)
}

func exactPaidWholeTransactionRetryAbortTreeProductionA31V1(err error, depth int) bool {
	if err == nil || depth >= 32 {
		return false
	}
	if multiple, ok := err.(interface{ Unwrap() []error }); ok {
		children := multiple.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !exactPaidWholeTransactionRetryAbortTreeProductionA31V1(child, depth+1) {
				return false
			}
		}
		return true
	}
	if single, ok := err.(interface{ Unwrap() error }); ok {
		if child := single.Unwrap(); child != nil {
			return exactPaidWholeTransactionRetryAbortTreeProductionA31V1(child, depth+1)
		}
	}
	var postgresError *pgconn.PgError
	return errors.As(err, &postgresError) && (postgresError.Code == "40001" || postgresError.Code == "40P01")
}

func exactPaidWholeTransactionClassifyPreCommitProductionA31V1(err error) error {
	if errors.Is(err, errExactPaidWholeTransactionInvariantProductionA31V1) {
		return errExactPaidWholeTransactionInvariantProductionA31V1
	}
	var postgresError *pgconn.PgError
	if errors.As(err, &postgresError) && (strings.HasPrefix(postgresError.Code, "22") ||
		strings.HasPrefix(postgresError.Code, "23") || postgresError.Code == "42501") {
		return errExactPaidWholeTransactionInvariantProductionA31V1
	}
	return errExactPaidWholeTransactionUnavailableProductionA31V1
}
