package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const exactPaidPostLockCompleteRereadCandidateA25V1 = "A25_TEST_ONLY_COMPLETE_NO_RELOCK_RAW_RESULT_V1"

type exactPaidPostLockCompleteRereadCandidateA25ResultV1 struct {
	Authority  exactPaidPostLockAuthorityRereadCandidateA25ResultV1
	Collisions exactPaidPostLockTargetGenerationCollisionRereadCandidateA25ResultV1
}

var errExactPaidPostLockCompleteRereadCandidateA25V1 = errors.New("exact-paid A25 complete post-lock reread invariant")

func validateExactPaidPostLockCompleteRereadCandidateA25V1(
	locked exactPaidBusinessRootHandleCandidateA22ResultV1,
	value exactPaidPostLockCompleteRereadCandidateA25ResultV1,
) error {
	lockedRoot, lockedEffect, lockedHandleErr := locked.Anchor.Handle.FieldsV2()
	lockedStored, lockedStoredErr := locked.Anchor.Stored.FieldsV2()
	lockedConsumed, lockedConsumedErr := locked.Anchor.Consumed.FieldsV2()
	authorityRoot, authorityEffect, authorityHandleErr := value.Authority.Anchor.Handle.FieldsV2()
	authorityStored, authorityStoredErr := value.Authority.Anchor.Stored.FieldsV2()
	authorityConsumed, authorityConsumedErr := value.Authority.Anchor.Consumed.FieldsV2()
	if lockedHandleErr != nil || lockedStoredErr != nil || lockedConsumedErr != nil ||
		authorityHandleErr != nil || authorityStoredErr != nil || authorityConsumedErr != nil ||
		lockedRoot == "" || lockedEffect == "" || lockedRoot != authorityRoot || lockedEffect != authorityEffect ||
		lockedStored.IntentID == "" || lockedStored.IntentID != lockedConsumed.IntentID ||
		lockedStored.IntentID != authorityStored.IntentID || authorityStored.IntentID != authorityConsumed.IntentID ||
		lockedEffect != lockedStored.EffectID || lockedEffect != lockedConsumed.EffectID ||
		authorityEffect != authorityStored.EffectID || authorityEffect != authorityConsumed.EffectID ||
		value.Authority.Session == "" || value.Authority.Session != value.Authority.Binding.DatabaseRole {
		return errExactPaidPostLockCompleteRereadCandidateA25V1
	}

	graph := value.Collisions.Effects
	head := graph.Commerce.Discovery.Head
	lockedMoney := locked.Prefix.Money
	if !head.Asset.ID.Valid || !lockedMoney.Asset.ID.Valid || head.Asset.ID.Bytes != lockedMoney.Asset.ID.Bytes ||
		!head.Transaction.ID.Valid || !lockedMoney.Transaction.ID.Valid || head.Transaction.ID.Bytes != lockedMoney.Transaction.ID.Bytes ||
		!head.FinalityDecision.ID.Valid || !lockedMoney.FinalityDecision.ID.Valid ||
		head.FinalityDecision.ID.Bytes != lockedMoney.FinalityDecision.ID.Bytes ||
		validateExactPaidPostLockMoneyHeadEvidenceCandidateA25V1(head) != nil ||
		validateExactPaidPostLockDiscoveryActivationRereadCandidateA25V1(locked, graph.Commerce.Discovery) != nil ||
		validateExactPaidPostLockCommerceInvoiceRereadCandidateA25V1(locked, value.Authority, graph.Commerce) != nil ||
		validateExactPaidPostLockAllocationEffectRereadCandidateA25V1(graph) != nil ||
		validateExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1(value.Collisions) != nil {
		return errExactPaidPostLockCompleteRereadCandidateA25V1
	}
	return nil
}

func acquireExactPaidPostLockCompleteRereadCandidateA25V1(
	ctx context.Context,
	transaction pgx.Tx,
	locked exactPaidBusinessRootHandleCandidateA22ResultV1,
) (exactPaidPostLockCompleteRereadCandidateA25ResultV1, error) {
	authority, err := acquireExactPaidPostLockAuthorityRereadCandidateA25V1(ctx, transaction, locked)
	if err != nil {
		return exactPaidPostLockCompleteRereadCandidateA25ResultV1{}, err
	}
	head, err := acquireExactPaidPostLockMoneyHeadRereadCandidateA25V1(ctx, transaction, locked, authority)
	if err != nil {
		return exactPaidPostLockCompleteRereadCandidateA25ResultV1{}, err
	}
	discovery, err := acquireExactPaidPostLockDiscoveryActivationRereadCandidateA25V1(ctx, transaction, locked, head)
	if err != nil {
		return exactPaidPostLockCompleteRereadCandidateA25ResultV1{}, err
	}
	commerce, err := acquireExactPaidPostLockCommerceInvoiceRereadCandidateA25V1(ctx, transaction, locked, authority, discovery)
	if err != nil {
		return exactPaidPostLockCompleteRereadCandidateA25ResultV1{}, err
	}
	effects, err := acquireExactPaidPostLockAllocationEffectRereadCandidateA25V1(ctx, transaction, commerce)
	if err != nil {
		return exactPaidPostLockCompleteRereadCandidateA25ResultV1{}, err
	}
	collisions, err := acquireExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1(ctx, transaction, effects)
	if err != nil {
		return exactPaidPostLockCompleteRereadCandidateA25ResultV1{}, err
	}
	result := exactPaidPostLockCompleteRereadCandidateA25ResultV1{Authority: authority, Collisions: collisions}
	if validateExactPaidPostLockCompleteRereadCandidateA25V1(locked, result) != nil {
		return exactPaidPostLockCompleteRereadCandidateA25ResultV1{}, errExactPaidPostLockCompleteRereadCandidateA25V1
	}
	return result, nil
}

func TestExactPaidPostLockCompleteRereadCandidateA25ShapeV1(t *testing.T) {
	if exactPaidPostLockCompleteRereadCandidateA25V1 != "A25_TEST_ONLY_COMPLETE_NO_RELOCK_RAW_RESULT_V1" {
		t.Fatal("candidate A25 complete reread identity drifted")
	}
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_complete_reread_pg_candidate_a25_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "acquireExactPaidPostLockCompleteRereadCandidateA25V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, source,
		"acquireExactPaidPostLockAuthorityRereadCandidateA25V1",
		"acquireExactPaidPostLockMoneyHeadRereadCandidateA25V1",
		"acquireExactPaidPostLockDiscoveryActivationRereadCandidateA25V1",
		"acquireExactPaidPostLockCommerceInvoiceRereadCandidateA25V1",
		"acquireExactPaidPostLockAllocationEffectRereadCandidateA25V1",
		"acquireExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1",
		"validateExactPaidPostLockCompleteRereadCandidateA25V1",
	)
	for _, forbidden := range []string{
		"acquireExactPaidBusinessRootHandleCandidateA22V1", "projectExactPaidPostLockSourceCandidateA23V1",
		"clock_timestamp", "statement_timestamp", "current_timestamp", "time.Now(",
		".Exec(", ".Commit(", "strings.Trim", "strings.Replace",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A25 complete reread contains forbidden mechanism %q", forbidden)
		}
	}
}

func TestExactPaidPostLockCompleteRereadCandidateA25PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_POST_LOCK_COMPLETE_REREAD_A25_RUNTIME_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 complete post-lock reread A25 runtime DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA21V1(t, ctx, connection)
	transaction, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback(context.Background())
	locked, err := acquireExactPaidBusinessRootHandleCandidateA22V1(t, ctx, transaction, keys, "root.finality.primary")
	if err != nil {
		t.Fatal(err)
	}
	locked.Prefix.Money.A15.Outbox = []exactPaidOutboxRawCandidateA15V1{{EventType: "STALE"}}
	result, err := acquireExactPaidPostLockCompleteRereadCandidateA25V1(ctx, transaction, locked)
	if err != nil {
		t.Fatal(err)
	}
	discovery := result.Collisions.Effects.Commerce.Discovery
	if len(discovery.SamePairActivations) != 1 || len(discovery.SamePairRevocations) != 0 ||
		exactPaidHasCompetingActivationCandidateA25V1(discovery) || len(result.Collisions.History) != 0 ||
		len(result.Collisions.Outbox) != 0 || len(result.Collisions.Effects.Outbox) != 0 {
		t.Fatalf("candidate A25 complete result lost fresh exact absence: %+v", result)
	}
	spliced := result
	spliced.Collisions.Effects.Commerce.Discovery.Head.Transaction.ID.Bytes[0] ^= 0xff
	if validateExactPaidPostLockCompleteRereadCandidateA25V1(locked, spliced) == nil {
		t.Fatal("candidate A25 complete result accepted a spliced transaction identity")
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_FINAL_POST_LOCK_REREAD_A25_PG16_OK|1")
}

func TestExactPaidPostLockCompleteRereadCandidateA25RemainsTestOnlyV1(t *testing.T) {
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
			for _, forbidden := range []string{exactPaidPostLockCompleteRereadCandidateA25V1, "W2CPAY_EXACT_PAID_POST_LOCK_COMPLETE_REREAD_A25_RUNTIME_DSN"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only complete A25 acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
