package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1 = "A25_PROGRESS_TEST_ONLY_TARGET_GENERATION_COLLISION_NO_RELOCK_REREAD_V1"

const exactPaidTargetInvoiceHistoryRereadQueryCandidateA25V1 = `SELECT
  history_state.id,
  history_state.invoice_id,
  history_state.from_status,
  history_state.to_status,
  history_state.invoice_version,
  history_state.cause_type,
  history_state.cause_id,
  history_state.actor_type,
  history_state.actor_user_id,
  history_state.reason_code,
  history_state.reason,
  history_state.snapshot,
  history_state.created_at
FROM payments.invoice_status_history AS history_state
WHERE history_state.invoice_id = $1
  AND history_state.invoice_version IN ($2, $3, $4)
ORDER BY history_state.invoice_version,
  history_state.id`

const exactPaidTargetLogicalOutboxRereadQueryCandidateA25V1 = `SELECT
  outbox_state.id,
  outbox_state.event_id,
  outbox_state.aggregate_type,
  outbox_state.aggregate_id,
  outbox_state.aggregate_version,
  outbox_state.event_type,
  outbox_state.payload,
  outbox_state.state,
  outbox_state.attempt_count,
  outbox_state.available_at,
  outbox_state.locked_by,
  outbox_state.locked_until,
  outbox_state.last_error_code,
  outbox_state.published_at,
  outbox_state.created_at
FROM infra.outbox_events AS outbox_state
WHERE outbox_state.aggregate_type = 'INVOICE'
  AND outbox_state.aggregate_id = $1
  AND outbox_state.aggregate_version IN ($2, $3, $4)
ORDER BY outbox_state.aggregate_version,
  outbox_state.event_type,
  outbox_state.id`

type exactPaidInvoiceStatusHistoryRawCandidateA25V1 struct {
	ID             pgtype.UUID
	InvoiceID      pgtype.UUID
	FromStatus     pgtype.Text
	ToStatus       string
	InvoiceVersion int64
	CauseType      string
	CauseID        pgtype.UUID
	ActorType      string
	ActorUserID    pgtype.UUID
	ReasonCode     string
	Reason         pgtype.Text
	Snapshot       []byte
	CreatedAt      time.Time
}

type exactPaidPostLockTargetGenerationCollisionRereadCandidateA25ResultV1 struct {
	Effects        exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1
	TargetVersions [3]int64
	History        []exactPaidInvoiceStatusHistoryRawCandidateA25V1
	Outbox         []exactPaidOutboxRawCandidateA15V1
}

var errExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1 = errors.New("exact-paid A25 post-lock target-generation collision reread invariant")

func scanExactPaidInvoiceStatusHistoryRawCandidateA25V1(row exactPaidRawScannerCandidateA15V1) (exactPaidInvoiceStatusHistoryRawCandidateA25V1, error) {
	var value exactPaidInvoiceStatusHistoryRawCandidateA25V1
	err := row.Scan(
		&value.ID, &value.InvoiceID, &value.FromStatus, &value.ToStatus,
		&value.InvoiceVersion, &value.CauseType, &value.CauseID,
		&value.ActorType, &value.ActorUserID, &value.ReasonCode,
		&value.Reason, &value.Snapshot, &value.CreatedAt,
	)
	return value, err
}

func exactPaidTargetVersionsCandidateA25V1(invoiceVersion int64) ([3]int64, error) {
	if invoiceVersion < 1 || invoiceVersion > math.MaxInt64-3 {
		return [3]int64{}, errExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1
	}
	return [3]int64{invoiceVersion + 1, invoiceVersion + 2, invoiceVersion + 3}, nil
}

func exactPaidTargetVersionMemberCandidateA25V1(versions [3]int64, version int64) bool {
	return version == versions[0] || version == versions[1] || version == versions[2]
}

func validateExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1(value exactPaidPostLockTargetGenerationCollisionRereadCandidateA25ResultV1) error {
	invoice := value.Effects.Commerce.Invoice
	if !invoice.ID.Valid {
		return errExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1
	}
	versions, err := exactPaidTargetVersionsCandidateA25V1(invoice.InvoiceVersion)
	if err != nil || versions != value.TargetVersions {
		return errExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1
	}
	for index, history := range value.History {
		if !history.ID.Valid || !history.InvoiceID.Valid || history.InvoiceID.Bytes != invoice.ID.Bytes ||
			!exactPaidTargetVersionMemberCandidateA25V1(versions, history.InvoiceVersion) {
			return errExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1
		}
		if index > 0 {
			previous := value.History[index-1]
			if previous.InvoiceVersion > history.InvoiceVersion ||
				(previous.InvoiceVersion == history.InvoiceVersion && bytes.Compare(previous.ID.Bytes[:], history.ID.Bytes[:]) >= 0) {
				return errExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1
			}
		}
	}
	for index, outbox := range value.Outbox {
		if !outbox.ID.Valid || outbox.EventID == "" || outbox.AggregateType != "INVOICE" ||
			!outbox.AggregateID.Valid || outbox.AggregateID.Bytes != invoice.ID.Bytes ||
			!exactPaidTargetVersionMemberCandidateA25V1(versions, outbox.AggregateVersion) {
			return errExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1
		}
		if index > 0 {
			previous := value.Outbox[index-1]
			if previous.AggregateVersion > outbox.AggregateVersion ||
				(previous.AggregateVersion == outbox.AggregateVersion && previous.EventType > outbox.EventType) ||
				(previous.AggregateVersion == outbox.AggregateVersion && previous.EventType == outbox.EventType && bytes.Compare(previous.ID.Bytes[:], outbox.ID.Bytes[:]) >= 0) {
				return errExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1
			}
		}
	}
	return nil
}

func acquireExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1(
	ctx context.Context,
	transaction pgx.Tx,
	effects exactPaidPostLockAllocationEffectRereadCandidateA25ResultV1,
) (exactPaidPostLockTargetGenerationCollisionRereadCandidateA25ResultV1, error) {
	invoice := effects.Commerce.Invoice
	if !invoice.ID.Valid {
		return exactPaidPostLockTargetGenerationCollisionRereadCandidateA25ResultV1{}, errExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1
	}
	versions, err := exactPaidTargetVersionsCandidateA25V1(invoice.InvoiceVersion)
	if err != nil {
		return exactPaidPostLockTargetGenerationCollisionRereadCandidateA25ResultV1{}, err
	}
	historyRows, err := transaction.Query(ctx, exactPaidTargetInvoiceHistoryRereadQueryCandidateA25V1,
		invoice.ID, versions[0], versions[1], versions[2])
	if err != nil {
		return exactPaidPostLockTargetGenerationCollisionRereadCandidateA25ResultV1{}, err
	}
	history, err := scanExactPaidA15SetV1(historyRows, scanExactPaidInvoiceStatusHistoryRawCandidateA25V1)
	if err != nil {
		return exactPaidPostLockTargetGenerationCollisionRereadCandidateA25ResultV1{}, err
	}
	outboxRows, err := transaction.Query(ctx, exactPaidTargetLogicalOutboxRereadQueryCandidateA25V1,
		invoice.ID, versions[0], versions[1], versions[2])
	if err != nil {
		return exactPaidPostLockTargetGenerationCollisionRereadCandidateA25ResultV1{}, err
	}
	outbox, err := scanExactPaidA15SetV1(outboxRows, scanExactPaidOutboxRawCandidateA15V1)
	if err != nil {
		return exactPaidPostLockTargetGenerationCollisionRereadCandidateA25ResultV1{}, err
	}
	result := exactPaidPostLockTargetGenerationCollisionRereadCandidateA25ResultV1{
		Effects: effects, TargetVersions: versions, History: history, Outbox: outbox,
	}
	if validateExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1(result) != nil {
		return exactPaidPostLockTargetGenerationCollisionRereadCandidateA25ResultV1{}, errExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1
	}
	return result, nil
}

func TestExactPaidPostLockTargetGenerationCollisionRereadCandidateA25ShapeV1(t *testing.T) {
	if exactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1 != "A25_PROGRESS_TEST_ONLY_TARGET_GENERATION_COLLISION_NO_RELOCK_REREAD_V1" {
		t.Fatal("candidate A25 target-generation collision identity drifted")
	}
	queries := map[string]string{
		"history": exactPaidTargetInvoiceHistoryRereadQueryCandidateA25V1,
		"outbox":  exactPaidTargetLogicalOutboxRereadQueryCandidateA25V1,
	}
	wantDigests := map[string]string{
		"history": "1d47e10772157a91509c3f957b9055510d84959bf1c5c77bbb847016d4c53715",
		"outbox":  "c3b55795427088709efec31bdff09df290affadbb45ee7fa4e0df6b1dcd85453",
	}
	for name, query := range queries {
		lower := strings.ToLower(query)
		for _, forbidden := range []string{"select *", " for update", " for share", "clock_timestamp", "statement_timestamp", "current_timestamp", "skip locked", "nowait", "insert ", "update ", "delete ", "execute ", "format("} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A25 %s query contains forbidden post-lock mechanism %q", name, forbidden)
			}
		}
		if strings.Count(query, "$1") != 1 || strings.Count(query, "$2") != 1 ||
			strings.Count(query, "$3") != 1 || strings.Count(query, "$4") != 1 ||
			strings.Contains(query, "$5") || strings.Count(query, "ORDER BY") != 1 {
			t.Fatalf("candidate A25 %s target scope/order drifted", name)
		}
		if got := exactPaidRawQueryDigestCandidateA22V1(query); got != wantDigests[name] {
			t.Fatalf("candidate A25 %s query digest drifted: got %s want %s", name, got, wantDigests[name])
		}
	}
	if strings.Contains(strings.ToLower(exactPaidTargetLogicalOutboxRereadQueryCandidateA25V1), "event_type =") ||
		strings.Contains(strings.ToLower(exactPaidTargetLogicalOutboxRereadQueryCandidateA25V1), "state =") {
		t.Fatal("candidate A25 target Outbox query hides a target-version collision")
	}
}

func TestExactPaidPostLockTargetGenerationCollisionRereadCandidateA25SourceOrderV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_target_generation_collision_reread_pg_candidate_a25_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "acquireExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, source,
		"exactPaidTargetInvoiceHistoryRereadQueryCandidateA25V1",
		"exactPaidTargetLogicalOutboxRereadQueryCandidateA25V1",
		"validateExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1",
	)
	for _, forbidden := range []string{
		"acquireExactPaidBusinessRootHandleCandidateA22V1", "exactPaidAcquireA15RetainedPrefixV1",
		"projectExactPaidPostLockSourceCandidateA23V1", "clock_timestamp", ".Exec(", ".Commit(",
		"strings.Trim", "strings.Replace", "time.Now(",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A25 target-generation collision contains forbidden stale/write mechanism %q", forbidden)
		}
	}
}

func TestExactPaidPostLockTargetGenerationCollisionRereadCandidateA25PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_POST_LOCK_COLLISION_SETS_A25_RUNTIME_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 post-lock collision-set A25 runtime DSN is not set")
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
	authority, err := acquireExactPaidPostLockAuthorityRereadCandidateA25V1(ctx, transaction, locked)
	if err != nil {
		t.Fatal(err)
	}
	head, err := acquireExactPaidPostLockMoneyHeadRereadCandidateA25V1(ctx, transaction, locked, authority)
	if err != nil {
		t.Fatal(err)
	}
	discovery, err := acquireExactPaidPostLockDiscoveryActivationRereadCandidateA25V1(ctx, transaction, locked, head)
	if err != nil {
		t.Fatal(err)
	}
	commerce, err := acquireExactPaidPostLockCommerceInvoiceRereadCandidateA25V1(ctx, transaction, locked, authority, discovery)
	if err != nil {
		t.Fatal(err)
	}
	effects, err := acquireExactPaidPostLockAllocationEffectRereadCandidateA25V1(ctx, transaction, commerce)
	if err != nil {
		t.Fatal(err)
	}
	locked.Prefix.Money.A15.Outbox = []exactPaidOutboxRawCandidateA15V1{{EventType: "STALE"}}
	result, err := acquireExactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1(ctx, transaction, effects)
	if err != nil {
		t.Fatal(err)
	}
	if len(discovery.SamePairActivations) != 1 || len(discovery.SamePairRevocations) != 0 ||
		exactPaidHasCompetingActivationCandidateA25V1(discovery) || len(result.History) != 0 || len(result.Outbox) != 0 {
		t.Fatalf("candidate A25 collision sets lost fresh exact absence: discovery=%+v collision=%+v", discovery, result)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_COLLISION_SETS_A25_PG16_OK|1")
}

func TestExactPaidPostLockTargetGenerationCollisionRereadCandidateA25RemainsTestOnlyV1(t *testing.T) {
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
			for _, forbidden := range []string{exactPaidPostLockTargetGenerationCollisionRereadCandidateA25V1, "W2CPAY_EXACT_PAID_POST_LOCK_COLLISION_SETS_A25_RUNTIME_DSN"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A25 collision-set reread acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
