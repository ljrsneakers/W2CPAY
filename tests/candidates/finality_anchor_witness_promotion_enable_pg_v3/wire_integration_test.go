package promotionenablepgv3_test

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionenablepgv3"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnesspromotionenablev3"
)

type enableSelectorV3 struct {
	manifestSHA string
	requestSHA  string
	epoch       int64
	generation  int64
	manifestRaw []byte
	receiptRaw  []byte
}

func TestPromotionEnableCommitAcknowledgementTruthMatrixV3(t *testing.T) {
	adminDSN := requireEnvV3(t, "W2CPAY_PROMOTION_ENABLE_PG_V3_ADMIN_DSN")
	runtimeProxyDSN := requireEnvV3(t, "W2CPAY_PROMOTION_ENABLE_PG_V3_COMMIT_PROXY_DSN")
	rollbackProxyDSN := requireEnvV3(t, "W2CPAY_PROMOTION_ENABLE_PG_V3_ROLLBACK_PROXY_DSN")
	resolverDSN := requireEnvV3(t, "W2CPAY_PROMOTION_ENABLE_PG_V3_RESOLVER_DSN")
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	admin := openPoolV3(t, ctx, adminDSN)
	defer admin.Close()
	selector := loadSelectorV3(t, ctx, admin)
	assertBoundStoresRejectLocalDriftV3(t, ctx, runtimeProxyDSN, resolverDSN, selector)

	resetReconciledV3(t, ctx, admin, false)
	commitThroughProxyV3(t, ctx, runtimeProxyDSN, selector)
	if status := resolveV3(t, ctx, resolverDSN, selector); status != "EXACT_ENABLED" {
		t.Fatalf("committed enable resolved as %q", status)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_PROMOTION_ENABLE_PG_V3_COMMIT_ACK_SUPPRESSION_OK|1")

	resetReconciledV3(t, ctx, admin, true)
	commitThroughProxyV3(t, ctx, rollbackProxyDSN, selector)
	if status := resolveV3(t, ctx, resolverDSN, selector); status != "NOT_COMMITTED" {
		t.Fatalf("rolled-back enable resolved as %q", status)
	}
	t.Log("FINALITY_ANCHOR_WITNESS_PROMOTION_ENABLE_PG_V3_ROLLBACK_ACK_SUPPRESSION_OK|1")
}

func assertBoundStoresRejectLocalDriftV3(t *testing.T, ctx context.Context, runtimeDSN, resolverDSN string, selector enableSelectorV3) {
	t.Helper()
	runtimePool := openPoolV3(t, ctx, runtimeDSN)
	defer runtimePool.Close()
	store, err := finalityanchorwitnesspromotionenablepgv3.New(runtimePool, finalityanchorwitnesspromotionenablepgv3.ConfigV3{
		DeploymentRootID: "deployment.witness.primary", PrincipalID: "principal.candidate",
	})
	if err != nil {
		t.Fatal(err)
	}
	bad := expectationV3(selector)
	bad.PrincipalID = "principal.other"
	if err = store.EnableWithExactPromotionV3(ctx, bad, selector.manifestRaw, selector.receiptRaw); !errors.Is(err, finalityanchorwitnesspromotionenablev3.ErrEnableConflictV3) {
		t.Fatalf("wrong-principal enable err=%v", err)
	}
	bad = expectationV3(selector)
	bad.ManifestSHA256 = "00" + bad.ManifestSHA256[2:]
	if err = store.EnableWithExactPromotionV3(ctx, bad, selector.manifestRaw, selector.receiptRaw); !errors.Is(err, finalityanchorwitnesspromotionenablev3.ErrEnableConflictV3) {
		t.Fatalf("wrong-manifest enable err=%v", err)
	}

	resolverPool := openPoolV3(t, ctx, resolverDSN)
	defer resolverPool.Close()
	resolver, err := finalityanchorwitnesspromotionenablepgv3.NewResolver(resolverPool, finalityanchorwitnesspromotionenablepgv3.ConfigV3{
		DeploymentRootID: "deployment.witness.primary", PrincipalID: "principal.candidate",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = resolver.ResolveEnableV3(ctx, bad, nil, selector.receiptRaw); !errors.Is(err, finalityanchorwitnesspromotionenablev3.ErrEnableConflictV3) {
		t.Fatalf("empty-manifest resolve err=%v", err)
	}
}

func requireEnvV3(t *testing.T, name string) string {
	t.Helper()
	value := os.Getenv(name)
	if value == "" {
		t.Skipf("%s is not configured", name)
	}
	return value
}

func openPoolV3(t *testing.T, ctx context.Context, dsn string) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	return pool
}

func loadSelectorV3(t *testing.T, ctx context.Context, admin *pgxpool.Pool) enableSelectorV3 {
	t.Helper()
	var result enableSelectorV3
	err := admin.QueryRow(ctx, `select r.reconciliation_manifest_sha256,j.advance_request_sha256,
        j.new_cluster_epoch,j.new_authorization_generation,j.receipt_raw
      from w2cpay_finality_anchor_witness_restore_v2.restore_roots r
      join w2cpay_finality_anchor_exact_ledger_pg_v2.witness_generation_receipts_v3 j
        on j.deployment_root_id=r.deployment_root_id and j.principal_id=r.principal_id
       and j.external_incarnation=r.external_incarnation
      where r.deployment_root_id='deployment.witness.primary' and r.principal_id='principal.candidate'`).Scan(
		&result.manifestSHA, &result.requestSHA, &result.epoch, &result.generation, &result.receiptRaw,
	)
	if err != nil {
		t.Fatal(err)
	}
	if err = admin.QueryRow(ctx, `select reconciliation_manifest_raw from w2cpay_finality_anchor_witness_restore_v2.restore_roots
      where deployment_root_id='deployment.witness.primary' and principal_id='principal.candidate'`).Scan(&result.manifestRaw); err != nil {
		t.Fatal(err)
	}
	return result
}

func resetReconciledV3(t *testing.T, ctx context.Context, admin *pgxpool.Pool, fault bool) {
	t.Helper()
	tx, err := admin.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadWrite})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	statements := []string{
		`update w2cpay_finality_anchor_witness_restore_v2.promotion_enable_commit_fault_v3 set enabled=$1 where singleton`,
		`update w2cpay_finality_anchor_witness_restore_v2.restore_roots set phase='RECONCILED',enabled_at=null where deployment_root_id='deployment.witness.primary' and principal_id='principal.candidate'`,
		`update w2cpay_finality_anchor_witness_dispatch_pg_v2.dispatch_runtime_bindings set active=false where principal_id='principal.candidate'`,
		`update w2cpay_finality_anchor_witness_dispatch_fence_pg_v2.fence_runtime_bindings set active=false where principal_id='principal.candidate'`,
		`update w2cpay_finality_anchor_witness_workflow_authority_pg_v2.runtime_bindings set active=false where business_root_id='root.finality.primary'`,
	}
	if _, err = tx.Exec(ctx, statements[0], fault); err != nil {
		t.Fatal(err)
	}
	for _, statement := range statements[1:] {
		if _, err = tx.Exec(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func commitThroughProxyV3(t *testing.T, ctx context.Context, dsn string, selector enableSelectorV3) {
	t.Helper()
	pool := openPoolV3(t, ctx, dsn)
	defer pool.Close()
	store, err := finalityanchorwitnesspromotionenablepgv3.New(pool, finalityanchorwitnesspromotionenablepgv3.ConfigV3{
		DeploymentRootID: "deployment.witness.primary", PrincipalID: "principal.candidate",
	})
	if err != nil {
		t.Fatal(err)
	}
	err = store.EnableWithExactPromotionV3(ctx, expectationV3(selector), selector.manifestRaw, selector.receiptRaw)
	if !errors.Is(err, finalityanchorwitnesspromotionenablev3.ErrEnableCommitUnknownV3) {
		t.Fatalf("suppressed COMMIT outcome error=%v, want commit unknown", err)
	}
}

func resolveV3(t *testing.T, ctx context.Context, dsn string, selector enableSelectorV3) string {
	t.Helper()
	pool := openPoolV3(t, ctx, dsn)
	defer pool.Close()
	store, err := finalityanchorwitnesspromotionenablepgv3.NewResolver(pool, finalityanchorwitnesspromotionenablepgv3.ConfigV3{
		DeploymentRootID: "deployment.witness.primary", PrincipalID: "principal.candidate",
	})
	if err != nil {
		t.Fatal(err)
	}
	status, err := store.ResolveEnableV3(ctx, expectationV3(selector), selector.manifestRaw, selector.receiptRaw)
	if err != nil {
		t.Fatal(err)
	}
	return string(status)
}

func expectationV3(selector enableSelectorV3) finalityanchorwitnesspromotionenablev3.EnableExpectationV3 {
	return finalityanchorwitnesspromotionenablev3.EnableExpectationV3{
		DeploymentRootID: "deployment.witness.primary", PrincipalID: "principal.candidate", ExternalIncarnation: 12,
		ManifestSHA256: selector.manifestSHA, AdvanceRequestSHA256: selector.requestSHA,
		NewClusterEpoch: uint64(selector.epoch), NewAuthorizationGeneration: uint64(selector.generation),
	}
}
