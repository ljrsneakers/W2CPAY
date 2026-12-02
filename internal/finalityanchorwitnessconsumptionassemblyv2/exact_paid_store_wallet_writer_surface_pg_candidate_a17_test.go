package finalityanchorwitnessconsumptionassemblyv2

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const exactPaidStoreWalletWriterSurfaceCandidateA17V1 = "A17_TEST_ONLY_SCHEMA54_CLOSED_WORLD_ACL_OBJECT_AND_INSERT_FK_BLOCK_V1"

var exactPaidStoreWalletDirectDMLCandidateA17V1 = regexp.MustCompile(`(?is)\b(?:insert\s+into|update|delete\s+from|merge\s+into)\s+(?:only\s+)?wallet\s*\.\s*store_wallets\b`)

func TestExactPaidStoreWalletWriterSurfaceCandidateA17RepositoryHasNoNonTestMutatorV1(t *testing.T) {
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
			if match := exactPaidStoreWalletDirectDMLCandidateA17V1.Find(raw); match != nil {
				t.Fatalf("candidate A17 found a non-test StoreWallet mutator in %s: %q", path, match)
			}
			for _, forbidden := range []string{
				"W2CPAY_EXACT_PAID_STORE_WALLET_WRITER_SURFACE_A17_ADMIN_DSN",
				"exactPaidStoreWalletWriterSurfaceCandidateA17V1",
			} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("candidate A17 acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

type exactPaidStoreWalletRoleSurfaceA17V1 struct {
	Name            string
	CanLogin        bool
	Superuser       bool
	SelectTable     bool
	InsertTable     bool
	UpdateTable     bool
	DeleteTable     bool
	TruncateTable   bool
	InsertAnyColumn bool
	UpdateAnyColumn bool
	MemberOfOwner   bool
}

func exactPaidAssertStoreWalletCatalogA17V1(t *testing.T, ctx context.Context, transaction pgx.Tx) {
	t.Helper()
	var owner string
	if err := transaction.QueryRow(ctx, `SELECT owner_role.rolname
FROM pg_catalog.pg_class AS relation_state
JOIN pg_catalog.pg_namespace AS namespace_state ON namespace_state.oid=relation_state.relnamespace
JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid=relation_state.relowner
WHERE namespace_state.nspname='wallet' AND relation_state.relname='store_wallets'`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if owner != "w2cpay_table_owner" {
		t.Fatalf("candidate A17 StoreWallet owner drifted: %s", owner)
	}

	rows, err := transaction.Query(ctx, `SELECT
  role_state.rolname,
  role_state.rolcanlogin,
  role_state.rolsuper,
  pg_catalog.has_table_privilege(role_state.oid,'wallet.store_wallets'::regclass,'SELECT'),
  pg_catalog.has_table_privilege(role_state.oid,'wallet.store_wallets'::regclass,'INSERT'),
  pg_catalog.has_table_privilege(role_state.oid,'wallet.store_wallets'::regclass,'UPDATE'),
  pg_catalog.has_table_privilege(role_state.oid,'wallet.store_wallets'::regclass,'DELETE'),
  pg_catalog.has_table_privilege(role_state.oid,'wallet.store_wallets'::regclass,'TRUNCATE'),
  pg_catalog.has_any_column_privilege(role_state.oid,'wallet.store_wallets'::regclass,'INSERT'),
  pg_catalog.has_any_column_privilege(role_state.oid,'wallet.store_wallets'::regclass,'UPDATE'),
  pg_catalog.pg_has_role(role_state.oid,'w2cpay_table_owner'::regrole,'MEMBER')
FROM pg_catalog.pg_roles AS role_state
WHERE role_state.rolname LIKE 'w2cpay\_%' ESCAPE '\'
ORDER BY role_state.rolname`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	surfaces := make(map[string]exactPaidStoreWalletRoleSurfaceA17V1)
	for rows.Next() {
		var value exactPaidStoreWalletRoleSurfaceA17V1
		if err = rows.Scan(
			&value.Name, &value.CanLogin, &value.Superuser, &value.SelectTable,
			&value.InsertTable, &value.UpdateTable, &value.DeleteTable,
			&value.TruncateTable, &value.InsertAnyColumn,
			&value.UpdateAnyColumn, &value.MemberOfOwner,
		); err != nil {
			t.Fatal(err)
		}
		surfaces[value.Name] = value
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(surfaces) < 10 {
		t.Fatalf("candidate A17 W2CPAY role inventory is implausibly small: %d", len(surfaces))
	}
	for name, value := range surfaces {
		if value.Superuser {
			t.Fatalf("candidate A17 W2CPAY role became superuser: %s", name)
		}
		if name == owner {
			if value.CanLogin || !value.SelectTable || !value.InsertTable || !value.UpdateTable ||
				!value.DeleteTable || !value.TruncateTable || !value.InsertAnyColumn ||
				!value.UpdateAnyColumn || !value.MemberOfOwner {
				t.Fatalf("candidate A17 table-owner surface drifted: %+v", value)
			}
			continue
		}
		if value.InsertTable || value.UpdateTable || value.DeleteTable || value.TruncateTable ||
			value.InsertAnyColumn || value.UpdateAnyColumn || value.MemberOfOwner {
			t.Fatalf("candidate A17 found W2CPAY StoreWallet write reachability: %+v", value)
		}
	}
	for _, name := range []string{"w2cpay_state_owner", "w2cpay_readonly", "w2cpay_backup"} {
		value, ok := surfaces[name]
		if !ok || !value.SelectTable {
			t.Fatalf("candidate A17 expected read-only StoreWallet capability for %s: %+v", name, value)
		}
	}
	for _, name := range []string{"w2cpay_api", "w2cpay_watcher", "w2cpay_worker"} {
		value, ok := surfaces[name]
		if !ok || value.SelectTable {
			t.Fatalf("candidate A17 expected no direct StoreWallet read for %s: %+v", name, value)
		}
	}

	var publicPrivileges, nonOwnerWriteACLs, nonOwnerColumnWriteACLs, nonOwnerDefaultWriteACLs int
	if err = transaction.QueryRow(ctx, `SELECT
  count(*) FILTER (WHERE expanded.grantee=0),
  count(*) FILTER (WHERE expanded.grantee<>relation_state.relowner AND expanded.privilege_type IN ('INSERT','UPDATE','DELETE','TRUNCATE'))
FROM pg_catalog.pg_class AS relation_state
CROSS JOIN LATERAL pg_catalog.aclexplode(COALESCE(relation_state.relacl,pg_catalog.acldefault('r',relation_state.relowner))) AS expanded
WHERE relation_state.oid='wallet.store_wallets'::regclass`).Scan(&publicPrivileges, &nonOwnerWriteACLs); err != nil {
		t.Fatal(err)
	}
	if err = transaction.QueryRow(ctx, `SELECT count(*)
FROM pg_catalog.pg_attribute AS attribute_state
CROSS JOIN LATERAL pg_catalog.aclexplode(attribute_state.attacl) AS expanded
WHERE attribute_state.attrelid='wallet.store_wallets'::regclass
  AND NOT attribute_state.attisdropped
  AND expanded.grantee<>'w2cpay_table_owner'::regrole
  AND expanded.privilege_type IN ('INSERT','UPDATE')`).Scan(&nonOwnerColumnWriteACLs); err != nil {
		t.Fatal(err)
	}
	if err = transaction.QueryRow(ctx, `SELECT count(*)
FROM pg_catalog.pg_default_acl AS default_state
CROSS JOIN LATERAL pg_catalog.aclexplode(default_state.defaclacl) AS expanded
WHERE default_state.defaclnamespace='wallet'::regnamespace
  AND default_state.defaclobjtype='r'
  AND expanded.grantee<>default_state.defaclrole
  AND expanded.privilege_type IN ('INSERT','UPDATE','DELETE','TRUNCATE')`).Scan(&nonOwnerDefaultWriteACLs); err != nil {
		t.Fatal(err)
	}
	if publicPrivileges != 0 || nonOwnerWriteACLs != 0 || nonOwnerColumnWriteACLs != 0 || nonOwnerDefaultWriteACLs != 0 {
		t.Fatalf("candidate A17 relation/column/default ACL drift: public=%d relation_write=%d column_write=%d default_write=%d", publicPrivileges, nonOwnerWriteACLs, nonOwnerColumnWriteACLs, nonOwnerDefaultWriteACLs)
	}

	var superusers []string
	superRows, err := transaction.Query(ctx, `SELECT rolname FROM pg_catalog.pg_roles WHERE rolsuper ORDER BY rolname`)
	if err != nil {
		t.Fatal(err)
	}
	for superRows.Next() {
		var name string
		if err = superRows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		superusers = append(superusers, name)
	}
	if err = superRows.Err(); err != nil {
		t.Fatal(err)
	}
	superRows.Close()
	if len(superusers) != 1 || superusers[0] != "postgres" {
		t.Fatalf("candidate A17 external superuser boundary drifted: %v", superusers)
	}
	var currentUser string
	var currentSuperuser, currentLogin bool
	if err = transaction.QueryRow(ctx, `SELECT current_user,rolsuper,rolcanlogin FROM pg_catalog.pg_roles WHERE rolname=current_user`).Scan(&currentUser, &currentSuperuser, &currentLogin); err != nil {
		t.Fatal(err)
	}
	if currentUser != "postgres" || !currentSuperuser || !currentLogin {
		t.Fatalf("candidate A17 migration-admin boundary drifted: user=%s super=%v login=%v", currentUser, currentSuperuser, currentLogin)
	}

	functionRows, err := transaction.Query(ctx, `SELECT function_state.oid::regprocedure::text,pg_catalog.pg_get_functiondef(function_state.oid)
FROM pg_catalog.pg_proc AS function_state
JOIN pg_catalog.pg_namespace AS namespace_state ON namespace_state.oid=function_state.pronamespace
WHERE function_state.prokind IN ('f','p')
  AND namespace_state.nspname NOT IN ('pg_catalog','information_schema')
  AND pg_catalog.pg_get_functiondef(function_state.oid) ILIKE '%wallet.store_wallets%'
ORDER BY function_state.oid::regprocedure::text`)
	if err != nil {
		t.Fatal(err)
	}
	var functionNames []string
	var hasAPISessionGuard bool
	for functionRows.Next() {
		var name, definition string
		if err = functionRows.Scan(&name, &definition); err != nil {
			t.Fatal(err)
		}
		if exactPaidStoreWalletDirectDMLCandidateA17V1.MatchString(definition) {
			t.Fatalf("candidate A17 found catalog StoreWallet mutator: %s", name)
		}
		lowerDefinition := strings.ToLower(definition)
		hasAPISessionGuard = strings.Contains(lowerDefinition, "session_user") &&
			strings.Contains(lowerDefinition, "pg_has_role") &&
			strings.Contains(lowerDefinition, "w2cpay_api")
		functionNames = append(functionNames, name)
	}
	if err = functionRows.Err(); err != nil {
		t.Fatal(err)
	}
	functionRows.Close()
	if len(functionNames) != 1 || !strings.HasPrefix(functionNames[0], "payments.create_payment_intent_unverified_v1(") || !hasAPISessionGuard {
		t.Fatalf("candidate A17 StoreWallet function allowlist drifted: %v", functionNames)
	}
	var functionOwner string
	var securityDefiner bool
	if err = transaction.QueryRow(ctx, `SELECT owner_role.rolname,function_state.prosecdef
FROM pg_catalog.pg_proc AS function_state
JOIN pg_catalog.pg_namespace AS namespace_state ON namespace_state.oid=function_state.pronamespace
JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid=function_state.proowner
WHERE namespace_state.nspname='payments'
  AND function_state.proname='create_payment_intent_unverified_v1'`).Scan(&functionOwner, &securityDefiner); err != nil {
		t.Fatal(err)
	}
	if functionOwner != "w2cpay_state_owner" || !securityDefiner {
		t.Fatalf("candidate A17 StoreWallet reader ownership drifted: owner=%s security_definer=%v", functionOwner, securityDefiner)
	}
	executorRows, err := transaction.Query(ctx, `SELECT role_state.rolname
FROM pg_catalog.pg_roles AS role_state
JOIN pg_catalog.pg_proc AS function_state ON function_state.proname='create_payment_intent_unverified_v1'
JOIN pg_catalog.pg_namespace AS namespace_state ON namespace_state.oid=function_state.pronamespace AND namespace_state.nspname='payments'
WHERE role_state.rolname LIKE 'w2cpay\_%' ESCAPE '\'
  AND pg_catalog.has_function_privilege(role_state.oid,function_state.oid,'EXECUTE')
ORDER BY role_state.rolname`)
	if err != nil {
		t.Fatal(err)
	}
	var executors []string
	for executorRows.Next() {
		var name string
		if err = executorRows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		executors = append(executors, name)
	}
	if err = executorRows.Err(); err != nil {
		t.Fatal(err)
	}
	executorRows.Close()
	if len(executors) != 1 || executors[0] != "w2cpay_state_owner" {
		t.Fatalf("candidate A17 StoreWallet reader EXECUTE allowlist drifted: %v", executors)
	}

	var viewReferences, triggerCount, ruleCount, policyCount int
	if err = transaction.QueryRow(ctx, `SELECT count(*) FROM (
  SELECT definition FROM pg_catalog.pg_views WHERE definition ILIKE '%wallet.store_wallets%'
  UNION ALL
  SELECT definition FROM pg_catalog.pg_matviews WHERE definition ILIKE '%wallet.store_wallets%'
) AS referenced_view`).Scan(&viewReferences); err != nil {
		t.Fatal(err)
	}
	if err = transaction.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_trigger WHERE tgrelid='wallet.store_wallets'::regclass AND NOT tgisinternal`).Scan(&triggerCount); err != nil {
		t.Fatal(err)
	}
	if err = transaction.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_rewrite WHERE ev_class='wallet.store_wallets'::regclass`).Scan(&ruleCount); err != nil {
		t.Fatal(err)
	}
	if err = transaction.QueryRow(ctx, `SELECT count(*) FROM pg_catalog.pg_policy WHERE polrelid='wallet.store_wallets'::regclass`).Scan(&policyCount); err != nil {
		t.Fatal(err)
	}
	if viewReferences != 0 || triggerCount != 0 || ruleCount != 0 || policyCount != 0 {
		t.Fatalf("candidate A17 hidden object surface drift: views=%d triggers=%d rules=%d policies=%d", viewReferences, triggerCount, ruleCount, policyCount)
	}
}

func exactPaidAssertStoreWalletInsertBlockedByWalletFKCandidateA17V1(t *testing.T, ctx context.Context, dsn, storeID, walletID string) {
	t.Helper()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	transaction, err := connection.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback(context.Background())
	if _, err = transaction.Exec(ctx, `SET LOCAL lock_timeout='250ms'`); err != nil {
		t.Fatal(err)
	}
	_, err = transaction.Exec(ctx, `INSERT INTO wallet.store_wallets(store_id,wallet_id,status) VALUES($1,$2,'ACTIVE')`, storeID, walletID)
	var pgError *pgconn.PgError
	if !errors.As(err, &pgError) || pgError.Code != "55P03" {
		t.Fatalf("candidate A17 expected missing-pair INSERT FK lock timeout, got %v", err)
	}
}

func exactPaidAssertStoreWalletPredicateLockCandidateA17V1(t *testing.T, ctx context.Context, transaction pgx.Tx) {
	t.Helper()
	var count int
	if err := transaction.QueryRow(ctx, `SELECT count(*)::integer
FROM pg_catalog.pg_locks AS lock_state
WHERE lock_state.pid=pg_catalog.pg_backend_pid()
  AND lock_state.mode='SIReadLock'
  AND lock_state.relation IN (
    SELECT 'wallet.store_wallets'::regclass::oid
    UNION
    SELECT index_state.indexrelid FROM pg_catalog.pg_index AS index_state
    WHERE index_state.indrelid='wallet.store_wallets'::regclass
  )`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count < 1 {
		t.Fatal("candidate A17 missing exact mapping acquired no observable predicate lock")
	}
}

func TestExactPaidStoreWalletWriterSurfaceCandidateA17PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_STORE_WALLET_WRITER_SURFACE_A17_ADMIN_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 StoreWallet writer-surface candidate DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA11V1(t, ctx, connection)
	const probeStoreID = "f8170000-0000-7000-8000-000000000001"
	if _, err = connection.Exec(ctx, `INSERT INTO merchant.stores(
  id,merchant_id,store_no,name,domain,status,default_pricing_currency_id,
  matching_mode,invoice_ttl_seconds,late_payment_window_seconds,markup_bps,
  checkout_settings,version)
SELECT $1,merchant_id,'a17_probe','A17 StoreWallet probe','a17-probe.invalid',
  'ACTIVE',default_pricing_currency_id,matching_mode,invoice_ttl_seconds,
  late_payment_window_seconds,markup_bps,checkout_settings,version
FROM merchant.stores WHERE id=$2`, probeStoreID, keys.StoreID); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = connection.Exec(context.Background(), `DELETE FROM wallet.store_wallets WHERE store_id=$1 AND wallet_id=$2`, probeStoreID, keys.WalletID)
		_, _ = connection.Exec(context.Background(), `DELETE FROM merchant.stores WHERE id=$1`, probeStoreID)
	}()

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
	var isolation string
	if err = transaction.QueryRow(ctx, `SELECT pg_is_in_recovery(),current_setting('transaction_isolation')`).Scan(&recovery, &isolation); err != nil {
		t.Fatal(err)
	}
	if recovery || isolation != "serializable" {
		t.Fatalf("candidate A17 is not current-primary SERIALIZABLE: recovery=%v isolation=%s", recovery, isolation)
	}
	exactPaidAssertStoreWalletCatalogA17V1(t, ctx, transaction)
	if _, err = scanExactPaidWalletRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidWalletRawQueryCandidateA11V1, keys.WalletID)); err != nil {
		t.Fatal(err)
	}
	if _, err = scanExactPaidWalletComplianceRawCandidateA11V1(transaction.QueryRow(ctx, exactPaidWalletComplianceRawQueryCandidateA11V1, keys.WalletID)); err != nil {
		t.Fatal(err)
	}
	_, err = scanExactPaidStoreWalletRawCandidateA16V1(transaction.QueryRow(ctx, exactPaidStoreWalletRawQueryCandidateA16V1, probeStoreID, keys.WalletID))
	if !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("candidate A17 missing StoreWallet pair did not fail closed: %v", err)
	}
	exactPaidAssertStoreWalletPredicateLockCandidateA17V1(t, ctx, transaction)
	exactPaidAssertStoreWalletInsertBlockedByWalletFKCandidateA17V1(t, ctx, dsn, probeStoreID, keys.WalletID)
	if err = transaction.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	closed = true

	if _, err = connection.Exec(ctx, `INSERT INTO wallet.store_wallets(store_id,wallet_id,status) VALUES($1,$2,'ACTIVE')`, probeStoreID, keys.WalletID); err != nil {
		t.Fatalf("candidate A17 exact-pair INSERT did not succeed after Wallet release: %v", err)
	}
	var mappingCount, allocationCount, paidOutboxCount, holdCount int
	if err = connection.QueryRow(ctx, `SELECT
  (SELECT count(*)::integer FROM wallet.store_wallets WHERE store_id=$1 AND wallet_id=$2 AND status='ACTIVE'),
  (SELECT count(*)::integer FROM payments.payment_allocations),
  (SELECT count(*)::integer FROM infra.outbox_events WHERE event_type='payment.paid'),
  (SELECT count(*)::integer FROM fulfillment.holds)`, probeStoreID, keys.WalletID).Scan(&mappingCount, &allocationCount, &paidOutboxCount, &holdCount); err != nil {
		t.Fatal(err)
	}
	if mappingCount != 1 || allocationCount != 0 || paidOutboxCount != 0 || holdCount != 0 {
		t.Fatalf("candidate A17 release/zero-authority proof drifted: mapping=%d allocations=%d paid_outbox=%d holds=%d", mappingCount, allocationCount, paidOutboxCount, holdCount)
	}
	if _, err = connection.Exec(ctx, `DELETE FROM wallet.store_wallets WHERE store_id=$1 AND wallet_id=$2`, probeStoreID, keys.WalletID); err != nil {
		t.Fatal(err)
	}
	if _, err = connection.Exec(ctx, `DELETE FROM merchant.stores WHERE id=$1`, probeStoreID); err != nil {
		t.Fatal(err)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_STORE_WALLET_WRITER_SURFACE_A17_PG16_OK|1")
}
