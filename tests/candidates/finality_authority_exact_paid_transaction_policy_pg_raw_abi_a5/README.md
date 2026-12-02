# Exact-paid transaction and finality-policy PostgreSQL raw ABI candidate A5

This test-only candidate freezes the physical observation immediately after
chain asset A4 in the V28 exact-paid lock order. Two separate literal queries
make the order explicit: the complete 35-column Schema54
`chain.blockchain_transactions` row is locked `FOR UPDATE`, then its complete
12-column `chain.chain_finality_policies` row is locked `FOR SHARE` through the
transaction's `chain_asset_id`.

The managed runner creates one randomly named, labeled PostgreSQL 16 fixture
with an explicit test-owned data volume, applies migrations 000001 through
000054, and uses one current-primary SERIALIZABLE transaction. It verifies
catalog order, type and nullability, seeds a committed test-only baseline,
then scans all 47 cells using native pgx/Go types in the tested transaction.
It proves both lock conflicts from a second session, rejects missing rows,
rolls the tested transaction back, explicitly deletes the baseline and proves
zero fixture rows. The lifecycle module removes every resource selected by the
exact run label.

The two observations are not joined or classified. This candidate assigns no
BusinessRoot, finality decision, provider, provenance, Invoice or payment
decision. It adds no loader, migration, role, grant, command, runtime path or
production consumer; the full locked-facts ABI and H1 remain open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_TRANSACTION_POLICY_RAW_ABI_A5_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_TRANSACTION_POLICY_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_transaction_policy_pg_raw_abi_a5/run.ps1
```
