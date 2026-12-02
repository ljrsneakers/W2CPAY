# Exact-paid finality-decision PostgreSQL raw ABI candidate A6

This test-only candidate freezes only the physical finality-decision row that
follows transaction/policy A5 in the V28 exact-paid lock order. One literal
query projects all 12 Schema54 `chain.chain_finality_decisions` columns in
catalog order, looks up the sole frozen `finality:<id>` scope and locks the row
`FOR UPDATE`.

The managed runner creates one randomly named, labeled PostgreSQL 16 fixture
with an explicit test-owned data volume and applies migrations 000001 through
000054. It seeds a committed test-only PENDING decision, then uses one
current-primary SERIALIZABLE transaction to verify catalog order, type and
nullability, scan all 12 cells with native pgx/Go types, reject a missing row
and prove a second session's update is blocked. The tested transaction is
rolled back, the baseline is explicitly deleted and zero fixture rows are
proved before the exact-run lifecycle removes all Docker resources.

This raw observation does not evaluate status, quorum or payment authority.
Decision evidence, policy snapshots, attestations, providers and all later
families remain outside A6. It assigns no BusinessRoot, loader, migration,
role, grant, command, runtime path or production consumer; the full
locked-facts ABI and H1 remain open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_FINALITY_DECISION_RAW_ABI_A6_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_FINALITY_DECISION_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_finality_decision_pg_raw_abi_a6/run.ps1
```
