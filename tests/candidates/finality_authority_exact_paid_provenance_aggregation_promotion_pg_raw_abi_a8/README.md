# Exact-paid provenance/aggregation/promotion PostgreSQL raw ABI candidate A8

This is a new test-only candidate, not a previously approved A8. Earlier work
froze only the next semantic family name, its position after provider topology,
and its `FOR SHARE` mode. This candidate proposes the missing raw PostgreSQL
row ABI while leaving the complete loader and every production authority
unassigned.

Three separate literal queries preserve code-owned lock order. The first takes
only the already-locked transaction UUID and reads all eight physical
`chain.chain_discovery_transaction_provenance_v1` columns. The second takes
only the scanned provenance `aggregation_id` and reads all thirteen physical
`chain.chain_discovery_aggregations_v3` columns. The third takes only the
scanned aggregation `id` and reads the unique promotion for that aggregation,
including all nineteen physical `chain.chain_discovery_promotions_v1` columns.
Every query has a stable primary-key order and locks only its own relation
`FOR SHARE`.

The queries contain no join, CTE, `SELECT *`, status predicate, clock, caller
ID array, digest comparison or business classification. They do not decide
COMMITTED, PROMOTED, EXACT, recovery, activation validity, finality, payment
eligibility or fresh versus replay. Observations, manifests and activation
rows belong to later lock families and are not read here.

The managed proof creates one randomly named and labeled PostgreSQL 16 fixture
with an explicit data volume, applies migrations 000001 through 000054, and
reuses SQL069's real authoritative V3 path. Two collector logins, an aggregator
and a promoter use the released capability functions to create observations,
aggregation, promotion, transaction and EXACT provenance under a verified
production Activation. No trigger is disabled and no fact row is owner-forged.

In one current-primary SERIALIZABLE transaction the test first locks the full
transaction row through A5, then scans the chained 8/13/19-column A8 rows. It
checks catalog order/type/nullability, every physical cell and cross-row UUID,
refuses missing rows, and proves each share lock blocks a second session's
`FOR UPDATE`. The tested transaction is rolled back; the legal read-only
fixture remains unchanged until the test-owned PostgreSQL container and volume
are removed by the exact-run lifecycle cleanup.

This candidate assigns no BusinessRoot, loader, migration, role, grant,
command, runtime path, writer or production consumer. It does not yet prove the
A6/A7-to-A8 anti-splice chain in one integrated owner transaction. The complete
locked-facts SQL row ABI, production workflow authority and H1 remain open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_PROVENANCE_AGGREGATION_PROMOTION_RAW_ABI_A8_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_PROVENANCE_AGGREGATION_PROMOTION_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_provenance_aggregation_promotion_pg_raw_abi_a8/run.ps1
```
