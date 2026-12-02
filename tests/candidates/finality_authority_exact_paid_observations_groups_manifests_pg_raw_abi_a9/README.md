# Exact-paid observations/groups/manifests PostgreSQL raw ABI candidate A9

This is a new test-only candidate, not a previously approved A9. Earlier work
froze only the `observations-groups-manifests` family, its position after the
provenance/aggregation/promotion family, and its mixed lock modes. This
candidate proposes four literal PostgreSQL row queries while leaving the
complete loader and every production authority unassigned.

Observation A and B are separate 13-column queries because their order comes
from the aggregation semantic slots, not UUID or caller order. Both lock their
single row `FOR SHARE`. The two group UUIDs and two manifest UUIDs are derived
only from those scanned observations, deduplicated and sorted by code. The
16-column group query locks both exact rows `FOR SHARE`; the 12-column manifest
query locks both exact rows `FOR UPDATE`. Missing, duplicate, unsorted or
spliced derived sets fail closed.

The queries contain no join, CTE, subquery, `SELECT *`, status or expiry
predicate, clock, digest comparison or business classification. They do not
read revocations, production activation attestations or activation requests.
Those semantics are evaluated only after all ordered locks are retained; the
next family is manifest -> activation attestation -> activation request, and
must not reacquire a manifest lock.

The managed proof creates one randomly named and labeled PostgreSQL 16 fixture
with an explicit data volume, applies migrations 000001 through 000054, and
commits SQL069's legal authoritative V3 fixture. Collector A, collector B,
aggregator and promoter use released capability functions under a verified
production Activation. No trigger is disabled and no fact row is forged.

In one current-primary SERIALIZABLE transaction, the test retains the A5
transaction lock and all three A8 locks before acquiring the four A9 locks. It
checks catalog order/type/nullability, every physical cell and every derived
UUID, refuses incomplete and non-canonical sets, proves observation/group share
locks block `FOR UPDATE`, and proves manifest update locks block revocation FK
inserts. The transaction rolls back without changing the legal fixture.

This proves A8 -> A9 only. It does not fill the existing A6/A7 -> A8 integrated
anti-splice gap and assigns no BusinessRoot, loader, migration, role, grant,
command, runtime path, writer or production consumer. H1 remains open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_OBSERVATIONS_GROUPS_MANIFESTS_RAW_ABI_A9_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_OBSERVATIONS_GROUPS_MANIFESTS_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_observations_groups_manifests_pg_raw_abi_a9/run.ps1
```
