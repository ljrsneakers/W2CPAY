# Exact-paid activation attestation/request PostgreSQL raw ABI candidate A10

This is a new test-only candidate, not a previously approved A10. Earlier work
froze only the `activation-attestation-and-request` family, its position after
all provider-manifest locks, and its `FOR UPDATE` mode. This candidate proposes
two literal PostgreSQL row queries while leaving the complete loader and every
production authority unassigned.

The first query accepts only the activation-attestation UUID on which retained
A8 provenance and promotion rows agree, scans all 14 physical attestation
columns, and locks that row `FOR UPDATE`. The second accepts only the scanned
attestation `request_id`, scans all 27 physical request columns, and locks that
row `FOR UPDATE`. The retained order is Manifest -> Attestation -> Request;
manifests are never reacquired.

Neither query contains a join, CTE, subquery, `SELECT *`, status or expiry
predicate, clock, revocation check, approval read, digest comparison or business
classification. Group/manifest mapping, evidence binding, validity, revocation,
independence, finality and payment eligibility are all post-lock semantics.

The managed proof creates one randomly named and labeled PostgreSQL 16 fixture
with an explicit data volume, applies migrations 000001 through 000054, and
commits SQL069's legal capability-generated graph. SQL049 requester, security
reviewer and operations approver capabilities create the production activation;
collector A/B, aggregator and promoter capabilities create its EXACT provenance.
No trigger is disabled and no authority fact is forged by the A10 runner.

One current-primary SERIALIZABLE transaction retains the existing A5
transaction root, all A8 rows and all A9 rows before locking Attestation then
Request. It verifies the 14/27-column catalogs and scans, rejects missing and
cross-slot spliced keys, proves both rows block a second session's `FOR UPDATE`,
proves retained manifests block a new FK-backed activation request, and proves
the attestation blocks a new FK-backed activation revocation. Every proof rolls
back and exact fixture counts remain unchanged.

This proves only the local A8 -> A9 -> A10 suffix. The current candidate does
not retain the complete A4 asset, A5 policy, A6 decision or A7 provider-topology
prefix, so it is not the complete M55 lock sequence. It assigns no BusinessRoot,
loader, migration, role, grant, command, runtime path, writer or production
consumer. H1 remains open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_ACTIVATION_ATTESTATION_REQUEST_RAW_ABI_A10_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_ACTIVATION_ATTESTATION_REQUEST_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_activation_attestation_request_pg_raw_abi_a10/run.ps1
```
