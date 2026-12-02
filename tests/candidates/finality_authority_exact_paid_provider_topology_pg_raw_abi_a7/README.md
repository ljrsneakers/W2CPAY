# Exact-paid provider topology PostgreSQL raw ABI candidate A7

This test-only candidate freezes only the three provider-configuration
observations that follow finality-decision A6 in the V28 exact-paid lock order.
The sole input is an already-locked finality decision UUID. Immutable selected
evidence derives provider-group identities, and its attestations derive provider
and endpoint identities; those scope-only subqueries do not freeze the evidence
or attestation row ABIs.

Three separate literal queries preserve the code-owned order: all complete
16-column `chain.chain_provider_groups` rows, then all complete 14-column
`chain.chain_providers` rows, then all complete 22-column
`chain.chain_provider_endpoints` rows. Each result is ordered by its UUID and
locked `FOR SHARE OF` only its outer configuration relation. Caller-supplied ID
arrays, clocks, status filters, freshness, quorum and payment decisions are not
accepted.

The managed runner creates one randomly named, labeled PostgreSQL 16 fixture
with an explicit test-owned data volume and applies migrations 000001 through
000054. It proves two selected identity topologies, all 52 cells per topology,
catalog order/type/nullability, A6-before-A7 lock order, missing-scope refusal,
and second-session update conflicts for each relation. The committed baseline
is a constraint-valid SATISFIED decision only because Schema54 requires selected
evidence to close that way; test-only manifest and collector bindings satisfy
the later Schema54 quorum trigger, with two exact disposable-cluster LOGINs
created and dropped solely to satisfy principal validation. None enters an A7 query or scan. The A7
queries do not filter or interpret the status. The tested transaction is rolled back, immutable fixture rows
are removed inside one locally trigger-suppressed disposable-superuser teardown, the remaining baseline
is deleted in reverse dependency order, and zero fixture rows are proved before
exact-run Docker cleanup.

This candidate does not interpret ACTIVE/config versions, evidence quorum,
trust independence, attestation freshness, finality status, fresh/replay or
payment authority. It assigns no BusinessRoot, loader, migration, role, grant,
command, runtime path or production consumer. The complete locked-facts ABI and
H1 remain open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_PROVIDER_TOPOLOGY_RAW_ABI_A7_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_PROVIDER_TOPOLOGY_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_provider_topology_pg_raw_abi_a7/run.ps1
```
