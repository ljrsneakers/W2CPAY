# H1 V28 Exact-Paid Candidate Workflow Call-Chain Closure

Status: **A34-A46 candidate workflow call chain closed; production authority unassigned**

```text
EXACT_PAID_CANDIDATE_CHAIN_CLOSURE=A47_TEST_ONLY_A34_A46_WORKFLOW_CALL_CHAIN_CLOSED_PRODUCTION_UNASSIGNED_V1
EXACT_PAID_FINAL_LIFECYCLE_DRIVER=A46_TEST_ONLY_A43_INITIAL_A45_CONVERGENCE_SINGLE_OPAQUE_CONTINUATION_SURFACE_V1
EXACT_PAID_A44_STATUS=SUPERSEDED_BY_A45_A46
EXACT_PAID_SQL_SOURCE=UNASSIGNED
MIGRATION_SOURCE_APPROVAL=UNASSIGNED
RUNTIME_ROLE_IDENTITIES=UNASSIGNED
COORDINATOR_EXECUTABLE=UNASSIGNED
H1_AUTHORITATIVE_CONSUMPTION_JOIN=ABSENT
H1_PRODUCTION_WORKFLOW_AUTHORITY=ABSENT
H1_STATUS=OPEN
RELEASE_SCHEMA_MAX=54
```

## Closed candidate boundary

A34-A46 now form one reviewed, test-only Workflow call chain. A34 owns the
single exact/terminal `CompleteAndApply` response shape. A35-A37 bind the
owner-derived mechanics and raw projection. A38-A43 fix the literal facade row
ABI, explicit transaction finalization, process-owned invocation evidence and
one-shot response. A45 closes both fresh/replay convergence and repeated
commit-unknown head rotation. A46 is the final process lifecycle surface: a
zero continuation starts A43, while only an opaque sealed continuation may
enter A45.

A44 remains retained as reviewed evidence for the narrower replay-only step,
but it is superseded as the final lifecycle path by A45 and A46. No caller can
select fresh/replay, provide an invocation token or receipt digest, or trigger
an internal resolution loop. Every A46 call owns at most one A39 transaction.
Only UNKNOWN returns a continuation; an exact terminal response returns none.

## What this closure does not approve

Candidate closure does not assign the protected Invoice/effect-envelope
carriers, owner-derived producer, PostgreSQL locked-facts loader, SQL source,
Schema57 migration, production owner/runtime roles, grants, coordinator,
delivery wiring or deployment. It creates no LOGIN, role, grant, command,
runtime consumer or migration and does not raise the release ceiling.

The production facade and atomic cutover remain governed by
`h1-finality-authority-v28-exact-paid-sql-source-cutover-requirements-20260821.md`.
Any implementation or activation of those units requires a separate review
and authority decision. Candidate success must never be reported as production
Workflow authority or H1 closure.

## Validation contract

The A47 gate requires the exact A34-A46 candidate identities, the A46-only
final lifecycle surface, the A44 supersession marker, all existing managed
Schema54/PG16 candidate gates, the production nonactivation guards, absent
reserved migrations, `ReleaseSchemaMax=54`, and zero resources owned by the
test run after cleanup.
