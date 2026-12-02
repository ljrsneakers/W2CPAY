# Finality activation fence candidate

This directory is an isolated Schema54 experiment for the H1 finality trust
boundary. It is not a production migration and it grants no capability to any
W2CPAY runtime or provisioner role.

The frozen acceptance contract is
`docs/security/h1-finality-activation-fence-acceptance-contract-20260804.md`
with SHA-256:

```text
3a3e05284265926a1b3b1cacf0bcde30e608a88eb7652a1c89d78278a14f1650
```

## Candidate boundary

`candidate.sql` models only the database half of the proposed fence:

- an immutable, preverified external independence receipt;
- exact two-source activation/evidence binding;
- a singleton shared/exclusive trust fence;
- settlement and outbound admission under the shared fence;
- unified invalidation and bounded effect containment under the exclusive
  fence;
- fenced late contradictory evidence;
- natural-expiry denial that holds unpublished effects and records published
  or acknowledged external risk;
- immutable provenance, invalidation, admission, denial, and history records;
- no schema usage, table access, sequence access, or function execution for
  `PUBLIC` or any existing `w2cpay_*` role.

Invalidation IDs are normalized anchors in this experiment:

- `ACTIVATION` and `EXTERNAL_RECEIPT` use `external_receipts.id`;
- `FINALITY_DECISION` uses `finality_facts.decision_id`;
- manifest, principal, collector-binding, group, provider, and endpoint causes
  use the immutable `source_states.id` that binds the affected source snapshot.

`outbound_admit_v1` returns an explicit `result_authorized` flag. A replay is
readback only and always returns `result_authorized=false`; it never authorizes
a second send.

All sanctioned settlement, invalidation, late-contradiction, and outbound
writers require PostgreSQL `READ COMMITTED`. Repeatable Read and Serializable
are rejected with SQLSTATE `55000`, because an old MVCC snapshot could omit an
effect that committed while an exclusive fence waiter was blocked. Concurrent
settlement calls using the same idempotency key use a nonblocking transaction
advisory lock; SQLSTATE `40001` means retry the whole transaction.

`PUBLISH` is the irreversible external-effect boundary. A future production
sender must call it inside the same database transaction whose shared fence is
held across the bounded network attempt, and commit only after the attempt has
crossed that boundary. The merchant-facing delivery ID remains mandatory for
unknown-commit deduplication. Calling `PUBLISH`, committing, and only then
sending would create a lost-delivery window and is outside this candidate's
accepted protocol.

## Deliberate non-claims

The candidate cannot mint an external verification receipt, activate
production, or backfill historical provenance. Those entry points raise
SQLSTATE `55000`. PostgreSQL does not verify DNS, ASN, cloud-account ownership,
reviewer signatures, credential administration, billing control, or live
deployment topology. Consequently a passing SQL suite must still print:

```text
H1_EXTERNAL_ADMISSION_UNSATISFIED|signature_verifier=ABSENT|live_deployment_gate=ABSENT
H1_STATUS=OPEN
```

Production remains capped at Schema54. This directory must not create migration
56, change `ReleaseSchemaMax`, or modify any production catalog object.

## Test execution

Run from the repository root on a host with Docker:

```powershell
$env:W2CPAY_RUN_FINALITY_ACTIVATION_FENCE_CANDIDATE = `
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_PG16_FIXTURE'
pwsh -NoProfile -File tests/candidates/finality_activation_fence/run.ps1
Remove-Item Env:W2CPAY_RUN_FINALITY_ACTIVATION_FENCE_CANDIDATE
```

The runner applies production migrations 1 through 54, creates the candidate
schema, executes static/sequential/concurrency tests, compares production
catalog fingerprints, and uses exactly one labeled PostgreSQL 16 fixture. Its
`finally` cleanup removes only resources owned by the random exact run label
and fails if any owned container, network, volume, or image remains.
