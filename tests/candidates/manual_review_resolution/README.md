# M5 manual-review no-valid-payment candidate

Status: **capability disabled / not deployable / not a payment-state closure**.

This directory is an isolated review overlay for a disposable exact Schema54
database. It does not modify `migrations/`, production grants, runtime wiring,
compiled descriptors, or Schema56 freeze material.

## Why the mutation is disabled

Schema54 does not expose a shared online fence or one acyclic lock order across
the relevant money writers:

- V3 promotion reaches the asset before a transaction (`asset -> tx`);
- V28 matching reaches a transaction before the asset, then wallet, intent,
  invoice and reservation (`tx -> advisory -> asset -> wallet -> intent ->
  invoice -> reservation`).

A manual resolver cannot join both live paths without either a deadlock edge or
a check/commit race. Accordingly,
`payments.resolve_manual_review_no_valid_payment_v2` is a state-owner-owned
`SECURITY DEFINER` function which always raises SQLSTATE `55000`, performs no
DML, consumes no Step-up grant and has no runtime `EXECUTE` grant. This is a
double gate: fixed default rejection plus ACL isolation.

## What the overlay does provide

`manual_review_no_valid_payment_proposals_v2` is append-only offline proposal
evidence with no database writer granted to a runtime or the state owner. The
read-only validator checks structural bindings including:

- expected `invoice_version`, active zero-funded `MANUAL_REVIEW`, and tenant
  binding;
- an unconditional anti-join against every V29 reconciliation finding by both
  `invoice_id` and `manual_review_case_id`;
- all four received/confirmed amount fields equal zero and no active
  `PROVISIONAL`/`CONFIRMED` allocation;
- identical A/B manifests and events, with the terminal timestamp parsed from
  the manifest and strictly later than `matching_until`;
- Invoice, cursor, aggregation, promotion and both observations bound to one
  exact ChainAsset and one identical scan range; cross-asset/cross-window
  evidence splicing is rejected;
- COMMITTED aggregation, PROMOTED provenance, exact activation binding, no
  activation revocation, and no active V39/V49 recovery;
- watcher cursor progress, late candidate facts and pending finality work;
- target status derived only from original cancellation validity and
  `expires_at` (the caller supplies no target state).

Even when these checks pass, the result is `STRUCTURAL_ONLY /
NOT_AUTHORIZATION`, never `VALIDATED`. The proposal currently contains
self-reported checkpoint/snapshot digests and does not yet prove the complete
target fingerprint, every checkpoint link, recovery-impact closure, or a
consumer-side matcher anti-join. It must not be used to authorize state change.

## Missing work before any activation

1. Introduce one audited common fence and global lock order consumed by V3
   promotion, V28/current cumulative matching and M5.
2. Add an authoritative A/B evidence builder which derives, rather than accepts,
   checkpoint roots, target fingerprints and recovery-impact closure.
3. Add a durable resolution fact consumed by every matcher/cumulative writer;
   later chain evidence must atomically reopen `MANUAL_REVIEW`.
4. Compose V16 hash-only Step-up consumption, expected-version fencing,
   idempotent receipt/replay, history, resolution, Audit and required outbox in
   one transaction.
5. Red-team concurrency, recovery, late-evidence and replay behavior before a
   separate migration publishes any runtime capability.

## Disposable test

The runner applies migrations `000001..000054` to one PostgreSQL 16 fixture,
applies this overlay, verifies the permanent `55000` gate, ACLs, zero side
effects, all non-owner role ACLs, a real cross-asset splice rejection,
fail-closed validator predicates and immutable update/delete/truncate triggers,
then removes the exactly labelled container, internal network and explicit data
volume.

```powershell
$env:W2CPAY_RUN_MANUAL_REVIEW_RESOLUTION_CANDIDATE = `
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_PG16_FIXTURE'
pwsh -NoProfile -File tests/candidates/manual_review_resolution/run.ps1
```

No “successful resolution”, Step-up replay, version-race or payment mutation is
tested because the online capability is intentionally absent. Treating those
tests as passing would misrepresent this candidate's safety.
