# BLOCKED discovery recovery threat model and H1 gates

This document defines the minimum fail-closed contract for recovering a TRON
discovery cohort from `BLOCKED`. Recovery is a safety decision, not a database
repair convenience. It must never manufacture a chain fact, mark an invoice
paid, release fulfillment, or erase the evidence that caused `BLOCKED`.

## Protected facts

The following facts are append-only and form the recovery incident:

- the original promotion, lease generation, blocked reason and conflicting
  block/event evidence;
- the last accepted block number, hash and parent hash (the old anchor);
- Provider A/B manifests, endpoint configuration versions, credential refs and
  production-acceptance attestation active when the incident was observed;
- every transaction, payment allocation, invoice transition, webhook delivery,
  fulfillment ACK and activation-impact assessment in the affected interval;
- requester, investigator, approver and executor identities and evidence.

No recovery capability may `UPDATE`, `DELETE` or `TRUNCATE` these facts. A new
generation links to them by immutable identifiers and SHA-256 digests.

## H1 authorization and freshness gates

A recovery may execute only when all of these conditions are true in the same
database transaction:

1. The referenced incident is still `BLOCKED`; its incident ID, promotion ID,
   lease generation, evidence digest and old anchor exactly match the request.
2. The request is unexpired and belongs to the current recovery generation.
   Approval and execution are one-shot. Terminal requests cannot be reopened.
3. Requester, investigator, approver and executor have distinct database LOGINs
   **and distinct accountable actor/operator identity digests**. Merely changing
   role or LOGIN for the same person is not separation of duties. Evidence and
   idempotency digests are also distinct.
4. A fresh, bounded, post-incident replay from both independently accepted
   Providers covers the configured rewind through a solidified head. Its range,
   ordered block/header/event root, A/B observations and proposed new anchor are
   bound to the request. The new anchor must descend continuously from the
   approved common ancestor. An old root or anchor cannot authorize a later
   generation.
5. Production Provider Acceptance is currently valid and is bound by
   attestation ID, validity window, A/B legal/controller identities, network and
   cloud ownership evidence, backend implementation, endpoint/config versions,
   credential refs and collector/aggregator/promoter slot bindings. Two labels
   for one upstream or control plane are not independent.
6. There is no unresolved conflict, reorganization, source drift, activation
   revocation or provider-health failure in the replay range. A new observation
   after approval invalidates approval and requires a new generation.
7. Affected-payment containment is complete for the exact incident and range.
   Every ambiguous transaction/invoice is held for manual review; paid Webhook
   outboxes cannot be resurrected; delivered-but-unacknowledged and acknowledged
   fulfillment actions are recorded as external-action risks. Zero unassessed
   revocations and zero unresolved impacts are required.
8. Database disposition is `LIVE`, schema is clean and the release/activation
   gates are current. Restore candidates and isolated DR drills cannot execute a
   discovery recovery.

Execution may append a new recovery decision and create a new cursor generation.
It must report and enforce `payments_changed=false`, `invoices_changed=false`,
`fulfillment_changed=false`, and `historical_evidence_changed=false`.

## Concurrency boundary

The database, not a shell script, owns concurrency safety. Request creation,
approval/execution, promotion and activation/revocation take transaction-scoped
locks in one documented order. At most one non-terminal request may exist for an
incident and at most one recovery execution may change a cohort generation.
Execution re-reads every fingerprint after taking the lock. A concurrent
promotion, new conflict, activation revocation, containment change, or second
recovery must cause serialization or a fail-closed fingerprint mismatch.

## Required negative tests

The release suite must prove rejection of:

- altered/deleted conflict history and direct status/cursor updates;
- one human or operator digest using multiple LOGINs or roles;
- requester evidence reused by investigator/approver/executor;
- expired requests, previous-generation approvals, old anchors, old replay roots
  and a valid signature copied to a different incident;
- two concurrent requests/executions and recovery racing normal promotion;
- A/B sharing an operator, legal controller, ASN/egress, cloud account, backend,
  credential, endpoint, DSN or slot binding;
- incomplete replay, discontinuous parent hash, non-solidified head, pagination
  gaps, changed replay data and a reorganization arriving after approval;
- any ambiguous or unassessed payment, pending activation impact, revocation,
  fulfillment hold, delivered-unacknowledged delivery, or external action lacking
  an explicit containment record;
- execution on a restore candidate/DR drill, dirty schema, stale activation or
  stale Provider Acceptance;
- any recovery path that updates transactions, allocations, invoice/payment
  status, Webhook/fulfillment state, or deletes provenance.

Tests must include real concurrent PostgreSQL sessions; sequential calls are not
evidence of race safety. External Provider independence remains an operational
attestation backed by independently reviewed evidence and cannot be proven from
Compose names, URLs, or database rows alone.

## Operational result

`APPROVED` means only that a new discovery generation may retry collection and
normal promotion validation. It does not mean that the disputed transfer is
true, that an invoice is paid, or that fulfillment may resume. Any subsequent
conflict returns the cohort to `BLOCKED` and starts a new incident/generation.
