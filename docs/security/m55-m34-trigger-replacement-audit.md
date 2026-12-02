# M55 M34 trigger replacement audit

Status: design audit only. No migration, runtime function, trigger, grant, or test has been changed.

## Finding

M34 `trg_invoice_sync_fulfillment_manual_review` is incompatible with the M55/M45 lock and irreversibility contract. It is an ordinary row-level `AFTER UPDATE OF status` trigger on `payments.invoices` and immediately updates `fulfillment.holds` whenever `PAID -> MANUAL_REVIEW` (M34 lines 131-150). That creates two defects:

1. The hold is locked/updated during the invoice statement, before an M55 owner command can finish the required attempts -> deliveries -> paid outbox -> corrective outbox -> hold suffix.
2. Its predicate updates holds in both `HOLD_PENDING` and `ACKNOWLEDGED` (lines 136-139). Rewriting `ACKNOWLEDGED` to `MANUAL_REVIEW` destroys an irreversible merchant acknowledgement fact.

M45 already uses the safer state predicate: approval changes only `HOLD_PENDING` holds and leaves `ACKNOWLEDGED` untouched (M45 line 89). M29, however, currently relies on the M34 invoice trigger for its hold side effect because `process_paid_reconciliation_v1` never directly updates `fulfillment.holds`.

## Exact existing dependency graph

### M34 trigger and function

- Trigger: `fulfillment.trg_invoice_sync_fulfillment_manual_review` is actually named `trg_invoice_sync_fulfillment_manual_review` on `payments.invoices`; it fires after every update statement naming `status`, although the function acts only for `OLD.status='PAID'` and `NEW.status='MANUAL_REVIEW'`.
- Function: `fulfillment.sync_invoice_manual_review_v1()` is `SECURITY DEFINER`, owned by `w2cpay_table_owner`, and fixes its search path to `pg_catalog,fulfillment,audit,pg_temp`.
- Side effects: one hold update, then one `audit.audit_logs` insert. The audit exists only when the update found a hold in `HOLD_PENDING` or `ACKNOWLEDGED`.
- Function ACL: M34 revokes `PUBLIC` execute from every function in schema `fulfillment` (line 296). It grants runtime execute only on `acknowledge_v1` to `w2cpay_api` and `process_hold_timeouts_v1` to `w2cpay_worker` (lines 297-300). No runtime role is intended to call the sync function directly; it executes through the table-owner trigger.
- Table ACL: API and worker receive no direct hold-table DML. Read access is granted only to readonly/backup roles. SQL040 lines 9-27 enforce this boundary.

### M29 reconciliation

`payments.process_paid_reconciliation_v1` owns the complete case/finding/invoice/history/outbox transition. Relevant order inside one candidate is:

1. scan-state `FOR UPDATE` (M29 lines 3089-3092);
2. candidate invoice `FOR UPDATE ... SKIP LOCKED` (lines 3128-3197);
3. existing open case `FOR UPDATE` (lines 3499-3504);
4. original paid outbox `FOR UPDATE` (lines 3536-3544 or 3592-3602);
5. create/reuse case and insert immutable finding;
6. dead-letter an unpublished paid outbox (lines 3851-3897);
7. update invoice to `MANUAL_REVIEW` (lines 3899-3905), which synchronously invokes the M34 hold-mutating trigger;
8. append exact history and insert exact `payment.manual_review` outbox (lines 3912-3960).

Thus the current effective suffix is paid outbox -> invoice-trigger hold -> corrective outbox. M55 requires corrective outbox before hold, so retaining the mutating trigger cannot satisfy the common order.

M29 deferred constraint trigger `ct_assert_paid_reconciliation_invoice` requires the exact case/finding/history/corrective-outbox bundle by commit (M29 lines 2735-2996 and 4248-4276). It does not currently assert fulfillment-hold disposition. Replacing M34 therefore also requires adding a hold assertion; merely deleting the trigger silently removes a safety invariant.

### M45 approval

`chain.approve_revoked_activation_impact_v1` is a table-owner `SECURITY DEFINER` function executable only by `w2cpay_activation_impact_approver` (M45 lines 81-92 and 109-114). It:

1. resolves the active approver principal and locks the assessment `FOR UPDATE`;
2. terminalizes active paid delivery attempts;
3. disables eligible paid deliveries;
4. dead-letters unpublished paid outbox rows;
5. moves only `HOLD_PENDING` holds to `MANUAL_REVIEW`;
6. makes the assessment terminal and appends audit.

It does not update invoice status, so the M34 invoice trigger does not fire during M45 approval. The conflict arises when a later/combined M29/M55 invoice transition executes while composing the same resources.

## Minimal compatible replacement

The smallest safe schema change keeps the existing table and public object names but changes the trigger from a mutator into a deferred assertion.

1. Drop `trg_invoice_sync_fulfillment_manual_review` before replacing its function.
2. `CREATE OR REPLACE FUNCTION fulfillment.sync_invoice_manual_review_v1()` with an assertion-only `SECURITY DEFINER` body. Keeping the signature/name preserves function identity, owner, and its already-closed ACL; explicitly reassert owner, `REVOKE ALL ... FROM PUBLIC`, fixed search path, row security, and function configuration in the migration so privilege drift cannot hide.
3. Recreate `trg_invoice_sync_fulfillment_manual_review` as a `CONSTRAINT TRIGGER AFTER UPDATE ON payments.invoices DEFERRABLE INITIALLY DEFERRED`, restricted by a `WHEN` clause to `OLD.status='PAID' AND NEW.status='MANUAL_REVIEW'`.
4. Move the hold update and `fulfillment.invoice_manual_review` audit insert into the M55/M29 owner command, after attempts, deliveries, and both relevant outbox rows have been locked/created, and while the hold is locked `FOR UPDATE`.
5. Owner command rule: `HOLD_PENDING -> MANUAL_REVIEW`; `ACKNOWLEDGED -> ACKNOWLEDGED` exactly; an already `MANUAL_REVIEW` hold is an idempotent no-op. No other final state is accepted.
6. The deferred assertion verifies the complete owner-produced bundle at commit: current invoice generation has its exact immutable finding, case, history and `payment.manual_review` outbox; exactly one hold exists for a previously paid invoice; and the hold disposition matches immutable finding/case evidence. For an acknowledged hold, the evidence must record `ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED` and the bound ACK identity/version; for an unacknowledged hold, the final state must be `MANUAL_REVIEW` with matching audit evidence.

An assertion-only trigger is preferable to deleting the trigger entirely: it retains a database backstop against table-owner code that updates the invoice but omits or corrupts the fulfillment disposition. An ordinary immediate assertion is insufficient because M29 inserts history/outbox after the invoice update; it must be deferred to transaction end.

### Required owner-command sequence

```text
candidate authority and invoice locks
-> active webhook.delivery_attempts FOR UPDATE, stable id order
-> webhook.deliveries FOR UPDATE, stable id order
-> original payment.paid infra.outbox_events FOR UPDATE
-> create-or-get exact payment.manual_review outbox for resulting invoice version
-> fulfillment.holds FOR UPDATE
-> insert/verify case and finding, update invoice, append history
-> apply HOLD_PENDING -> MANUAL_REVIEW or preserve ACKNOWLEDGED
-> append exact hold/audit evidence
-> deferred M29 and replacement-M34 assertions
-> COMMIT
```

The implementation may order non-locking inserts differently only if it never acquires an earlier suffix relation after locking the hold. All `40001` and `40P01` errors retry the entire transaction.

## Compatibility requirements

### Hold evidence

The current M29 finding schema records only coarse `paid_outbox_may_have_escaped`; it does not bind prior/final hold state, hold ID/version, ACK ID, delivery ID, processing result, or the required containment action. The future M55 finding/evidence contract must add those immutable values or another exact digest derived by the existing builder/recompute pattern. A free-form `risk_snapshot` flag alone is not enough unless M29's assertion recomputes and verifies it.

### Audit

The old trigger writes action `fulfillment.invoice_manual_review`, resource type `FULFILLMENT_HOLD`, prior invoice status, final hold/invoice state, reason, and timestamp. The owner command should retain that action and semantic payload for unacknowledged holds so reporting does not fork. For acknowledged holds it must append a distinct immutable action such as `fulfillment.acknowledged_external_action_required`; it must not falsify an old-data transition from `ACKNOWLEDGED` to `MANUAL_REVIEW`.

### ACL and ownership

- Do not grant execute on the replacement trigger function to API, worker, watcher, reconciler, activation assessor, or activation approver roles.
- Runtime entry remains a narrowly granted owner-controlled `SECURITY DEFINER` function with explicit `session_user`/membership checks, fixed `search_path`, and `row_security=on` where tenant relations are read.
- Do not grant direct DML on `fulfillment.holds`, reconciliation findings, history, or outbox to runtime roles.
- The M45 approver grant and M34 ACK/timeout grants remain unchanged.
- Because trigger functions run as their owner, changing ownership away from `w2cpay_table_owner` can break access or broaden authority and must be tested explicitly.

## Down-migration risks

1. M34 down currently unconditionally drops the named trigger and function before dropping bind/create functions, ACK/timeout functions, the holds table, and schema (M34 down lines 29-38). Retaining the original names/signature keeps this path structurally compatible.
2. An M55 down migration must first drop the deferred replacement trigger, restore the exact M34 function body, and recreate the original ordinary `AFTER UPDATE OF status` trigger before M34 itself can be rolled down. Otherwise M34 down may succeed structurally but an intermediate schema version has no expected synchronization behavior.
3. Restoring the old M34 body reintroduces ACK downgrade. Rollback must be refused once any M55 finding/containment fact, preserved acknowledged hold, or M55-produced audit/outbox generation exists. This is a semantic/data rollback barrier, not solvable by recreating SQL objects.
4. If a replacement function is renamed instead of preserving `sync_invoice_manual_review_v1()`, M34 down will fail on its hard-coded `DROP FUNCTION`. A compatibility down must restore the old name before delegation.
5. Recreating the trigger changes its trigger OID. No code should persist trigger OIDs; tests and restore verification must identify it by relation/name/function/definition.
6. A deferred trigger can leave queued events that PostgreSQL expects to execute at commit. Migration DDL must be performed with no concurrent M29/M55 writer transactions and should use the project's migration lock/drain procedure.
7. M46/M47 restore domains include `fulfillment.holds`. A rollback that changes hold meaning without updating restore validation can accept a snapshot whose ACK semantics the restored schema will later destroy.

## Existing tests affected

| Test/component | Current dependency | Required change/addition |
|---|---|---|
| `tests/sql/040_fulfillment_ack_boundary.sql` | Lines 60-63 require only that the old trigger name exists. | Keep the name, but strengthen the test to require `tgconstraint<>0`, deferrability/initially-deferred, the assertion function identity, no hold `UPDATE` in its body, and closed execute ACL. Existing ACK and timeout ACL assertions must continue passing. |
| `tests/sql/034_paid_payment_reconciliation_security.sql` | Exercises every paid outbox state and M29 transition but does not assert `fulfillment.holds`. | Fixtures after M34 need a paid hold. Add assertions for `HOLD_PENDING -> MANUAL_REVIEW`, preserved `ACKNOWLEDGED`, exact hold audit, rollback on missing/mismatched disposition, and no lock after hold. Legacy `process_paid_reconciliation_v1` cannot remain active unless updated to perform the explicit hold step. |
| `tests/sql/051_activation_retroactive_impact.sql` | Verifies M45 approval classifications/counts. | Assert acknowledged holds remain byte/column identical and that only pending holds become manual review. Confirm replacement invoice trigger does not fire because M45 does not update invoices. |
| `tests/sql/052_activation_containment_fence.sql` | Verifies contained paid delivery/outbox resurrection fences. | Add coexistence checks for the replacement deferred assertion and ensure M45 direct hold containment remains valid without an invoice transition. |
| `tests/deploy/verify-activation-impact-concurrency.ps1` | Concurrently invokes M45 approval. | Add concurrent M55/M29 invoice reconciliation versus ACK and approval sessions; require no deadlock under the canonical order and whole-transaction retry on `40001/40P01`. |
| `tests/security/m55-global-lock-contract.ps1` | Statically checks relation/order anchors. | Require corrective outbox before hold, forbid hold-mutating invoice trigger bodies, and verify the replacement is deferred/assertion-only. |
| `tests/sql/046`/`047` restore verification and later fingerprint tests | Treat fulfillment holds as a restore/fingerprint domain. | Add preserved-ACK and M55 hold-evidence validation; update any schema fingerprint that includes trigger/function definitions. Row-only fingerprints should remain unchanged. |
| `internal/paymentreconcilerpg` | Calls only `payments.process_paid_reconciliation_v1(integer)`. | If the database entry point is versioned/replaced, update query and SQL-mock expectation together. No runtime direct hold DML should be introduced. |
| `internal/fulfillmentackpg` and fulfillment ACK unit tests | Depend on `fulfillment.acknowledge_v1`, not the sync trigger. | Function signature and response contract remain unchanged; add race integration coverage for ACK winning before M55 hold lock and M55 observing/preserving it. |
| payment contract fixtures | Treat acknowledged delivery as an irreversible external effect. | Update any expectation that equates “fulfillment hold required” with rewriting an `ACKNOWLEDGED` hold; invoice manual review and preserved ACK must coexist. |

## Required new two-session tests

1. Session A locks attempts/deliveries/outbox then pauses; Session B ACKs the hold. After A resumes it must lock the hold, observe `ACKNOWLEDGED`, preserve every ACK column/version, and commit `ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED` evidence.
2. Session B ACKs first and commits; Session A performs reconciliation and must preserve ACK without waiting on or reacquiring an earlier relation.
3. Session A reconciles an unacknowledged hold; Session B attempts ACK. One serialization order wins; the loser returns manual-review/stale state or retries, never overwrites the terminal hold.
4. Concurrent M45 approval and M55 reconciliation for the same invoice converge without relation-order inversion. Both terminal results must be idempotently compatible.
5. Force an exception after invoice update but before commit. Deferred assertions and transaction rollback must leave invoice, finding, history, both outbox rows, hold, and audit unchanged.
6. Direct table-owner PAID -> MANUAL_REVIEW update without the owner bundle must fail at deferred-trigger execution on commit.

## Final recommendation

Replace the M34 mutating trigger before enabling M55. Preserve its name and function signature for migration compatibility, but make it an initially deferred assertion-only constraint trigger. Move the hold mutation and audit into the single M55/M29 owner command at the end of the shared M45 suffix, allow only `HOLD_PENDING -> MANUAL_REVIEW`, and preserve `ACKNOWLEDGED` as immutable external-effect evidence. Activation must remain blocked until the legacy M29 path, M45 coexistence, ACL, rollback barrier, restore checks, and the two-session race suite all enforce that contract.
