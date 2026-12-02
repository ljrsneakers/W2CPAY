# M55 ACK whole-row immutable guard-only design

Status: safe independent design candidate; no migration or grant is created.
It does not repair M34/M45 lock order and does not activate the matcher.

## Schema-54 writer audit

`fulfillment.acknowledge_v1` locks a Hold and creates ACK only from
`HOLD_PENDING`. Once state is `ACKNOWLEDGED`, an exact idempotent replay returns
without UPDATE; mismatched replay raises. `process_hold_timeouts_v1` selects and
updates only `HOLD_PENDING`. M45 containment also updates only `HOLD_PENDING` and
classifies ACK as `ACKNOWLEDGED_EXTERNAL_ACTION_REQUIRED`.

Paid delivery binding occurs before acknowledgement is accepted: acknowledge
requires the Hold's delivery binding and a PROCESSING/DELIVERED delivery. No
reviewed normal flow needs to populate delivery identity after ACK.

The incompatible writer is M34
`fulfillment.sync_invoice_manual_review_v1`: PAID→MANUAL_REVIEW updates both
`HOLD_PENDING` and `ACKNOWLEDGED` to `MANUAL_REVIEW`. A whole-row guard makes
the ACK branch raise `23514`, rolling back the complete Invoice transaction.
This is intentional fail-closed behavior. It can make post-paid reconciliation
of an acknowledged Invoice unavailable, but it preserves the external fact.

## Exact guard semantics

The row trigger is BEFORE UPDATE OR DELETE:

```plpgsql
IF TG_OP='DELETE' AND OLD.state='ACKNOWLEDGED' THEN
  RAISE EXCEPTION USING ERRCODE='23514';
END IF;
IF TG_OP='UPDATE' AND OLD.state='ACKNOWLEDGED'
   AND NEW IS DISTINCT FROM OLD THEN
  RAISE EXCEPTION USING ERRCODE='23514';
END IF;
RETURN CASE WHEN TG_OP='DELETE' THEN OLD ELSE NEW END;
```

This is deliberately whole-row, including `updated_at`, `version`, binding,
merchant response and evidence columns. A byte-identical no-op UPDATE may pass;
it creates no changed fact. Non-ACK rows retain existing behavior.

A separate BEFORE TRUNCATE statement trigger performs:

```plpgsql
IF EXISTS (SELECT 1 FROM fulfillment.holds WHERE state='ACKNOWLEDGED') THEN
  RAISE EXCEPTION USING ERRCODE='23514';
END IF;
```

This prevents erasing ACK history. Allowing TRUNCATE when no ACK exists does not
claim general Hold deletion is safe; existing backup/restore and operational
policy may impose a stricter no-TRUNCATE rule. The guard's narrow guarantee is
that ACK evidence cannot be removed.

Both functions are owner-controlled trigger functions with PUBLIC and runtime
EXECUTE revoked. Trigger execution remains database-owned. No runtime role gets
new table DML.

## Known fail-closed interaction

The old M34 trigger remains. For an ACK Hold, its attempted downgrade is rejected
and the surrounding PAID→MANUAL_REVIEW transaction rolls back with `23514`.
Callers must not translate that error into reconciliation success. The Invoice,
Finding, Outbox and Hold remain at their pre-transaction facts.

For `HOLD_PENDING`, old M34 behavior remains unchanged, including its unresolved
lock-order problem. This guard-only unit must never be described as the M55
Owner Command prerequisite or lock-order fix.

## Restore and downgrade

No new data relation or Restore Manifest domain is needed; the Hold row already
belongs to existing restore evidence. A future guard migration updates schema
version wiring and adds restore verification that every ACK row satisfies its
existing state CHECK and remains fingerprint-identical across restore.

Down migration must refuse with SQLSTATE `55000` when any ACK row exists. Even
with zero current ACK rows, restoring the known M34 downgrade for future ACKs is
unsafe; production policy should make this migration unconditionally
irreversible. A laboratory-only reverse script may remove triggers only on an
empty disposable database and must not be shipped as production rollback.

## Required evidence before migration

Fresh and upgrade PG16; ACK creation; exact replay; mismatch replay; whole-row
field-by-field UPDATE rejection; DELETE rejection; TRUNCATE rejection with ACK;
non-ACK regression; M34 ACK downgrade transaction rollback; M29 acknowledged
reconciliation expected-failure test; M45 ACK classification regression; ACL;
restore round trip; and unchanged M52 `55000` stub.

