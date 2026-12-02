# Schema54 selected-trigger neighborhood diagnostic (2026-08-03)

## Decision and scope

The one-shot diagnostic completed successfully as
**DIAGNOSTIC_CAPTURED_NOT_EVIDENCE / activation=none**. It is not Schema54
approval, not full-schema-closure evidence, and not production wiring. The
overall release remains **REJECT / UNWIRED**.

This diagnostic answered one narrow question left by Atomic B7.1: which
non-internal triggers exist on the four relations surrounding the 17 selected
trigger members?

## Frozen inputs

| Input | SHA-256 |
| --- | --- |
| `tests/sql/schema54_selected_trigger_neighborhood_diagnostic.sql` | `06C00FAD652961B4D8A5BC402788F9BCCD8068CB1EC379ACE9C3BCBFA7E3EB96` |
| `tests/approved/run_schema54_selected_trigger_neighborhood_diagnostic.ps1` | `61213AF2DDB6638006CDC5925C55FC8EF8C6831E304E79652164721BBC5A83FB` |
| migrations 001..054 collection, 54 up plus 54 down | `f10827c05129c069e5061293dc5d3160c249a429661b9f9f6e2d589038b897da` |
| 110-file read-only snapshot | `cd72a5b45a131f2c8c8e239b9db185c6904b121f192a24cac529e26938bbdb9c` |

The fixed runtime images were:

- PostgreSQL `postgres:16.14-alpine3.23` / `linux/amd64` /
  `sha256:42b8b8b29c8a4e933d88943e5b03001a78794905cf786e6e7634e9f2abd5a0d3`
- Migration reference `w2pay-v60-m55-reference-candidate:20260802-r1` /
  `linux/amd64` /
  `sha256:1b4962e9cf1ecc3a54d589ce3fbd9692bf852e70577fb562c8559c40671a8b67`

No image was built, tagged, or removed by the diagnostic.

## Captured result

- Run ID: `d2211713f798418e9c25e115ef8321ce`
- Process exit: `0`
- Wall clock: `25.2s`
- JSON bytes: `1883`
- JSON SHA-256: `1af146fdbe48f27c2a8a4ff131deab36c84991ee5ac0479914dc17449750863c`
- Server: PostgreSQL `160014`
- Schema: clean Schema54, primary/non-recovery
- Selected expected triggers: `17`
- Selected matched triggers: `17`
- Missing selected triggers: `0`
- Additional neighborhood triggers: `10`

The ten additional, enabled triggers were:

| Relation | Trigger | Function identity |
| --- | --- | --- |
| `infra.outbox_events` | `runtime_disposition_fence` | `infra.guard_money_path_disposition_v1()` |
| `infra.outbox_events` | `runtime_disposition_truncate_fence` | `infra.guard_money_path_disposition_v1()` |
| `payments.invoices` | `runtime_disposition_fence` | `infra.guard_money_path_disposition_v1()` |
| `payments.invoices` | `runtime_disposition_truncate_fence` | `infra.guard_money_path_disposition_v1()` |
| `payments.invoices` | `trg_invoices_guard_insert` | `payments.guard_invoice_insert()` |
| `payments.invoices` | `trg_invoices_initialize_aggregate` | `payments.initialize_invoice_aggregate()` |
| `payments.manual_review_cases` | `runtime_disposition_fence` | `infra.guard_money_path_disposition_v1()` |
| `payments.manual_review_cases` | `runtime_disposition_truncate_fence` | `infra.guard_money_path_disposition_v1()` |
| `payments.payment_reconciliation_findings` | `runtime_disposition_fence` | `infra.guard_money_path_disposition_v1()` |
| `payments.payment_reconciliation_findings` | `runtime_disposition_truncate_fence` | `infra.guard_money_path_disposition_v1()` |

Every captured `tgenabled` value was `O`.

## Consequence for the failed candidate

This result confirms the high-confidence static diagnosis of Atomic B7.1. Its
selected 17 triggers were present and correct, but its `trigger_extra=[]`
predicate treated ten pre-existing security triggers in the same relation
neighborhood as unauthorized extras. That predicate therefore rejected a clean
Schema54 database.

The correction must not silently expand the selected evidence membership.
Preserving the declared selected-75 ABI requires two distinct sets:

1. the existing 17 trigger members that contribute to the selected evidence;
2. an explicit 27-trigger ambient allowlist used only to reject unknown
   additional triggers on those four relations.

The ten ambient entries must be bound by relation, trigger name, enabled state,
and function identity. A new trigger, renamed trigger, disabled trigger, or
function-identity drift must still fail closed. This remains an identity
neighborhood control, not complete schema closure.

## Isolation and cleanup

The runner used one unpublished internal Docker network with test-only trust
authentication. It is explicitly not TLS evidence and is unsuitable for
production. The SQL transaction was `REPEATABLE READ READ ONLY` and rolled
back.

The runner reported zero containers, networks, volumes, and snapshot paths.
An independent root-side check then found zero exact-label resources, zero
prefix-matching resources, and no RunId snapshot directory. Both input hashes
remained unchanged after the run.
