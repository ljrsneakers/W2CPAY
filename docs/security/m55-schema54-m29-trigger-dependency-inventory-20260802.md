# Schema54 M29 trigger and dependency inventory

Date: 2026-08-02  
Scope: read-only source analysis of migrations 000001 through 000054  
Status: candidate inventory; not a frozen manifest and not production approval

## Method and execution boundary

The root is `payments.process_paid_reconciliation_v1(integer)` as installed by
migration 000029. The inventory follows its actual DML targets, all Schema54
row/statement triggers on those targets, and qualified objects referenced by the
root/helper/trigger bodies. PostgreSQL `pg_depend` is not treated as exhaustive
for PL/pgSQL body dependencies. Dynamic SQL, unqualified names resolved through
function `search_path`, implicit casts/operators, type dependencies, constraint
functions and extension-owned functions require independent catalog resolution.

Classification:

* **Always reached** means the statement is executed for every examined row on
  the named branch; it does not imply the statement changes a row.
* **Conditionally reached** means a finding type, existing-row state, trigger
  `WHEN`, trigger-body predicate, or deferred constraint decides execution.
* **DDL only** means the object constrains or indexes the write but has no
  independently invoked trigger body on the relevant operation.

## Direct M29 write set

| Relation | Operation | Classification | Direct consequence |
|---|---|---|---|
| `payments.paid_reconciliation_scan_state` | `UPDATE` | always at scan advance; also early-return branch | no user trigger found |
| `payments.manual_review_cases` | `INSERT ... ON CONFLICT` | conditional escalation | deferred alignment trigger executes after successful insert |
| `payments.payment_reconciliation_findings` | `INSERT` | conditional new finding | reconciliation finding assertion executes |
| `infra.outbox_events` | `UPDATE`, `INSERT` | conditional evidence repair/event append | reconciliation guard and M45 containment fence execute |
| `payments.invoices` | protected `UPDATE` | conditional accepted reconciliation | eight update-trigger paths below |
| `payments.invoice_status_history` | `INSERT` | conditional accepted reconciliation | existing M29 guards cover update/delete/truncate, not insert |

Read-only direct relations are: `payments.invoices`,
`payments.payment_allocations`, `payments.invoice_amount_reservations`,
`payments.payment_reconciliation_findings`, `payments.manual_review_cases`,
`infra.outbox_events`, `chain.blockchain_transactions`,
`chain.chain_finality_decisions`,
`chain.chain_finality_decision_policy_snapshots`,
`chain.chain_finality_attestations`,
`chain.chain_dual_discovery_conflict_witnesses`,
`chain.chain_dual_discovery_batches`, and
`chain.chain_dual_discovery_event_decisions`.

## Exhaustive direct trigger fan-out for the write set

| Target/operation | Trigger | Function | Execution class |
|---|---|---|---|
| `manual_review_cases` insert | `ct_assert_manual_review_case_alignment` | `payments.assert_manual_review_case_alignment_v1()` | deferred, every successful insert |
| `manual_review_cases` update/delete | `trg_guard_reconciled_manual_review_case` | `payments.guard_reconciled_manual_review_case_v1()` | not reached by M29 insert path; DDL protection only here |
| `payment_reconciliation_findings` insert | `trg_assert_paid_reconciliation_finding` | `payments.assert_paid_reconciliation_finding_v1()` | every successful insert |
| `payment_reconciliation_findings` update/delete/truncate | two reject triggers | `payments.reject_paid_reconciliation_finding_mutation_v1()` | DDL protection only for M29 |
| `outbox_events` insert/update | `trg_guard_paid_reconciliation_outbox` | `payments.guard_paid_reconciliation_outbox_v1()` | every candidate row, body conditionally permits M29 contract |
| `outbox_events` insert/update | `contained_paid_outbox_fence` | `chain.guard_contained_paid_outbox_v1()` | every candidate row, M45 body conditionally fences contained invoices |
| `outbox_events` truncate | two no-truncate triggers | corresponding guard functions | DDL protection only for M29 |
| `invoices` protected update | `trg_invoices_guard_protected_update` | `payments.guard_invoice_protected_update()` | always before M29 protected-column update |
| `invoices` update | `ct_invoices_transition_complete` | `payments.assert_invoice_transition_complete()` | deferred when any protected fact changes |
| `invoices` update | `ct_assert_invoice_review_case_alignment` | `payments.assert_manual_review_case_alignment_v1()` | deferred when its M29 fact set changes |
| `invoices.status` update | `trg_block_paid_reconciliation_auto_recovery` | `payments.block_paid_reconciliation_auto_recovery_v1()` | always before status-column statement; body conditional |
| `invoices` update | `ct_assert_v28_invoice_funding` | `payments.assert_v28_invoice_funding_v1()` | deferred only when no current M29 reconciliation exists |
| `invoices` update | `ct_assert_paid_reconciliation_invoice` | `payments.assert_paid_reconciliation_invoice_v1()` | deferred only when current M29 reconciliation exists |
| `invoices.status` update | `trg_invoice_create_fulfillment_hold` | `fulfillment.create_paid_hold_v1()` | invoked for every status update; creates hold only on transition/result `PAID` |
| `invoices.status` update | `trg_invoice_sync_fulfillment_manual_review` | `fulfillment.sync_invoice_manual_review_v1()` | invoked for every status update; writes only `PAID -> MANUAL_REVIEW` |
| `invoice_status_history` insert | none | none | constraints/indexes only; M29 mutation guards do not cover insert |
| `paid_reconciliation_scan_state` update | none | none | constraints/indexes only |

Thus the direct write fan-out has **17 trigger bindings**: twelve reachable for an
M29 operation under some data/branch condition, and five DDL-only bindings for
operations M29 does not issue. The invoice update alone has eight reachable
bindings. Internal FK triggers are excluded as separately executable functions
but their constraints and referenced relations belong in the relation manifest.

## Transitive body inventory

The pre-M45 candidate surface comprised 30 named application/helper functions
and 21 application relations. SQL086 now explicitly contains the reviewed M45
leaf delta, so the current surface is **31 functions**, **23 relations**, and the
`pgcrypto` extension object.
Important transitive additions beyond the root body are:

* `payments.assert_invoice_transition_complete()` reads
  `payments.invoice_status_history` and `infra.outbox_events`;
* `fulfillment.create_paid_hold_v1()` writes `fulfillment.holds` and
  `audit.audit_logs`, and calls `public.gen_random_bytes(integer)` through
  pgcrypto plus `encode`;
* `fulfillment.sync_invoice_manual_review_v1()` updates `fulfillment.holds` and
  inserts `audit.audit_logs`;
* `chain.guard_contained_paid_outbox_v1()` reads containment/activation objects
  introduced by migration 000045; these objects are not yet enumerated in the
  SQL086 candidate list and are the largest known open transitive branch;
* M29 evidence/fingerprint bodies call pgcrypto `public.digest` overloads.
  Extension version, owner, schema, configuration, definitions and ACLs of all
  extension-owned `digest` and `gen_random_bytes` overloads must remain bound.

Unqualified built-ins and operator/type resolution remain catalog dependencies,
not application-function members. They must be protected through exact PG 16.14,
canonical `search_path`, argument types and extension identity rather than a
whole-`pg_catalog` digest.

## Per-member mutation matrix design

Every mutation uses a fresh disposable exact Schema54 PostgreSQL 16.14 cluster,
captures the positive candidate digest, applies exactly one mutation, requires
digest inequality or an explicit guard failure, then destroys the cluster.

| Member family | One-mutation cases required |
|---|---|
| Each named function | body no-op/side-effect insertion; owner; `SECURITY DEFINER`; volatility; parallel; strict/leakproof; cost/rows; each `proconfig`; EXECUTE ACL; same-name overload |
| Each trigger binding | disable/replica/always state; function rebinding; timing; event columns; row/statement level; `WHEN`; deferrable/initially-deferred; rename/drop/duplicate |
| Each relation | owner; table ACL; column ACL; RLS/force-RLS; policy expression/roles; column type/null/default/collation; constraint definition/validation/deferrability; index expression/predicate/opclass |
| FK/internal trigger dependency | referenced relation/key; action; match type; deferrability; validation; referenced owner/ACL |
| Role/authorization closure | indirect and cyclic membership; ADMIN/INHERIT/SET flags; endpoint attributes; role/database setting; database/schema/default ACL and PUBLIC grant |
| pgcrypto | extension version/schema/owner; `digest` overload body/owner/ACL; `gen_random_bytes` body/owner/ACL; alternate overload injection |
| Canonical rendering | hostile initial timezone/date style/search path/encoding; rejection of every PostgreSQL version other than 16.14 |
| Historical input | missing, duplicate, renamed and byte-mutated migration in 001..054; extra historical version file |

For the 17 direct trigger bindings, the minimum matrix is one enabled-state
mutation and one function-rebinding/body mutation per binding: **34 trigger
scenarios**. For 31 candidate functions the minimum body/owner/ACL triplet is
**93 function scenarios**. Relation and authorization families require generated
cases per concrete catalog member; aggregate sampling is insufficient for a
freeze decision.

## Open decisions and blockers

1. Enumerate migration 000045 containment tables/functions reached by
   `chain.guard_contained_paid_outbox_v1()` and recursively resolve their bodies.
2. Resolve all unqualified function/operator/type calls under each function's
   exact `proconfig`; plain source regex is insufficient.
3. Decide whether deferred constraint triggers that execute only at transaction
   commit are represented as trigger members, function members, or both. Both
   facts must be hashed regardless of presentation.
4. Generate catalog-driven mutation cases for every concrete constraint, index,
   policy, ACL and function overload; the current two implemented mutations are
   proof of mechanism, not per-member coverage.
5. Obtain independent review and external expected constants only after the
   transitive inventory and matrix are complete. Nothing in this document
   authorizes SQL087, migration 000055, or production activation.

## Delta: M45 contained outbox fence

`chain.guard_contained_paid_outbox_v1()` is a leaf trigger function: it calls no
application function and performs no writes. Its complete application relation
fan-out is exactly:

1. `infra.outbox_events`, supplied through `OLD`/`NEW` and scanned only for the
   statement-level `TRUNCATE` branch;
2. `chain.chain_activation_impacted_invoices_v1`, read by invoice ID with
   `containment_action='HOLD_REQUIRED'`;
3. `chain.chain_activation_impact_assessments_v1`, joined by assessment ID with
   `status='CONTAINED'`.

The row trigger is invoked for every M29 outbox insert or update. It executes the
two containment-table reads only when the old or new event is an INVOICE
`payment.paid` event. It rejects deletion, resurrection from `DEAD`, or mutation
of the immutable event identity/payload tuple for a contained invoice. The
separate no-truncate binding is not reached by M29 but is part of DDL protection.
Neither containment table has a user SELECT trigger. Their primary/foreign/check
constraints, indexes, owners, RLS/policies and ACLs are relation dependencies;
FK implementation triggers remain catalog-derived DDL dependencies.

This closes the previously known M45 function fan-out with **one function, three
relations, two trigger bindings, zero extension calls and zero downstream
application-function calls**. It raises the candidate application relation union
from 21 to **23 unique relations**; the transitive function union rises from 30
to **31**. These three M45 objects are now explicit SQL086 members.

## Unqualified resolution inventory for the 31-function candidate

The following is the source-level resolver input. SQL keywords that resemble
calls (`IF`, `CASE`, `ROW`, `EXISTS`, `FILTER`) are syntax nodes and must not be
looked up as functions.

### PostgreSQL 16.14 built-in functions

`abs`, `ceil`, `char_length`, `clock_timestamp`, `coalesce`, `concat_ws`,
`convert_to`, `count`, `encode`, `extract`, `floor`, `greatest`,
`hashtextextended`, `jsonb_build_object`, `jsonb_strip_nulls`, `least`, `lower`,
`max`, `min`, `nullif`, `octet_length`, `pg_advisory_xact_lock`, `pg_has_role`,
`statement_timestamp`, `sum` and `upper` are unqualified built-in call names
observed across the root/helper/trigger source family. Overload resolution must
record the resolved `pg_proc.oid`, identity arguments, result type and owning
extension (NULL for core); names alone are not sufficient.

### Extension functions

`digest` and `gen_random_bytes` resolve in the `public` schema to objects owned
by the `pgcrypto` extension. `digest` is used with both textual and bytea inputs
in the wider helper family. The machine list must record every actually resolved
signature and separately reject an alternate earlier-search-path overload.

### Application calls

Application calls are schema-qualified in the reviewed family. They include the
31-function SQL086 candidate set headed by `payments.process_paid_reconciliation_v1`,
the evidence/history/outbox/reconciliation helpers, V28 validation helpers,
chain finality/conflict helpers, `infra.uuid_v7`, both M34 fulfillment trigger
functions, and `chain.guard_contained_paid_outbox_v1`. A machine extractor must
fail if an application-schema call is unqualified or resolves outside its
explicit regprocedure allowlist.

### Types and casts

Explicit or inferred type names requiring OID binding are: `bigint`, `boolean`,
`bytea`, `integer`, `jsonb`, `numeric`, `record`, `smallint`, `text`,
`timestamptz`, `trigger`, `uuid`, `varchar`, relation `%ROWTYPE` composites, and
the table column types reached through `OLD`/`NEW`. Core scalar types are stable
only inside the exact PostgreSQL 16.14 boundary. Composite OIDs are application
DDL dependencies and must be represented by their full relation column manifest,
not frozen numeric OIDs.

### Operators

The source uses equality/inequality (`=`, `<>`, `IS DISTINCT FROM`, `IS [NOT]
NULL`), ordering (`<`, `<=`, `>`, `>=`, `BETWEEN`), arithmetic (`+`, `-`, `*`,
`/`), concatenation (`||`), regex (`~`, `!~`), membership (`IN`) and boolean
(`AND`, `OR`, `NOT`) operations. Each non-syntax operator must be resolved using
the parsed operand types to `pg_operator.oid`, then recorded as operator name,
left/right/result types and implementation function. Numeric OIDs or raw symbols
alone are not portable evidence.

## Machine-checkable resolver manifest

A future read-only extractor should emit one sorted JSON row per dependency with
the tuple:

```text
(source_regprocedure, source_sha256, dependency_kind,
 qualified_identity, resolved_oid_kind, owner_or_extension,
 search_path, resolution_evidence)
```

Required dependency kinds are `APPLICATION_FUNCTION`, `APPLICATION_RELATION`,
`CORE_FUNCTION`, `EXTENSION_FUNCTION`, `CORE_TYPE`, `COMPOSITE_TYPE`, `OPERATOR`,
`TRIGGER_BINDING`, `CONSTRAINT`, `INDEX`, and `POLICY`. Resolution evidence is
the parse-tree location plus resolved identity; regex output is discovery input
only. The extractor must enforce these counts before candidate freeze:

* 31 application functions, including the explicit M45 guard member;
* 23 unique application relations after adding both M45 containment relations;
* 17 original direct trigger bindings plus the two M45 bindings already included
  in that direct outbox count (no double counting);
* one pgcrypto extension and the exact resolved `digest`/`gen_random_bytes`
  signatures;
* zero unresolved application-schema identifiers and zero ambiguous calls.

Mutation priority is P0 for M45 guard body/owner/ACL, its two trigger bindings,
the two containment relations, pgcrypto overload shadowing, and every application
call resolution. P1 covers operator implementation, composite type/column drift,
deferred constraints and RLS/ACL. P2 covers core built-in definition drift,
because exact PostgreSQL 16.14 plus catalog identity already bounds it, while
hostile-search-path tests must still prove that application or extension
shadowing cannot change resolution.

Implemented M45 mutation coverage now includes guard catalog metadata,
`contained_paid_outbox_fence` enabled state,
`contained_paid_outbox_no_truncate` enabled state, and independent RLS enable
drift on both containment relations. Every case restores the object and requires
all four candidate digests to match the pre-mutation baseline. Owner, ACL, body,
trigger rebinding/definition, force-RLS, policy, constraint and index mutations
remain outstanding.
