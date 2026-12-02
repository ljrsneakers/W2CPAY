# Schema54 object identity inventory v1

Status: **CANDIDATE_NOT_APPROVED**  
Encoding: UTF-8, LF  
Activation value: none

## Provenance

- Two independent disposable PostgreSQL clusters: `server_version_num=160014`.
- Both databases reported `schema_migrations.version=54`, `dirty=false`.
- SQL086 SHA-256: `247f68365a60d9cd6f5aef659d5f25099e3c01125f94588309b5bb1405238229`.
- Migrations 001..054 collection SHA-256:
  `5bc6ef892382f08a6866e5dc228d0f12d3adced984be896fd3a5130061b0099b`.
- Each run returned 75 sorted members: 31 functions, 23 relations, 17
  triggers, one extension and three overloads.
- Both runs produced the same catalog identity-document SHA-256:
  `c03d7b17ab9a26e4b4615fbb41de3aa9d3fc7803f2ca95d9abda38474595cb18`.
- Missing identities: `[]`. Duplicate identities: `[]`.

The run hash binds the sorted function identity arguments/results/owners,
relation kinds/owners, complete `pg_get_triggerdef(...,true)` text and enabled
state, extension version/owner and overload identities. It is evidence, not an
approved constant.

## Functions (sorted, 31)

Format: `schema.name(identity argument types) -> result | owner`.

```text
chain.assert_finality_policy_snapshot_v1() -> trigger | w2cpay_state_owner
chain.capture_finality_policy_snapshot_v1() -> trigger | w2cpay_state_owner
chain.compute_finality_policy_snapshot_sha256_v1(uuid,uuid,uuid,integer,smallint,integer,varchar,timestamptz) -> bytea | w2cpay_state_owner
chain.conflict_witness_impacts_transaction_v1(uuid,uuid) -> boolean | w2cpay_state_owner
chain.guard_contained_paid_outbox_v1() -> trigger | w2cpay_table_owner
chain.payment_fact_has_conflict_v1(uuid,uuid,uuid) -> boolean | w2cpay_state_owner
chain.process_pending_finality_for_matcher_v1(integer) -> TABLE(evaluated bigint, satisfied bigint, pending bigint, conflict bigint) | w2cpay_state_owner
chain.reject_finality_policy_snapshot_mutation_v1() -> trigger | w2cpay_state_owner
fulfillment.create_paid_hold_v1() -> trigger | w2cpay_table_owner
fulfillment.sync_invoice_manual_review_v1() -> trigger | w2cpay_table_owner
infra.uuid_v7() -> uuid | w2cpay_table_owner
payments.assert_manual_review_case_alignment_v1() -> trigger | w2cpay_state_owner
payments.assert_paid_reconciliation_finding_v1() -> trigger | w2cpay_state_owner
payments.assert_paid_reconciliation_invoice_v1() -> trigger | w2cpay_state_owner
payments.assert_v28_invoice_funding_v1() -> trigger | w2cpay_state_owner
payments.block_paid_reconciliation_auto_recovery_v1() -> trigger | w2cpay_state_owner
payments.build_paid_reconciliation_evidence_v1(uuid,uuid,uuid,varchar,uuid,uuid,uuid,uuid,varchar,bigint,bigint,timestamptz,varchar,numeric,numeric,numeric,numeric,timestamptz,timestamptz,uuid,bigint,varchar,integer,timestamptz,uuid,timestamptz,varchar,timestamptz,timestamptz,boolean) -> jsonb | w2cpay_state_owner
payments.build_paid_reconciliation_history_v1(uuid) -> jsonb | w2cpay_state_owner
payments.build_paid_reconciliation_outbox_v1(uuid) -> jsonb | w2cpay_state_owner
payments.compute_finalized_exact_match_evidence_v1(uuid,uuid,uuid,uuid,uuid,uuid) -> bytea | w2cpay_state_owner
payments.compute_paid_reconciliation_fingerprint_v1(uuid,varchar,uuid,uuid,uuid,uuid) -> bytea | w2cpay_state_owner
payments.guard_paid_reconciliation_history_v1() -> trigger | w2cpay_state_owner
payments.guard_paid_reconciliation_outbox_v1() -> trigger | w2cpay_state_owner
payments.guard_reconciled_manual_review_case_v1() -> trigger | w2cpay_state_owner
payments.invoice_has_current_paid_reconciliation_v1(uuid,bigint) -> boolean | w2cpay_state_owner
payments.invoice_has_unrecorded_paid_reconciliation_v1(uuid) -> boolean | w2cpay_state_owner
payments.process_finalized_tron_exact_matches_v1(integer) -> TABLE(scanned bigint, matched bigint, skipped bigint) | w2cpay_state_owner
payments.process_paid_reconciliation_v1(integer) -> TABLE(examined bigint, escalated bigint, appended bigint, skipped bigint) | w2cpay_state_owner
payments.recompute_paid_reconciliation_evidence_v1(uuid) -> jsonb | w2cpay_state_owner
payments.record_v28_exact_transition_facts_v1(uuid,varchar,uuid,uuid,varchar,varchar) -> void | w2cpay_state_owner
payments.reject_paid_reconciliation_finding_mutation_v1() -> trigger | w2cpay_state_owner
```

## Relations (sorted, 23)

Every relation has `relkind=r` and owner `w2cpay_table_owner`.

```text
audit.audit_logs
chain.blockchain_transactions
chain.chain_activation_impact_assessments_v1
chain.chain_activation_impacted_invoices_v1
chain.chain_assets
chain.chain_dual_discovery_batches
chain.chain_dual_discovery_block_observations
chain.chain_dual_discovery_conflict_witnesses
chain.chain_dual_discovery_event_decisions
chain.chain_finality_attestations
chain.chain_finality_decision_policy_snapshots
chain.chain_finality_decisions
chain.chain_finality_policies
fulfillment.holds
infra.outbox_events
payments.invoice_amount_reservations
payments.invoice_status_history
payments.invoices
payments.manual_review_cases
payments.paid_reconciliation_scan_state
payments.payment_allocations
payments.payment_intents
payments.payment_reconciliation_findings
```

## Trigger bindings (sorted, 17)

Format: `relation | name | function | timing/events/level | WHEN | enabled`.
`WHEN=BOUND` means a non-null catalog expression whose complete canonical
trigger definition is included in the run identity hash.

```text
infra.outbox_events | contained_paid_outbox_fence | chain.guard_contained_paid_outbox_v1() | BEFORE INSERT,UPDATE,DELETE ROW | none | O
infra.outbox_events | contained_paid_outbox_no_truncate | chain.guard_contained_paid_outbox_v1() | BEFORE TRUNCATE STATEMENT | none | O
infra.outbox_events | trg_guard_paid_reconciliation_outbox | payments.guard_paid_reconciliation_outbox_v1() | BEFORE INSERT,UPDATE,DELETE ROW | none | O
infra.outbox_events | trg_guard_paid_reconciliation_outbox_truncate | payments.guard_paid_reconciliation_outbox_v1() | BEFORE TRUNCATE STATEMENT | none | O
payments.invoices | ct_assert_invoice_review_case_alignment | payments.assert_manual_review_case_alignment_v1() | AFTER UPDATE ROW | BOUND | O
payments.invoices | ct_assert_paid_reconciliation_invoice | payments.assert_paid_reconciliation_invoice_v1() | AFTER UPDATE ROW | BOUND | O
payments.invoices | ct_assert_v28_invoice_funding | payments.assert_v28_invoice_funding_v1() | AFTER UPDATE ROW | BOUND | O
payments.invoices | ct_invoices_transition_complete | payments.assert_invoice_transition_complete() | AFTER UPDATE ROW | BOUND | O
payments.invoices | trg_block_paid_reconciliation_auto_recovery | payments.block_paid_reconciliation_auto_recovery_v1() | BEFORE UPDATE ROW | none | O
payments.invoices | trg_invoice_create_fulfillment_hold | fulfillment.create_paid_hold_v1() | AFTER INSERT,UPDATE ROW | none | O
payments.invoices | trg_invoice_sync_fulfillment_manual_review | fulfillment.sync_invoice_manual_review_v1() | AFTER UPDATE ROW | none | O
payments.invoices | trg_invoices_guard_protected_update | payments.guard_invoice_protected_update() | BEFORE UPDATE ROW | none | O
payments.manual_review_cases | ct_assert_manual_review_case_alignment | payments.assert_manual_review_case_alignment_v1() | AFTER INSERT,UPDATE ROW | none | O
payments.manual_review_cases | trg_guard_reconciled_manual_review_case | payments.guard_reconciled_manual_review_case_v1() | BEFORE UPDATE,DELETE ROW | none | O
payments.payment_reconciliation_findings | trg_assert_paid_reconciliation_finding | payments.assert_paid_reconciliation_finding_v1() | AFTER INSERT ROW | none | O
payments.payment_reconciliation_findings | trg_reject_paid_reconciliation_finding_mutation | payments.reject_paid_reconciliation_finding_mutation_v1() | BEFORE UPDATE,DELETE ROW | none | O
payments.payment_reconciliation_findings | trg_reject_paid_reconciliation_finding_truncate | payments.reject_paid_reconciliation_finding_mutation_v1() | BEFORE TRUNCATE STATEMENT | none | O
```

## Extension identities

```text
extension: pgcrypto | version=1.3 | owner=postgres | count=1
public.digest(bytea,text) | extension-owned
public.digest(text,text) | extension-owned
public.gen_random_bytes(integer) | extension-owned
```

## Limitations

This inventory is not an approved manifest and cannot activate the validator.
The human-readable function signatures use canonical input types without
argument names; the run identity hash used PostgreSQL's full identity-argument
rendering. `WHEN=BOUND` is not a substitute for displaying the full expression;
the complete `pg_get_triggerdef` bytes are bound by the run hash. A future
independently reviewed count-evidence ABI must use collision-safe length-prefix
encoding and independently reproduce these identities before approval.
