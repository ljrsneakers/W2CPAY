# M55 three-pool gate versus Schema 54 upgrade compatibility audit

Date: 2026-08-02  
Status: **BLOCKED — design evidence only**  
Scope: migrations `000001` through `000054`, SQL076/077/085 and an unwired
disposable overlay runner

This audit creates no migration, production role, LOGIN, grant, runtime wiring
or activation. SQL085 remains a clean-room policy fixture. It is not an upgrade
script and must never be executed against a Schema54 database.

## Existing Schema54 surface

Schema54 already owns the `infra` and `payments` schemas and a large catalog.
A source-level inventory finds at least 16 `infra` and 11 `payments` table
creation sites, plus 44 `infra` and 38 `payments` function creation/replacement
sites. Those counts are migration-source occurrences rather than an ABI and
must not be used as a release assertion; they demonstrate why a whole-schema
`count = 13` gate is invalid for an upgrade.

Existing ownership and runtime roles include:

* `w2cpay_table_owner` and `w2cpay_state_owner`;
* `w2cpay_api`, `w2cpay_watcher`, `w2cpay_worker`, `w2cpay_readonly`,
  `w2cpay_backup`, `w2cpay_bootstrap`, `w2cpay_auth`;
* `w2cpay_rate_ingestor`, `w2cpay_finality_attestor`, `w2cpay_matcher` and
  `w2cpay_reconciler`;
* discovery, activation, recovery and restore duty roles introduced by later
  migrations.

Schema54 intentionally does **not** contain the three M55 capabilities,
three M55 LOGINs, M55 journal/epoch/ledger relations or M29 V2 functions.
SQL077 makes that absence a blocking baseline.

Important existing relations include the full invoice/payment allocation and
manual-review model, `infra.outbox_events`, M29 scan/finding evidence, M52
cumulative evidence, restore controls and many unrelated `infra` relations.
They cannot be replaced by SQL085 toy tables.

## Direct conflicts if SQL085 were run as an upgrade

| SQL085 clean-room assumption | Schema54 fact | Result |
|---|---|---|
| Dedicated database `w2cpay_m55_three_pool_startup_fixture` and fixture GUC | Normal Schema54 database and production settings | Guard rejects, correctly |
| `infra` and `payments` must be absent | Both schemas have existed since the early migrations | Immediate collision |
| Both owner roles must be absent and are created by the fixture | Both owners already own the live catalog | Role collision and unacceptable ownership rewrite |
| Exactly 13 functions in both schemas | Schema54 contains many unrelated functions | False rejection; not an upgrade invariant |
| Toy journal, epoch, ledger and payment stubs | Production overlay requires reviewed durable constraints, triggers and real owner commands | Toy objects cannot establish payment truth |
| Owner role `search_path=pg_catalog` and eight exact role-setting rows | Schema54 role settings evolved independently; owners are not clean-room LOGIN fixtures | Whole-role digest mismatch |
| Revoke all database PUBLIC privileges and install fixture default ACLs | Existing deployment database policy was not created by SQL085 | Broad unrelated mutation outside an M55 overlay |
| Entire `infra`/`payments` ACL manifest | Existing API, worker, backup and specialized capability grants are legitimate | Whole-schema ACL digest always differs |
| Clean-room schema function bodies | M29 V1, M52 and other functions are already authoritative | Definition replacement would be destructive |

SQL085 was later narrowed so its canonical function and relation documents use
only twelve M55 regprocedures and four M55 relations. Its internal thirteen-
function count and fault objects remain disposable self-tests only. The role,
schema, database and default-ACL portions are still policy examples requiring a
separate upgrade manifest; they are not permission to rewrite Schema54.

## Legacy objects that the overlay must pin

### M29 V1

Exact identity:

```text
payments.process_paid_reconciliation_v1(integer)
```

Frozen catalog/ABI facts from migration 000029 and SQL076/077:

* owner `w2cpay_state_owner`;
* PL/pgSQL, `SECURITY DEFINER`, volatile, parallel unsafe;
* result `TABLE(examined bigint, escalated bigint, appended bigint, skipped bigint)`;
* fixed proconfig includes `search_path=pg_catalog, payments, chain, infra,
  public, pg_temp`, UTC, ISO/YMD and row security on;
* definition requires `READ COMMITTED`, the `w2cpay_reconciler` membership and
  the reviewed history/outbox builders;
* EXECUTE belongs to the owner and `w2cpay_reconciler`; PUBLIC, API, worker,
  watcher, auth, bootstrap, rate ingestor, finality attestor, readonly, backup
  and matcher are explicitly revoked;
* the M34 writer trigger
  `payments.invoices.trg_invoice_sync_fulfillment_manual_review` remains present
  and is an activation blocker until its reviewed replacement is atomic.

The overlay gate needs externally frozen SHA-256 values for two separate
canonical documents: complete `pg_get_functiondef` plus catalog metadata, and
expanded function ACL including grantor. SQL076's substring checks are useful
baselines but are not cryptographic definition hashes.

### M52 fail-closed stub

Exact identity:

```text
payments.process_finalized_tron_cumulative_matches_v2(integer)
```

Frozen facts from migration 000052 and SQL076/077:

* owner `w2cpay_table_owner` (migration 000052 creates the stub while that role
  is active);
* PL/pgSQL, `SECURITY DEFINER`, volatile, parallel unsafe;
* result `TABLE(scanned bigint, matched bigint, partial bigint, paid bigint,
  reviewed bigint, skipped bigint)`;
* fixed path `pg_catalog,payments,pg_temp`;
* body unconditionally raises SQLSTATE `55000` with the not-activated message;
* PUBLIC is revoked and no legacy runtime capability, including reconciler or
  matcher, has EXECUTE.

M52 also requires separate externally frozen definition/catalog and expanded
ACL hashes. An `ERRCODE='55000'` substring alone does not prevent an additional
side effect before the exception or another overload.

## Disposable Schema54 overlay runner

The safe runner uses a fresh PostgreSQL 16 container/cluster for every scenario.
No database or cluster is shared with development, staging or production.

1. **Build the baseline.** Create a database with the normal migration name,
   install the exact repository migration tool and apply `000001` through
   `000054`. Verify schema version 54 and clean dirty flag.
2. **Freeze before-state.** Run SQL076, SQL077 and SQL079. Export canonical M29
   V1 and M52 catalog/definition/ACL documents and compare them to reviewed
   external SHA-256 constants. Record the database OID, system identifier,
   timeline and recovery/read-only facts.
3. **Apply an overlay, not SQL085.** In the disposable database only, execute a
   future `tests/sql/087_m55_schema54_overlay_fixture.sql`. It must be generated
   from the independently reviewed Schema55 candidate DDL, use the real
   `infra`/`payments` schemas, preserve existing owners and objects, and add only
   the exact M55 roles, relations, functions, ACLs and default-ACL amendments.
   It must not contain toy payment command bodies.
4. **Provision LOGINs externally.** The runner generates three ephemeral SCRAM
   credentials, creates or alters the exact three LOGINs and grants each exactly
   one M55 capability with `ADMIN FALSE, INHERIT TRUE, SET FALSE`. Secrets never
   enter SQL files, logs or artifacts.
5. **Run the scoped gate.** Each real TCP pool executes the same Go-owned outer
   statement. The canonical M55 manifest selects explicit regprocedure/regclass
   arrays only. It separately verifies the external M29 V1 and M52 hashes. No
   whole-schema count or digest is allowed.
6. **Exercise negative matrices.** Recreate the disposable cluster per mutation:
   six LOGIN-slot swaps; wrong/dual/indirect/cyclic membership; role or database
   setting; M55 definition/owner/strictness/ACL; legacy M29/M52 definition/ACL;
   epoch/cluster identity; database/system/timeline/primary/TLS; schema,
   relation, column, sequence, default ACL and dirty-session changes.
7. **Destroy the cluster.** The runner removes the explicitly named disposable
   container and volume. It never emits down SQL and never attempts to roll the
   overlay back on a persistent database.

Recommended runner artifacts are redacted JSON containing migration version,
PG major, expected/actual digests, boolean scenario outcomes and bounded error
codes. Definitions, DSNs, passwords and raw role secrets are not artifacts.

## Upgrade-specific manifest rules

* M55 catalog digest: exact reviewed M55 regprocedure list only; include language,
  kind, set-returning flag, complete argument metadata, owner, security flags,
  strictness, volatility, parallelism, cost/rows, proconfig and full definition.
* M55 relation digest: exact M55 regclass list only; include owner, columns,
  constraints, indexes, triggers, RLS and relation/column ACLs.
* Shared schemas and database: validate required M55 deltas and forbidden grants,
  not byte equality with the clean-room schema/database ACL document.
* Role graph: validate all edges touching the eight M55 protected roles while
  allowing unrelated Schema54 roles to retain their reviewed graph.
* Default ACL: require the reviewed future-object protection for the actual
  migration/owner roles without rejecting unrelated existing default ACL rows.
* Legacy hashes: M29 V1 and M52 use their own exact manifests and constants;
  neither is folded into the M55 digest.

## Blockers and minimum next step

## SQL086 explicit inventory status

SQL086 now emits two additional **candidate**, versioned documents. The
`schema54-m29-m34-explicit-v1` object list contains exactly 31 candidate function
names and 23 relation names reviewed from migrations 000029, 000034 and the M45
contained-outbox path; it is not a
whole-schema digest. Function documents contain full identity/argument metadata,
owner, execution flags, `proconfig`, definition and ACL. Relation documents
contain owner, columns/defaults/column ACL, constraints, indexes, user triggers
(including `tgenabled`, trigger definition, trigger-function owner and full
body), RLS/policies and relation ACL. This explicitly covers
`payments.invoices.trg_invoice_sync_fulfillment_manual_review` and
`fulfillment.sync_invoice_manual_review_v1()`. It also records the PAID-path
`fulfillment.create_paid_hold_v1()`, `audit.audit_logs`, and the exact pgcrypto
extension version/owner plus all extension-owned `digest` and
`gen_random_bytes` overload definitions and ACLs used by this path.
The explicit M45 leaf closure includes
`chain.guard_contained_paid_outbox_v1()`,
`chain.chain_activation_impacted_invoices_v1` and
`chain.chain_activation_impact_assessments_v1`.

The `schema54-auth-closure-v1` document recursively walks membership in both
directions from the protected Schema54 roles and records every internal edge,
role attributes, role/database settings, current database ACL, the four
manifest schema ACLs and default ACLs owned by any closure role. SQL086 also
fixes and verifies UTC, ISO YMD, UTF8, `pg_catalog` search path and deterministic
formatting GUCs inside its repeatable-read, read-only transaction.

The runner supplies PostgreSQL secrets through private temporary env/DSN files,
requires three consecutive readiness successes, and securely removes both files
and all named disposable resources. Before image construction it requires
exactly one up migration for every version 001 through 054 and computes an
external canonical filename-plus-file-SHA256 collection digest; the current
candidate collection digest is
`5bc6ef892382f08a6866e5dc228d0f12d3adced984be896fd3a5130061b0099b`.

These documents are still an inventory/specification, not frozen production
constants. PostgreSQL does not record all PL/pgSQL dynamic/body references in
`pg_depend`; an independent body review and mutation matrix must confirm the
explicit list and freeze the candidate digests outside the database. In
particular, a passing SQL086 transcript alone must not authorize Schema55.
The remaining machine-checkable closure blocker is transitive trigger fan-out:
every trigger reached by an invoice status mutation, and every body dependency
of those trigger functions, still needs an independently reviewed execution-path
inventory and one negative mutation per protected member.
Current executable mutation coverage additionally proves detection and exact
four-digest restoration for both M45 outbox trigger bindings and for RLS enable
drift on each M45 containment relation. This is incremental evidence, not a
complete per-member matrix or an approved constant.

Catalog rendering is intentionally scoped to PostgreSQL **16.14 exactly**. Both
SQL086 and the disposable runner reject any other minor; a PostgreSQL minor
upgrade requires regenerating and independently reviewing the candidate
documents because `pg_get_functiondef` rendering is not a cross-minor ABI.

The upgrade gate remains **BLOCKED** because:

1. no executable Schema55 production candidate DDL exists;
2. SQL086 and its disposable `000001..000054` runner now emit Schema54-derived
   M29 V1/M52 candidate digests, but those values have not completed independent
   review and therefore are not yet production constants;
3. the required overlay must coordinate the M34 trigger replacement, M29 owner
   command and M55 journal atomically, which toy stubs cannot model;
4. SQL085 clean-room role/database/default-ACL equality is not a safe upgrade
   policy;
5. the baseline-only transcript exists, but no disposable
   `000001..000054 + SQL087 overlay + three real LOGIN pools` transcript exists.

Minimum next step: independently review and freeze the SQL086 M29 V1/M52
candidate manifests, then draft the disposable SQL087 overlay contract against
the real Schema54 catalog. This baseline evidence does not make Schema55 or the
three-pool gate production-ready. Do not create migration `000055` or wire the
three pools until the overlay passes the full matrix.
