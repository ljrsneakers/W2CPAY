# Schema 55 M29 V2 database candidate contract

Status: **design candidate, BLOCKED**. This document authorizes no migration,
role, grant, LOGIN, runtime wiring or production activation. Schema 54 remains
the executable baseline and M52 remains a hard `55000` stub.

## Audited baseline

The candidate composes with, but does not replace silently:

* M29 `payments.process_paid_reconciliation_v1(integer)`, its four-column ABI,
  M29 evidence/case/history/outbox assertions and `w2cpay_reconciler` boundary;
* M34 Invoice→Hold trigger and `fulfillment.sync_invoice_manual_review_v1`,
  whose writer behavior must be removed/tombstoned before the centralized M55
  bundle can own the transition;
* M38 discovery promotion and `w2cpay_discovery_promoter`, which concern chain
  discovery and must not receive primary-epoch authority;
* M52 `payments.process_finalized_tron_cumulative_matches_v2(integer)`, which
  stays ungranted and raises `55000`;
* SQL077–083: absence, proof encoding, journal behavior, Go transport,
  two-session advisory behavior and non-superuser ACL evidence.

M29 V1 and M52 catalog identities, definitions and ACLs are preflight hashes,
not objects Schema 55 may rewrite.

## Frozen production role graph

The production capability names are frozen as:

| Capability | Exact name | Exact function surface |
|---|---|---|
| Journal dispatcher | `w2cpay_m55_request_dispatcher` | Seven `infra.*paid_reconciliation_request_v2` enqueue/claim/heartbeat/mark/requeue/complete/terminalize APIs only. |
| Payment reconciler | `w2cpay_m55_reconciler` | Payment process, request-lock helper and resolver only. |
| Primary promotion | `w2cpay_m55_primary_promoter` | Primary epoch advance only. |

`w2cpay_m55_primary_promoter` is frozen here because epoch advancement can
invalidate every live lease and therefore cannot reuse dispatcher,
reconciler, worker, discovery-promoter, restore or operator capabilities. The
existing `w2cpay_discovery_promoter` remains unrelated.

All three are NOLOGIN, NOINHERIT, NOSUPERUSER, NOCREATEDB, NOCREATEROLE,
NOREPLICATION, NOBYPASSRLS, no password, no membership and fixed role
`search_path=pg_catalog`. Membership is `ADMIN FALSE, INHERIT TRUE, SET FALSE`.

Production LOGINs are provisioned outside migrations and use physically
separate pools and credentials:

* `w2cpay_m55_dispatcher_login` → dispatcher capability only;
* `w2cpay_m55_reconciler_login` → reconciler capability only;
* `w2cpay_m55_primary_promoter_login` → promoter capability only.

No dual-capability worker LOGIN is allowed. This supersedes the earlier journal
design sentence permitting one worker to hold dispatcher and reconciler. The
dispatcher may schedule state but cannot establish payment truth; the
reconciler cannot claim journal work; the promoter cannot do either.

Existing NOLOGIN owners remain the ownership boundary: relations, triggers and
guard helpers are owned by `w2cpay_table_owner`; reviewed SECURITY DEFINER
owner commands are owned by `w2cpay_state_owner`. Neither is a runtime
membership target. Introducing more production owner roles requires a separate
bootstrap review and is not implicit in Schema 55.

## Exact candidate object inventory

### Durable relations

1. `payments.paid_reconciliation_invocations_v2`: append-only request UUID PK,
   bounded request limit, six counters, ABI/evidence versions, nonzero 32-byte
   effects digest, client-verifiable proof digest and committed timestamp.
2. `infra.paid_reconciliation_request_journal_v2`: immutable UUID/limit,
   five-state journal, DB-clock schedule, generation/token-digest/epoch lease,
   terminal diagnostic and complete immutable ledger-proof projection.
3. `infra.paid_reconciliation_request_journal_audit_v2`: append-only exact state
   transition and lease-generation evidence.
4. `infra.paid_reconciliation_primary_epoch_v2`: one positive monotonic epoch
   row and audited promotion metadata.

The completion FK is DEFERRABLE and binds `(request_id,request_limit,
proof_digest)` to the invocation ledger. Deferred assertions bind every counter,
version, digest and committed timestamp. UPDATE/DELETE/TRUNCATE guards protect
ledger, completed/terminal journal rows and audit. There is no routine TTL.

### Payment functions

* `payments.paid_reconciliation_request_key_v2(uuid)` — immutable reviewed
  SHA-256 namespace/UUID-to-signed-bigint mapping with network byte order.
* `payments.build_paid_reconciliation_proof_digest_v2(...)` — SQL078 canonical
  length-prefixed proof encoder.
* `payments.process_paid_reconciliation_v2(uuid,integer)` — SERIALIZABLE,
  six-bigint command ABI.
* `payments.lock_paid_reconciliation_request_v2(uuid)` — resolver statement-one
  advisory fence only.
* `payments.resolve_paid_reconciliation_v2(uuid)` — resolver statement-two
  exact 14-column COMMITTED/ABSENT proof ABI: status, request UUID, limit, six
  counters, two versions, two digests and committed timestamp. There is no
  fifteenth column.
* Private assertion/immutability trigger helpers required by those objects.

### Journal and promotion functions

The exact seven dispatcher ABIs and one promotion ABI are those frozen in
`m55-m29-v2-durable-caller-journal-contract.md`. Private canonical builders,
deferred assertion and immutable-trigger functions are not runtime APIs and
receive no capability EXECUTE.

Every SECURITY DEFINER function is non-leakproof, has exact owner, no defaults
or overloads, and a minimal fixed path: `pg_catalog,payments` for payment
functions or `pg_catalog,infra` for journal/promotion functions. Every
cross-schema object and pgcrypto function is explicitly schema-qualified;
`public` is never in `search_path`. PUBLIC, legacy runtime, readonly and backup receive no EXECUTE.
Capabilities receive schema USAGE and their exact EXECUTE allowlist only—no
schema CREATE, relation, column or sequence privilege.

### Required existing-object changes

Schema 55 cannot safely add only the new tables/functions. It must also contain
the reviewed M34 replacement bundle: remove
`trg_invoice_sync_fulfillment_manual_review`; tombstone and revoke
`fulfillment.sync_invoice_manual_review_v1`; enforce ACK whole-row
UPDATE/DELETE/TRUNCATE immutability; extend M29 finding/assertion constraints for
the V2 post-paid evidence shape; and install the centralized atomic Invoice,
Finding/case/history, Outbox/collision, Hold and audit assertions. These changes
are one atomic dependency, not follow-up cleanup.

## Upgrade and activation order

1. Stop admission for all proposed M55 pools; prove no M55 LOGIN/membership
   exists. Run SQL077/079 absence plus V1/M52 definition and ACL hashes.
2. In one PG16 migration transaction, assert exact Schema 54 prerequisites and
   role absence; create the three NOLOGIN capabilities without grants.
3. Create relations, constraints, immutable guards and digest/key helpers;
   backfill nothing and expose nothing.
4. Apply the reviewed M34/M29/ACK centralized-owner replacement atomically.
5. Create owner commands SECURITY DEFINER, revoke PUBLIC/all legacy roles, and
   leave all three new capabilities **ungranted** at Schema 55 commit.
6. Run fresh/upgrade catalog, SQL078/080–083 behavior, two-session lock-order,
   bundle, restore and down-refusal gates. Schema version alone is not ready.
7. A later separately reviewed activation migration grants exact EXECUTE and
   schema USAGE. Provision three independent LOGINs/pools after that migration,
   with `SET FALSE` memberships. Enable promoter, reconciler and dispatcher in
   that operational order only after readiness proves the same primary epoch.

Schema 55 is therefore a dark foundation. Combining foundation and runtime
grants in `000055` is prohibited.

## Down refusal and operational rollback

The down migration first locks the four candidate relations and all relevant
effect tables. It raises `55000` if any invocation, journal, journal-audit,
advanced epoch, V2 finding/effect or V2 transition exists. It also refuses if a
new capability has any member or any candidate function has a non-owner grant.

Only a demonstrably unused foundation may restore byte-identical M29/M34/ACK
definitions and remove candidate functions, guards, relations and empty roles
in reverse dependency order. It must re-run V1/M52 catalog hashes. It never
deletes evidence, truncates state, decrements epoch or maps V2 work into V1.

After any use, rollback means: revoke admission/EXECUTE, disable and drain the
three pools, preserve all relations plus resolver read path, resolve every
`RESOLVING` request, and deploy a forward repair. Dropping Schema 55 is no
longer an available rollback.

## Non-negotiable blockers

No `000055` candidate may be written until all are resolved:

1. Executable centralized M34/M29/ACK owner bundle and deferred assertions do
   not yet exist as a reviewed PG16 candidate.
2. The production process function, journal APIs, immutable ledger and primary
   epoch implementation have only contracts/temp/disposable models.
3. Two-session evidence must prove the intended production single-call
   requeue/terminal snapshot semantics; a diagnostic split API cannot mask a
   stale-snapshot failure.
4. Full lock-order tests against M29, M34, M38, M45 and the M52 stub are absent.
5. Fresh/upgrade/restore/PITR/down-refusal and failover/split-brain epoch drills
   are incomplete.
6. Production non-superuser catalog evidence must reproduce SQL083 with the
   exact production names and three separate LOGIN pools; promoter naming here
   does not provision it.
7. Go/database proof validation, zero effects-digest rejection, unknown-COMMIT
   resolver, journal recovery and exact ACL preflight must pass together.
8. A migration review must prove no PUBLIC window, no pre-existing-role
   normalization/takeover, no LOGIN creation/password handling and no relation
   privilege for runtime principals.

Until these gates close, Schema 54 remains authoritative and Schema 55 remains
BLOCKED design only.
