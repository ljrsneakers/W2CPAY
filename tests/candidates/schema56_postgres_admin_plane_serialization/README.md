# Schema56 PostgreSQL admin-plane serialization candidate

This isolated, unregistered candidate freezes the local half of the
administrator-change protocol that PostgreSQL catalog ACL checks cannot prove.
Its state machine is deliberately one-way:

```text
ACTIVE(generation) -> CHANGING -> STOPPED
```

Publishing `CHANGING` rejects every new runtime-authority callback before the
candidate waits for existing callbacks to leave. The change callback then runs
once on a detached, bounded context and must return one exact chain containing:

1. the target database connection-fence receipt;
2. the exact cluster admission-fence receipt;
3. the exact-four, five-control-session, two-fresh-zero-round cluster backend-drain receipt;
4. the independently resolved role/ACL-fence receipt, bound to that exact cluster-drain digest.

The chain is cross-bound by target, cluster, control-session identity and the
original connection-fence digest. Cancellation while draining, callback error,
panic, invalid evidence, replay, or generation mismatch leaves the candidate
permanently `STOPPED`. The returned sealed receipt is comparison-only evidence;
there is no reconnect, `LOGIN`, `GRANT`, ACTIVE transition, migration
descriptor, production factory, or command wiring.

The second layer freezes a separate external admin-plane callback authority.
It is intentionally not the Witness startup `AuthorityLeaseV3`: that lease
binds restore/promotion evidence and signer/runtime ownership, while this lease
binds administrator and host admission. The external selector/evidence binds
deployment and cluster identity, target database, exact-four roster, monotonic
generation, controller and issuer, administrator credential set, classified
ACL-writer set, HBA policy/version/reload proof, five control sessions, lease
ID, renewal sequence, and `admission_closed=true`. The authority must acquire
the lease before invoking the callback and retain continuous exclusivity until
the stopped receipt is acknowledged. Zero, repeated, concurrent or late
callbacks, evidence drift, provider panic, or acquisition/release ambiguity
produce no external receipt and permanently stop the local generation.

A package-private single-root provider candidate now owns that external lease
authority, both credential/HBA fencers, the one-way local serialization state,
and the fixed stop-chain. Its constructor accepts exactly one pointer root and
uses that same identity for lease acquisition, credential fencing, and
host-admission closure. The provider itself is permanently one-shot before any
external callback, so 100 concurrent callers can enter the external root at
most once. Neither the entry nor the stop-chain accepts a separately supplied
authority, fencer, executor, callback, SQL plan, or receipt.

Inside that one external callback, a package-private fixed-order executor now
requires two independently implemented stages: exact administrator/ACL-writer
credential fencing followed by exact HBA/host-admission closure and reload
observation. Both stage receipts bind the deployment, cluster, generation,
external lease, credential and writer sets, exact database roster, HBA policy
version, reload proof and five control sessions. Their sealed digests are bound
into the externally leased stopped receipt before the PostgreSQL stop-chain can
run. There is no retry, alternate order, compensation, credential restore or
open-admission method; any missing, malformed, panicking or uncertain stage
returns no receipt and leaves the generation permanently stopped.

The third layer removes the former caller-supplied `change func` seam. A
package-private concrete stop-chain invokes the existing typed primitives once
and only in this order: target connection fence, exact cluster admission fence,
cluster-wide backend drain, then role/ACL fence. Every later input is derived
from the preceding sealed receipt. The external roster comparator is checked
against the actual final four-database roster, and the role/ACL receipt commits
to the exact cluster-drain digest. There is no target-only drain downgrade or
alternate production call path.

The fourth layer removes the caller-supplied Role/ACL plan. After the exact
cluster drain and before any Role/ACL mutation, one package-private live
authority classifier consumes the repository's existing PG16 roster,
function, relation, column, sequence, default-ACL, database-admission and broad
authorization-graph query manifest. Every canonical live row must have one
explicit decision; duplicate, omitted, unknown or refused rows fail closed.
The executor returns only the query version and raw catalog rows. It cannot
return decisions, role classes, role/OID payloads, allowlists or learned row
hashes. The code-owned policy independently derives the migration owner, object owners, 19
writer capabilities, writer logins and direct ACL grantees from unique
`ROLE_ATTRIBUTE` anchors, full roster attributes and known ACL rows.
An effective writer outside the roster is refused unless it is already a
superuser controlled by the still-external admin-plane lease; such a superuser
is retained as external control authority and is never downgraded by the
Role/ACL mutation.
The same policy fixes all ten query row widths, requires exact one-row coverage
for every member of the 53-function and 70-relation static inventories, and
rejects database-wide or non-target role settings before projection.
The executor has no unknown/refusal output channel: an unresolved discovery
must return an error rather than becoming sealable observation data. The sealed
classifier receipt binds the input rows, decisions, fixed empty refusal-domain
hashes, query and policy versions, the code-owned policy-manifest digest, exact output fence set,
expected stopped graph, cluster-drain digest, exact roster, five control
sessions and the external lease's ACL-writer-set digest. The Role/ACL receipt
then binds that classifier receipt digest. No caller can supply role slices,
expected graph counts/hashes or a classifier manifest to the stop-chain.

The frozen authorization-graph query also emits a closed-world inventory for
types/domains, languages, parameter ACLs, tablespaces, foreign-data wrappers,
servers and user mappings, large objects, extensions, publications and
subscriptions. Nine deterministic coverage rows are mandatory. Standalone
types/domains, parameter ACLs, foreign-data authority, large objects,
publications and subscriptions are zero-only; languages, tablespaces and the
`plpgsql`/`citext`/`pgcrypto` extension set use a code-owned exact allowlist.
Any deviation emits `OBJECT_CLASS_REFUSAL`, which the classifier rejects before
constructing any receipt. User-mapping options and
subscription connection strings are never placed in the canonical evidence.
The target database's `DATABASE_OWNER` row is code-owned evidence too. It must
occur exactly once, bind the sealed target database name, name `w2cpay_owner`
as both grantor and grantee, and prove `allow_connections=false`. Any missing,
duplicate, renamed, extended or still-enabled owner row is refused. Database
ACL evidence is now code-owned as well: `database-admission` expands PostgreSQL
ACLs into a stable JSON array of grantor, grantee, privilege and grant-option
tuples, including the real default ACL when `datacl` is null, and the core
requires an exact match with the target database's authorization-graph rows.
Every grant must originate from `w2cpay_owner`. `CONNECT` is contained only for
PUBLIC, roles whose connection authority the stopped-graph projector removes,
or the externally leased superuser; `CREATE` is owner-only and `TEMPORARY` is
owner-or-PUBLIC only. Delegated grants, unknown principals, duplicate or
partial evidence, and grant-option drift fail before Role/ACL mutation. The
projector test proves removable `CONNECT` rows disappear while the reviewed
owner/PUBLIC `CREATE` and `TEMPORARY` rows remain.
Schema ownership is also an exact code-owned inventory. The ten application
schemas `auth`, `audit`, `chain`, `fulfillment`, `infra`, `merchant`,
`payments`, `pricing`, `wallet` and `webhook` must be owned by the classified
`w2cpay_table_owner`; `public` must be owned by PostgreSQL 16's
`pg_database_owner`. These are the only eleven accepted `SCHEMA_OWNER` rows.
An additional schema is refused even when it uses the otherwise correct table
owner, and the PG16 gate proves classifier refusal has no catalog side effect.
The corresponding `SCHEMA_ACL` rows are now a closed-world family too. Every
grant must originate from that schema's exact owner and carry no grant option.
Owner `CREATE` and `USAGE` are required; `USAGE` may also be retained for
anchored roles or PUBLIC, while `CREATE` for any non-owner is refused. The PG16
gate injects runtime `CREATE`, proves first-observation refusal leaves the grant
untouched, then revokes only that injected authority and recovers the baseline.
Role settings are code-owned only when the exact classified role is reset by
the existing mutation and the setting belongs to the global or sealed target
database domain. These rows are retained as pre-stop evidence and must vanish
from the projected stopped graph. Global/target settings for DirectGrantees or
other unclassified roles are not approved facts; database-wide `ALL` and any
other database remain refusals. The
PG16 gate adds a target-database setting to a writer login, proves
classification succeeds without modifying it, then resets that exact key and
recovers the baseline.
Five non-writer capability roles (`auth`, `bootstrap`, `rate_ingestor`,
`readonly`, and `backup`) retain only their migration-defined global
`search_path`. Each role must remain NOLOGIN, NOINHERIT and free of PostgreSQL
high privileges; these settings are retained facts, not settings claimed to be
removed by the stopped-state projector. Any extra key, target-database scope,
role-attribute drift, missing row, or duplicate row fails closed. The PG16 gate
adds `statement_timeout` to `w2cpay_readonly`, proves refusal leaves it intact,
resets only that key, and requires baseline recovery.
The role-attribute graph is now closed world. Every role already classified as
a migration owner, object owner, writer capability, writer LOGIN, or direct
grantee remains bound to its code-owned role decision. The remaining exact
inventory is twelve named W2CPAY NOLOGIN roles with fixed inheritance,
privilege, connection-limit, and expiry semantics, plus exactly one non-W2CPAY
LOGIN superuser representing the continuously held external administrator
lease. An additional role, a second external superuser, LOGIN or administrator
drift on a retained W2CPAY role, or missing inventory fails before Role/ACL
mutation. OIDs remain live catalog identities and are never fixture constants.
The PG16 gate changes `w2cpay_restore_marker` to INHERIT, proves refusal, restores
only NOINHERIT, and requires fresh baseline recovery.
The only retained role-membership edge is the migration-defined identity
bridge from `w2cpay_watcher` to member `w2cpay_matcher`. It must be the sole
non-system membership row and must have `ADMIN FALSE`, `INHERIT FALSE`, and
`SET FALSE`; the grantor must be the classified migration owner or the exact
bootstrap `postgres` superuser anchor. The PG16 gate adds a second membership
to an existing runtime LOGIN, proves first-observation refusal leaves that edge
untouched, revokes only the injected edge, and then requires baseline recovery.
The two existing payment-allocation evidence views now have an exact
code-owned owner inventory. Both must remain ordinary views owned by
`w2cpay_table_owner`, with both RLS flags false. Any additional view, sequence,
materialized view, foreign table, owner drift, or relation-kind drift is
refused before mutation. Their ACLs are an exact set too: the owner retains the
seven PostgreSQL table privileges and `w2cpay_backup` receives only `SELECT`,
all from the exact owner and without grant option. The PG16 gate injects a
third correctly owned view, proves refusal does not remove it, then drops only
that view; it separately grants `UPDATE` on a protected view to the backup
role, proves refusal leaves the grant intact, revokes only that grant, and
requires baseline recovery.
The graph now also emits every non-system role setting across all databases,
not only global and target-database rows. Because the current mutation does not
enumerate other databases, a newly observed other-database setting fails
closed before Role/ACL mutation. The PG16 gate creates such a setting and
requires that refusal, verifies the setting was not modified, then removes only
the injected `statement_timeout` key. A newly injected catalog-only LOGIN is
likewise refused on its first raw observation, without a baseline-learning
pass. The core constructs every final row decision after validating all ten
query families.
For the fixed 53-function defensive lower bound, the core also requires the
static function ACL expansion and the all-application-function live execution
expansion to be the same exact set, with owner and SECURITY DEFINER values
cross-checked against the function inventory. Only those protected-function
rows receive code-owned Retain decisions. The direct subset must also match the
authorization graph's `FUNCTION_ACL` rows exactly after expected-to-canonical
identity resolution. Each graph grantor must be the exact function owner, and
grantee, grant option and SECURITY DEFINER metadata must agree. Delegated grant
provenance fails closed. The fixed lower bound's `FUNCTION_OWNER` rows must also
form an exact set with the inventory, remain owned by a classified isolated
object owner, and agree on SECURITY DEFINER, leakproof and canonical JSON
`proconfig` evidence. Function authority outside the fixed lower bound is now
classified by stopped-state origin instead of by function-name baselines.
Every application function owner must be an isolated object owner with a
`pg_catalog`-first, code-owned GUC set, or the held external superuser for an
invoker-only function with null config. Leakproof functions are refused.
Direct ACLs must be owner-issued `EXECUTE` without grant option and target only
roles contained by the role fence; `PUBLIC` is allowed only for invoker
functions owned by that external superuser. Direct graph ACLs must appear in
the live catalog, while effective execution must be explained by PUBLIC,
direct, fenced-role membership, or the external superuser. The PG16 gate adds
PUBLIC execution to a non-lower-bound SECURITY DEFINER function, proves refusal
leaves it intact, revokes exactly that grant, and requires baseline recovery.
The 53 `function-inventory` rows are code-owned stopped-state evidence. Each
must resolve to a unique nonzero OID and canonical identity, remain owned by an
isolated object owner, be non-leakproof, volatile and parallel-unsafe, and
carry only reviewed `pg_catalog`-first settings. ACL evidence remains
cross-checked against graph/live authority; seal-only functions may retain
only intrinsic owner execution. `pg_get_functiondef` is identity-checked,
bounded and hash-bound as inert catalog material after authority containment;
it is not treated as business-effect approval.
For the fixed 70-relation defensive lower bound, the relation inventory now
emits canonical qualified identities and canonical JSON ACL tuples rather than
PostgreSQL `aclitem[]` text. The core requires an exact one-to-one match with
the authorization graph's `RELATION_OWNER` and `RELATION_ACL` rows, including
owner, table/partition kind, RLS flags, grantor, grantee, privilege and grant
option. ACL grantors must be the exact relation owner; delegated grant-option
provenance fails closed. DML authority is accepted only where the stopped-graph
mutation already contains it or where role isolation retains intrinsic owner
authority; unsafe `TRIGGER` grants are refused. These protected inventory,
owner and ACL rows gain code-owned Retain decisions. Outside the lower bound,
relation ACL authority is now classified by origin rather than by learned
relation identity. The relation must be in the reviewed application schema
domain, have a unique owner already isolated by the role fence (with
`public.schema_migrations` retaining its external-superuser special case), and
every ACL grant must originate from that exact owner with no grant option.
Intrinsic owner privileges remain; non-owner `SELECT` is limited to the fixed
API, backup, readonly, state-owner, table-owner, and worker roles, while
non-owner `INSERT`/`UPDATE`/`DELETE` is limited to the state owner. `PUBLIC`,
delegated, unknown-role, `TRIGGER`/`REFERENCES`, and other write grants fail
closed. The PG16 gate injects `TRIGGER` on `auth.users` for the backup role,
proves refusal leaves it intact, revokes exactly that grant, and requires
baseline recovery. These validated relation owner and ACL rows receive
code-owned decisions. The application-schema RLS policy inventory is
frozen at zero: any `pg_policy` row is refused before Role/ACL mutation and the
PG16 gate proves the classifier does not remove the injected policy.
The 18 migration-defined default ACLs are now canonical JSON tuples and an
exact code-owned set: eight schemas each grant future table and sequence
`SELECT` only to `w2cpay_backup`, while the table and state owners' two global
function defaults retain owner `EXECUTE` after PUBLIC revocation. Inventory and
authorization-graph evidence must match bidirectionally; any new schema,
privilege, grantee, delegated grant, grant option, missing row, or duplicate
fails before mutation. The PG16 gate adds future-table `UPDATE` for the backup
role, proves refusal leaves it intact, revokes only that injected default, and
requires baseline recovery. The fixed 70 relations' column inventory now emits
stable JSON ACL tuples and is matched exactly against `COLUMN_ACL` graph rows.
Column names remain live catalog identity rather than a learned manifest;
authority is limited to table-owner grants without grant option: API/readonly
may receive `SELECT`, while the state owner may receive
`SELECT`/`INSERT`/`UPDATE`. The same canonical column inventory now covers all
application relations, not only the fixed 70 lower bound, and every explicit
ACL must match the independent `COLUMN_ACL` graph exactly. Column names remain
live identities rather than fixture hashes. The PG16 gate injects backup
`UPDATE` on one protected column, proves refusal preserves it, revokes exactly
that grant, then repeats the same first-observation refusal and exact cleanup
on an application relation outside the fixed 70 set. Owned-sequence and default ACL
evidence is covered by the exact default-ACL policy; unknown graph families
remain fail-closed rather than learned.
The nine exact `OBJECT_CLASS_COVERAGE` assertions are now code-owned Retain
decisions after the existing class, policy, shape and exact-once validation;
the concrete approved object inventory rows are not implicitly covered.
The exact three-row extension inventory (`plpgsql 1.0`, `citext 1.6`, and
`pgcrypto 1.3`) is the sole exception: owner domain, namespace, relocatability,
and absent config/condition metadata are now validated and code-owned. All
other object-class rows are either matched by their code-owned inventory or refused.
The `pg_default` and `pg_global` tablespace owner rows are likewise exact,
code-owned inventory: any additional tablespace, explicit ACL, options, owner
escape or graph-shape drift is refused. The exact PostgreSQL 16 language
inventory (`internal`, `c`, `sql`, and `plpgsql`) is also code-owned: owner
domain, trusted/procedural flags and zero/nonzero handler, inline-handler and
validator shape must match, while every explicit language ACL is refused.
The extension-derived type inventory is now also exact: the sole non-array,
non-relation row is `public.citext`, bound to the `citext` extension as a base
string-category type with an approved owner and no explicit type ACL.
Every retained row decision is produced by the code-owned closed-world
candidate policy. This removes the test baseline learner; it does not create a
production executor or activate Schema 56.

The candidate also contains a package-private deterministic stopped-graph
projector. It consumes the raw eight-column authorization inventory and models
the exact existing Role/ACL mutation: role normalization, global/target setting
removal, database `CONNECT` removal, and the frozen function/relation writer
revokes. It emits the same one-column `jsonb_build_array` stream and digest as
the Role/ACL truth plan. A managed PostgreSQL 16 test executes the real mutation
inside a transaction, compares the live post-mutation graph with the pure
projection, and rolls the transaction back. Missing roles, duplicate rows,
metadata/OID drift, malformed booleans, or noncanonical role metadata refuse
the projection. Executor decisions no longer carry stopped rows and cannot
choose or alter the expected stopped graph; the classifier invokes this
code-owned projector exactly once after validating the complete role binding
set.

## What this does not prove

These contract models cannot serialize a PostgreSQL superuser or holder of
`CREATEROLE` that ignores the protocol. Advisory locks, event triggers and two
catalog observations are not an external administrator fence. Production still
requires a continuously exclusive admin-plane phase lease backed by control of
administrator credentials plus host/HBA or equivalent cluster admission. All
recognized ACL writers must participate in that lease, and an unresolved
change must leave database admission closed until independently reconciled.

The candidate now contains a package-private production-shaped catalog
executor. It opens no pool, accepts no DSN and reuses only the control plane's
already reserved C1 physical connection. While holding the control-plane
lifecycle lock and the C1 operation lock, it re-attests the exact backend,
executes the complete fixed query manifest once in one `REPEATABLE READ, READ
ONLY` transaction, commits only after every row is canonicalized, and
re-attests the same backend again. Any begin, identity, transaction-mode,
query, scan, commit, cancellation or post-attestation failure returns no
observation.

The stop-chain constructor no longer accepts a caller-built classifier. It
accepts the still-private control plane and internally constructs the pinned
C1 executor and the code-owned classifier, so classification remains between
cluster drain and Role/ACL mutation under the same chain lifetime. Unit tests
may still assemble fake chain fields directly; there is no non-test alternate
constructor or raw-connection accessor.

This remains an unregistered candidate: no migration, production factory,
real external administrator root or credential/HBA/host drivers,
or re-admission protocol composes the control plane under a real exclusive
external lease. The PG16 fixture proves the pinned executor and
first-observation classification against injected catalog drift, plus parity
between the deterministic projector and rolled-back catalog mechanics.
Passing this gate therefore does not change either H1 marker.

The package now also contains a private, non-activated crash/restart contract
for the monotone durable chain `stopped55 -> dirty56 -> clean56`. Only
`stopped55` has a write-capable candidate path. It binds the exact external
stop receipt, selector, manifest, admission/ACL/drain/control-session evidence,
external-root owner identity and epoch, and fresh catalog/business truth. The
return value from the commit-capable store call is deliberately ignored: a
fresh bounded transaction on the current primary must independently reload
the durable chain and live stopped truth before a result is accepted. A new
process may resolve the same immutable record with a newer owner epoch from
the same external root; a different root, stale owner, missing/extra row,
skipped/reversed phase, hash splice, or live-truth drift is unresolved.

`dirty56` and `clean56` are read/validation shapes only. There is no method
that writes either state, and even a valid `clean56` record remains admission
closed and does not authorize LOGIN, GRANT, DML, connections, or re-admission.
The source and contract hashes used in unit fixtures are comparison-only test
values, not reviewed Schema56 migration bytes. No PostgreSQL durable Store,
table, owner-acquisition driver, compiled source manifest, process supervisor,
migration descriptor, command, production consumer, or re-admission path is
present. The runner emits
`SCHEMA56_POSTGRES_ADMIN_PLANE_CRASH_RECOVERY_CONTRACT_OK|1` only for this
private contract and its failure-closed tests; it is not a production
crash-recovery claim.

The candidate now also freezes a private binary codec for one durable crash
record and for the exact one-to-three-record monotone chain. The encoding
includes the complete selector key, stopped receipt and manifest bindings,
full external-root owner and epoch, marker state, admission/ACL/drain/control
evidence, source/catalog/business truth, predecessor, fresh commit-resolution
fact and record seal. Parsing requires the exact domain, length, canonical
booleans, phase cardinality, manifest, selector, predecessor order and a
byte-for-byte canonical round trip. Cross-manifest data, selector splices,
truncation, trailing bytes, reordered or skipped phases, and every one-byte
record mutation fail closed.

`SCHEMA56_POSTGRES_ADMIN_PLANE_CRASH_CODEC_OK|1` proves only this comparison
format. It deliberately does not choose a PostgreSQL relation or grant DDL:
`stopped55` must already be committed while the release marker is still clean
55, before any reviewed Schema56 source may set a dirty marker. No released
Schema54/55 relation is designated as that authority, and a table created by
`000056`, a temporary/unlogged runner overlay, or an unrelated audit table
would be too late or a second truth source. The authoritative current-primary
Store therefore remains absent pending a reviewed pre-dirty persistence
placement and migration protocol.

The next private gate freezes that missing placement's requirements without
making either architectural choice. Its code-owned inventory requires a
committed stopped55 fact while the marker is still clean55, one C1 business
transaction under the complete Schema55 snapshot, WAL-backed synchronous
persistence, fresh current-primary resolution for every reported commit
outcome, the exact record/chain codec, same-root owner epochs, exact ACL/RLS
and no runtime table authority, plus explicit backup/PITR/restore and creation
provenance. The inventory digest is deterministic, but is comparison-only and
cannot select a table or driver.

The approval accessor deliberately and unconditionally returns unresolved.
Repository guards keep zero non-test CrashStore implementations, no Schema56
migration, no crash relation in any existing migration and no production
consumer of the placement contract. They also enumerate known non-authorities:
creating the relation in `000056`, changing `000055` or older reviewed bytes,
ad-hoc stop/preflight DDL, TEMP/UNLOGGED data, `schema_migrations` or unrelated
audit reuse, runner overlays, caller/env/file/raw-SQL selected locations,
database-local owner tokens, an unspecified external Store, and shadow truth.
The marker
`SCHEMA56_POSTGRES_ADMIN_PLANE_CRASH_PERSISTENCE_PLACEMENT_REQUIREMENTS_OK|1`
therefore proves only that this architecture decision remains explicit and
fail closed; it is not `STORE_OK` or `PLACEMENT_APPROVED` evidence.

The independently durable external-Store branch is now also guarded by a
negative atomicity proof. stopped55 must be written in the same C1 business
transaction and complete Schema55 snapshot, but an external CAS and the C1
commit are two independent linearization points. C1-first can crash as
PG-only, external-first can crash as external-only, and parallel commits can
split on either failure; an ACK loss cannot distinguish those states. Deleting
one fact, rolling back the other, retrying the business callback or promoting
a mixed state would be compensation, not atomic recovery.

The code-owned bridge inventory records the operation, selector, same-root
owner epoch, exact codec/predecessor, C1 backend/snapshot/locks, external CAS
slot, one required atomic decision, four-state fresh resolution, takeover,
failover/restore and bounded lifecycle requirements. The approval accessor is
still an unconditional error. Repo-wide non-test scanning keeps zero concrete
CrashStore methods and zero consumer, SQL, network client, transaction bridge,
factory or production activation. The marker
`SCHEMA56_POSTGRES_ADMIN_PLANE_CRASH_EXTERNAL_STORE_ATOMICITY_REQUIREMENTS_OK|1`
means the ordinary dual-write branch is proven insufficient; it does not mean
an external Store or distributed transaction protocol exists.

The remaining target-PostgreSQL branch now has an explicit pre-marker timing
gate. Every compiled stopped-safe target must run `Prepare` and verify its
committed stop receipt before the dirty marker and before the migration body.
Consequently, creating the stopped55 relation inside `000056` is too late, and
mechanically inserting a bootstrap 56 before a target 57 simply makes that
bootstrap another stopped-safe target that already needs the missing receipt.
No reviewed exception, bootstrap mode, descriptor or renumbering protocol
exists.

The gate binds fifteen code-owned requirements and twelve explicit refusals.
A future design would have to preserve the exact clean55 base and unchanged
repair migration bytes, hold all outer and external leases, create the logged
relation and stopped55 fact in one pre-marker C1 transaction over the complete
Schema55 snapshot, resolve every commit outcome from the current primary, and
review source hash, registry, factory, runner, ACL/RLS, codec and restore/PITR
semantics as one atomic change. Rewriting `000055`, creating the relation after
the dirty marker, silently making repair 55 a bootstrap, using ordinary mode,
issuing ad-hoc DDL, calling raw marker APIs, or mechanically renumbering the
target are all frozen refusals.

The approval accessor remains an unconditional error. Repo-wide guards also
lock the exact reviewed `000055` up/down hashes, the sole repair-55 descriptor,
`ReleaseSchemaMax=54`, the absence of `000056`, and zero production consumers.
`SCHEMA56_POSTGRES_ADMIN_PLANE_CRASH_BOOTSTRAP_TIMING_REQUIREMENTS_OK|1`
therefore means only that bootstrap timing and renumbering shortcuts remain
unapproved and fail closed. It is not a bootstrap, Store, migration or
renumbering approval.

An unregistered pre-marker transaction coordinator now makes the approved
Option-A ordering executable without selecting a production relation. It owns
one immutable attempt and requires one synchronous transaction callback. The
fixed call order is: re-attest the pinned C1 session and exact clean55 marker,
lock the complete Schema55 relation inventory, perform the complete catalog
and business audit, classify persistence as ABSENT/EXACT/CONFLICT, stage DDL
plus the canonical stopped55 record only for ABSENT, then re-read the exact
catalog and record before the driver may commit. EXACT performs no mutation;
CONFLICT, partial or unknown state rolls back and remains unresolved.

The transaction return value is deliberately non-authoritative. Success,
error, timeout and commit acknowledgement loss all converge to one detached,
bounded, fresh-current-primary resolver. Only one exact canonical stopped55
record joined to the live clean55/admission/authorization/drain/control/catalog
and business truth returns success. Absence is not success and triggers no
internal retry; a later process may create a new immutable attempt only after
fresh external-owner resolution. Callback zero/two/concurrent/late/panic
shapes, typed-nil transactions, replay and 100-way concurrent reuse all fail
closed.

The production constructor still calls the unconditional timing-approval
failure, and repository guards require zero non-test adapter or consumer. The
PG16 evidence uses only a `_test.go` relation to prove transactional DDL plus
record rollback, commit-ACK-loss fresh resolution and exact-existing no-op; it
does not freeze a relation ABI. The markers
`SCHEMA56_POSTGRES_ADMIN_PLANE_PRE_MARKER_BOOTSTRAP_TRANSACTION_CANDIDATE_OK|1`
and `..._PG16_OK|1` therefore prove only coordinator mechanics. Complete
Schema55/SQL088 audit, the reviewed persistence relation and production C1
adapter remain absent.

The package-private Schema55/SQL088 audit-contract candidate now freezes a
code-owned inventory of fourteen independently drifting business domains. It
includes V2 authority, complete V3 provenance/aggregation/promotion/activation,
competing authority, allocation ownership, every positive unallocated
authority, invoice projection, PAID history generation, paid Outbox effects,
M29 containment, fulfillment hold/ACK, escaped-delivery uncertainty, immutable
matching windows, and restore/activation/recovery identity. Each domain has a
fixed conceptual raw-row ABI, canonical order and fail-closed refusal rule; the
requirements digest also binds one drained current-primary C1 snapshot, the
published relation lock order, code-owned semantic outcomes and fresh
resolution. The approval accessor remains an unconditional error and there is
no SQL, table, Store, C1 adapter or production consumer. Therefore
`SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA55_AUDIT_CONTRACT_CANDIDATE_OK|1` means
only that the review target is frozen. It is not a complete audit, stopped55
truth, persistence approval, Schema56 migration or H1 closure.

The first executable domain slice is the unallocated-positive-authority audit.
Its fixed, parameter-free query returns ten canonical cells for every final V2
or V3 transfer matching an Invoice's immutable asset, destination and time
window. Incomplete or conflicting discovery proof remains visible as
`AUTHORITY_GRAPH_REFUSAL`; it is never filtered into an empty success. The
code-owned projector independently validates UUIDs, network/txid/event
identity, positive atomic amount, microsecond UTC window, V2/V3 proof state,
strict order, uniqueness, and exactly one confirmed Allocation bound to the
same Invoice, Reservation and amount. Zero, duplicate, malformed, spliced or
wrong-version allocation evidence refuses and produces no digest. The query is
executed only through the opaque pre-marker transaction capability; this slice
opens no connection or transaction and has no production adapter.

The PG16 evidence first proves the ten-column query ABI on the clean empty
Schema54 database, then creates an isolated clean Schema55 database in the
same run-owned PostgreSQL fixture and commits the approved SQL088 V3 repair
fixture. A fresh pinned-backend `REPEATABLE READ`, read-write transaction sees
the exact V2 allocation and the independent V3 transfer with zero Allocation;
the audit must refuse, return a zero digest, keep the backend identity, and
assign no transaction ID (zero database writes). The markers
`SCHEMA56_POSTGRES_ADMIN_PLANE_UNALLOCATED_POSITIVE_AUTHORITY_AUDIT_CANDIDATE_OK|1`
and `..._PG16_OK|1` plus `..._SQL088_PG16_OK|1` complete only one of fourteen
audit domains. They are not a complete BusinessSHA, stopped55 receipt,
persistence approval or H1 closure.

The second executable domain slice is the Allocation global-ownership audit.
Its parameter-free query enumerates every Allocation, preserves broken joins
with explicit NULL sentinels, and feeds the already frozen 27-field legacy
Allocation codec. The code-owned classifier additionally verifies transaction
amount equality, Reservation-to-Invoice ownership, finalized transaction and
decision state, committed shared-discovery batch evidence, clear compliance
evidence, recomputed V28 evidence, and exact global ownership counts for the
transaction, event and Reservation. Allocation, transaction and event
identities must be globally unique across every Invoice. Schema55
`match_contract_version=2` rows are refused because the proposed immutable
Allocation-to-discovery-journal binding remains unfrozen and absent; physical
M52/M54 columns do not authorize that topology.

The clean Schema54 PG16 fixture proves the empty 40-column query ABI. The
committed SQL088 Schema55 fixture proves one real V1 Allocation on a fresh
pinned backend, with no transaction ID assigned by the read-only audit path.
`SCHEMA56_POSTGRES_ADMIN_PLANE_ALLOCATION_GLOBAL_OWNERSHIP_AUDIT_CANDIDATE_OK|1`
and its PG16 markers advance the executable audit to two of fourteen domains.
They do not activate Schema56, approve a future binding relation, build the
complete BusinessSHA or close either H1 marker.

The third executable domain slice is the competing-and-split-authority audit.
Its parameter-free ten-column query starts from every immutable
Invoice/Reservation asset, destination, exact amount and matching window and
then enumerates every final V2 or V3 authority. It deliberately never starts
from `payment_allocations`: an Allocation-derived universe would hide a second
positive transfer. V2 authority must have one committed shared decision whose
fingerprint equals the transaction fingerprint. V3 authority must have one
committed aggregation, promoted and unrevoked exact activation attribution,
with the persisted canonical evidence digest matching the transaction.
Ambiguous proof remains visible as the explicit NULL sentinel and refuses.

The code-owned classifier validates all ten cells, strict canonical order and
window membership, and requires global uniqueness of Reservation, chain event
and authority digest. Consequently one Reservation cannot silently accept two
distinct positive authorities, and one chain event cannot match two different
Reservations. The clean fixture proves the empty PostgreSQL 16 ABI. The
committed SQL088 fixture proves the fail-closed case: its allocated V2 and
independent unallocated V3 facts both match the same Reservation, so the audit
must return no digest while retaining the pinned backend and assigning no write
transaction ID. The markers
`SCHEMA56_POSTGRES_ADMIN_PLANE_COMPETING_SPLIT_AUTHORITY_AUDIT_CANDIDATE_OK|1`,
`..._PG16_OK|1` and `..._SQL088_PG16_OK|1` advance the executable audit to
three of fourteen domains only. They do not activate Schema56, build the
complete BusinessSHA or close either H1 marker.

The fourth executable domain slice is the Invoice funding-projection audit.
Its fixed nine-column query independently recomputes the complete confirmed
Allocation sum for every Invoice, while a `LEFT JOIN` keeps zero-allocation
Invoices visible. The code-owned classifier requires the persisted confirmed
and received atomic amounts to equal that recomputed sum. A nonzero Schema55
projection must also equal the immutable expected amount, use `EXACT`, and be
in the V28 automatic DETECTED/CONFIRMING/PAID lifecycle or the M29
MANUAL_REVIEW containment state with the corresponding review flag and
monotone version floor. A zero projection must retain `NONE` and an explicitly
allowed unfunded lifecycle state. Partial, overpaid, malformed, duplicated or
out-of-order projections return no digest.

Absolute funded version numbers are deliberately not guessed: delayed V28
detection can begin after an unfunded terminal transition. This domain checks
the minimum monotone version implied by the current state; the exact immutable
transition sequence remains owned by the separate Invoice-history domain. The
clean PG16 fixture proves the empty nine-column ABI. The committed SQL088
fixture proves the real `PAID/EXACT/version=4` Invoice equals its one confirmed
Allocation sum while the separate competing/unallocated domains still reject
the extra V3 authority. The markers
`SCHEMA56_POSTGRES_ADMIN_PLANE_INVOICE_FUNDING_PROJECTION_AUDIT_CANDIDATE_OK|1`,
`..._PG16_OK|1` and `..._SQL088_PG16_OK|1` advance the executable audit to four
of fourteen domains only; they do not build the complete BusinessSHA or close
either H1 marker.

The fifth executable domain slice is the Invoice history and PAID-generation
audit. Its fixed eight-column query starts from every current `PAID/EXACT`
Invoice and uses a `LEFT JOIN`, so a missing V28 history cannot disappear as an
empty success. It requires exactly three consecutive immutable transitions,
ending at the current Invoice version: `PENDING|EXPIRED -> DETECTED ->
CONFIRMING -> PAID`. All three rows must bind the same complete Allocation ID
keyset. The query independently rechecks the single confirmed V1 Allocation,
the linked chain transaction and all twelve V28 snapshot fields; any mismatch
is emitted as an invalid facts digest and refused by the code-owned classifier.
History UUIDs, versions, timestamps, allocation-keyset digests, ordering and
transition shape are canonical and monotone.

The clean Schema54 PG16 fixture proves the empty query ABI without assigning a
write transaction ID. The committed SQL088 fixture proves its real three-row
`version=2/3/4` generation, then rewrites the first transition inside a
rollback-only test transaction and proves the audit returns no digest. The
markers
`SCHEMA56_POSTGRES_ADMIN_PLANE_INVOICE_HISTORY_PAID_GENERATION_AUDIT_CANDIDATE_OK|1`,
`..._PG16_OK|1` and `..._SQL088_PG16_OK|1` advance the executable audit to five
of fourteen domains only. They do not approve stopped55 persistence, activate
Schema56, build the complete BusinessSHA or close either H1 marker.

The sixth executable domain slice is the PAID Outbox-effect audit. Its fixed
nine-column query starts from every current `PAID/EXACT` Invoice and left-joins
all `payment.paid` Outbox rows, so a missing row remains an invalid sentinel
and a second aggregate generation is visible. Exactly one row must bind the
Invoice's current version, canonical `event_id` idempotency key, immutable
Outbox UUID and one of the five code-owned delivery states. `DEAD` must be the
only state carrying the dead-letter flag. The query independently reconstructs
all eighteen payload fields from Invoice, PaymentIntent, Allocation and chain
transaction facts; missing, extra or rewritten payload keys produce no digest.

The clean Schema54 fixture proves the zero-row ABI. SQL088 proves its committed
`payment.paid/version=4/PENDING` row, then rewrites the payload in a rollback-only
transaction and proves fail-closed refusal. The markers
`SCHEMA56_POSTGRES_ADMIN_PLANE_PAID_OUTBOX_EFFECT_AUDIT_CANDIDATE_OK|1`,
`..._PG16_OK|1` and `..._SQL088_PG16_OK|1` advance the executable audit to six
of fourteen domains only. Webhook materialization, delivery attempts and
external acknowledgements remain separate later domains; neither H1 closes.

The seventh executable domain slice is the M29 Finding/manual-review audit.
Its fixed nine-column query does not trust the Finding table as the sole
universe: it unions every Finding, V29 History row, `payment.manual_review`
Outbox generation, V29 manual-review case and every Invoice for which the
code-owned M29 detector still reports unrecorded authority. Consequently a
missing Finding cannot disappear from the audit by deleting its preferred
join root. Each candidate must bind one immutable Finding, the same active
case, the exact source authority event, the confirmed Allocation and
settlement transaction, the preserved or safely superseded `payment.paid`
Outbox, the recomputed evidence/fingerprint, one exact status-history row and
one exact corrective Outbox generation. The classifier canonicalizes by
Invoice, authority event and Finding and refuses every NULL, mismatch,
duplicate, splice or non-V29 reason.

The clean Schema54 and committed SQL088 fixtures intentionally prove only the
zero-row ABI: SQL088 contains no M29 V1 Finding and its M29 V2 check is an
absence assertion. Positive evidence is separate. Because later migrations
deliberately reject SQL031's historical matcher assumptions, the runner creates
a separately owned migration-isolation PG16 fixture at exact V29, loads the
repository's committed SQL031 V28 facts and SQL034's durable post-PAID
contradiction witnesses there, and lets SQL034 invoke the real
`process_paid_reconciliation_v1` entry. That fixture commits five immutable
Findings across three MANUAL_REVIEW Invoices/cases. The Go integration
independently audits all five versioned chains, then rewrites one
History snapshot under rollback-only replica mode and proves fail-closed
refusal. The markers
`SCHEMA56_POSTGRES_ADMIN_PLANE_M29_MANUAL_REVIEW_AUDIT_CANDIDATE_OK|1`,
`..._PG16_OK|1`, `..._SQL088_EMPTY_PG16_OK|1` and
`..._POSITIVE_PG16_OK|1` advance the executable audit to seven of fourteen
domains only. They do not authorize the pre-marker transaction, a stopped55
Store, Schema56 registration, production assembly or either H1 closure.

The eighth executable domain slice is the fulfillment Hold/ACK audit. Its
fixed row ABI is
`invoice|hold|ack|state|webhook-event|delivery|deadline|manual-review-at|facts-sha256`,
ordered by Invoice, Hold and ACK. The candidate universe is the union of every
Hold, every PAID or MANUAL_REVIEW Invoice and every `payment.paid` Outbox
generation, so a deleted Hold or source generation remains visible as an
invalid sentinel. Each valid row must bind one Invoice, its exact paid Outbox,
and either no materialized webhook, one event awaiting Delivery, or one exact
event/Delivery pair. ACK is allowed while that Delivery is PROCESSING or after
it is DELIVERED; the audit does not infer acknowledgement from transport
completion.

An ACKNOWLEDGED Hold must retain the complete acknowledgement fields and one
exact `fulfillment.acknowledged` audit record. A merchant REJECTED transition
to MANUAL_REVIEW additionally requires the exact `fulfillment.rejected` audit
record and the unique `fulfillment.manual_review` Outbox payload. All three
facts must share the Hold, API-key, processing result, event, Delivery, client
address and acknowledgement timestamp. Missing or duplicate evidence,
rewritten ACK fields, a spliced delivery, or a second paid generation is
refused. In particular, the legacy M34 path that can rewrite a previously
ACCEPTED ACKNOWLEDGED Hold to MANUAL_REVIEW is deliberately not normalized as
valid.

The clean Schema54 fixture proves the zero-row ABI. SQL088 proves its committed
unmaterialized PAID/HOLD_PENDING row and a rollback-only association rewrite.
The live PG16 fixture uses owner-scoped, rollback-only rows matching M34's exact
PROCESSING/ACCEPTED and DELIVERED/REJECTED update, audit and Outbox shapes, then
rewrites the rejection audit and proves fail-closed refusal. It deliberately
does not hide the current M34 entry-point defect: the real
`fulfillment.acknowledge_v1` function has an ambiguous unqualified `status`
reference against its `RETURNS TABLE` output and fails before updating a Hold.
Fixing that released writer is outside this read-only slice. The markers
`SCHEMA56_POSTGRES_ADMIN_PLANE_FULFILLMENT_HOLD_ACK_AUDIT_CANDIDATE_OK|1`,
`..._PG16_OK|1`, `..._SQL088_PG16_OK|1` and `..._POSITIVE_PG16_OK|1`
advance the executable audit to eight of fourteen domains only. The SQL075
whole-row ACK guard remains a test-only design model: this slice does not alter
M34/M45 writers, install a guard, authorize delivery completion, register
Schema56, or close either H1.

The ninth executable domain slice is the delivery irreversibility and
uncertainty audit. Its fixed row ABI is
`invoice|paid-generation|delivery|attempt|ack|external-action|uncertainty|containment-action|facts-sha256`,
ordered by Invoice, paid generation, Delivery and Attempt. It independently
rejoins every `payment.paid` Outbox generation to its immutable Webhook Event,
all Deliveries, the complete contiguous Attempt set and the fulfillment Hold.
ACK evidence has highest precedence; a `SUCCEEDED` Attempt or `DELIVERED`
Delivery remains irreversible even if a mutable row is later rewritten; any
Attempt or PROCESSING lease is `SEND_OUTCOME_UNCERTAIN`; a materialized Event is
not interpreted as proof that no send occurred. HTTP 2xx proves only transport
acceptance and ACK proves only a merchant processing response, never completed
downstream fulfillment.

The candidate refuses a missing or duplicate paid generation, Event/Delivery
splice, non-contiguous Attempt set, current lease mismatch, DELIVERED without a
SUCCEEDED Attempt, rewritten ACK binding, or any facts digest mismatch. The
clean Schema54 fixture proves the zero-row ABI, SQL088 proves the committed
pre-publication generation, and a rollback-only PG16 fixture proves a real
PUBLISHED Event + DELIVERED Delivery + SUCCEEDED Attempt before rewriting its
Event generation and observing refusal. The markers
`SCHEMA56_POSTGRES_ADMIN_PLANE_DELIVERY_IRREVERSIBILITY_AUDIT_CANDIDATE_OK|1`,
`..._PG16_OK|1`, `..._SQL088_PG16_OK|1` and `..._POSITIVE_PG16_OK|1`
advance the executable audit to nine of fourteen domains only. This slice is
read-only: it does not change dispatcher retries, install a terminal-evidence
overlay, mutate M34/M45 containment, authorize re-delivery, register Schema56,
or close either H1.

The tenth executable domain slice is the immutable matching-window audit. Its
fixed row ABI is
`invoice|reservation|wallet|asset|destination|opened-at|expires-at|block-time|authority-event|eligibility`,
ordered by Invoice, Reservation and authority event. It starts from every
persisted Allocation and independently rejoins its Invoice, Reservation,
Wallet, code-owned TRON `mainnet` USDT asset and chain Transaction. The released
Schema55/V28 authority is deliberately narrow: only contract V1 backed by a V2
Transaction may pass, its stored future eligibility field must remain NULL,
and the chain `block_timestamp` must be inside the inclusive historical
`[invoice.created_at, invoice.expires_at]` interval. Database wall clock,
first-seen and confirmation timestamps never classify the event.

The query also validates the wider `matching_until`/`reuse_after` reservation
topology without substituting it for the V28 endpoint, requires no prior PAID
or CANCELLED History fact before the Allocation, and accepts only derived
`IN_WINDOW`. It fixes the official TRON/USDT contract, canonical contract,
decimals, finality policy and destination encoding so coordinated edits across
Invoice, Wallet and Asset rows cannot manufacture a new tuple. Missing joins,
wrong merchant/store/wallet/asset/amount, a V3 Allocation, LATE/POST_* class,
or any endpoint/destination drift produces the refusal sentinel. The clean
Schema54 fixture proves the zero-row ABI, SQL088 proves its committed V1 row,
and a rollback-only PG16 fixture proves the exact positive tuple before a
Wallet destination rewrite is refused. The markers
`SCHEMA56_POSTGRES_ADMIN_PLANE_IMMUTABLE_MATCHING_WINDOW_AUDIT_CANDIDATE_OK|1`,
`..._PG16_OK|1`, `..._SQL088_PG16_OK|1` and `..._POSITIVE_PG16_OK|1`
advance the executable audit to ten of fourteen domains only. This remains a
read-only candidate: it does not alter M28/M29/M52 writers, enable cumulative
matching, install a tombstone, register Schema56 or close either H1.

The final restore/activation audit domain is not yet executable. Its frozen
eight-column ABI does not specify how the legacy Schema55 database obtains a
deployment identity bound to the same external admin-plane root, nor how the
PostgreSQL cluster identity is cross-proved against that root. The mapping
requirements gate now makes that absence explicit. It rejects database
name/OID substitution, a cluster system identifier without an external
binding, zero rows, an invented NONE sentinel, caller-selected identities, or
a lease receipt without current-primary database proof.

The independently reviewable first audit domain is now executable as a
read-only candidate. `clean55-source-catalog-and-marker` returns exactly one
five-cell row: clean schema version, dirty flag, the reviewed V55 up/down file
digests, and a catalog-contract digest. The fixed query requires exactly one
`schema_migrations` row at clean 55, the repaired V28 assertion and immutable
transition writer to retain their exact owners, ACLs and function-definition
digests, the deferred invoice trigger to retain its exact function, mode and
definition digest, and the temporary state-owner schema CREATE privilege to
be absent. Clean Schema54 is an explicit refusal; the separately owned SQL088
fixture proves the exact clean Schema55 singleton. The source-file digests are
also recomputed directly from the reviewed migration bytes by the Go contract
test. The marker
`SCHEMA56_POSTGRES_ADMIN_PLANE_CLEAN_SOURCE_CATALOG_AUDIT_CANDIDATE_OK|1`
advances the executable audit to eleven of fourteen domains. It does not make
V55 a released migration, register Schema56, or approve stopped55 persistence.

The second audit domain is now executable as a read-only candidate.
`v2-authoritative-transfer` starts from every Schema55 transaction whose
discovery contract version is V2, including incomplete and conflicting rows.
It independently joins the committed AGREED dual-source batch, the unique
SHARED decision, both exact source observations, the representative raw
response, the recomputed transfer-event fingerprint, the SATISFIED finality
decision, its recomputed policy snapshot, and the exact number of independent
PRESENT receipt-success attestations. The code-owned TRON mainnet USDT asset
tuple and canonical destination are also rechecked. Missing, duplicate,
conflicting, noncanonical or partially joined facts remain visible as a refusal
sentinel; no positive status predicate can hide their base transaction.

The packed discovery-authority and evidence digest encodings are new candidate
contracts introduced here; the original fourteen-domain inventory froze only
the twelve cells, canonical sort and refusal rule. Clean Schema54 proves the
zero-row ABI, while the committed SQL088 fixture proves one real V2 positive
row and a rollback-only decision-fingerprint rewrite is refused. The marker
`SCHEMA56_POSTGRES_ADMIN_PLANE_V2_AUTHORITATIVE_TRANSFER_AUDIT_CANDIDATE_OK|1`
advances the executable audit to twelve of fourteen domains. It does not approve
V3 authority, the restore/activation mapping, stopped55 persistence, Schema56
registration or either H1 boundary.

The third audit domain is now executable as a read-only candidate.
`v3-provenance-aggregation-promotion-activation` takes the union of every V3
base transaction and every transaction referenced by provenance, so a
provenance row spliced onto a non-V3 base cannot disappear. It replays the
exact transfer and block JSON from both observations, recomputes the canonical
evidence digest and aggregation result, binds the source-A discovery identity,
requires the same aggregation and activation on provenance and promotion, and
checks the independent SECURITY and OPERATIONS activation approvals. The
historical activation interval is checked at the event, provenance and
promotion times; current wall-clock expiry is deliberately not used. Any
ambiguous attribution, activation revocation, recovery reference, partial
join, source splice or digest drift is refused. Finality and allocation status
are outside this domain and are not used to hide pending or UNMATCHED V3 facts.

The packed proof cells and evidence digest are new candidate encodings; the
original inventory froze only the ten cells, canonical sort and refusal rule.
Clean Schema54 proves the zero-row ABI. The committed SQL088 fixture proves one
real dual-source V3 positive row despite its UNMATCHED state, and a
rollback-only EXACT-to-AMBIGUOUS provenance rewrite is refused. The marker
`SCHEMA56_POSTGRES_ADMIN_PLANE_V3_AUTHORITY_AUDIT_CANDIDATE_OK|1` advances the
executable audit to thirteen of fourteen domains. It does not approve the
restore/activation mapping, stopped55 persistence, Schema56 registration, real
provider independence, or either H1 boundary.

The thirteen executable domains are now composed into one code-owned business
fingerprint candidate. A single transaction object must implement every audit
loader, and every audit receives the same opaque pre-marker transaction
capability in the frozen domain order. The composer accepts no caller rows,
SQL, decisions or digests; it binds the complete fourteen-domain contract hash
and all thirteen independently domain-separated results. A clean Schema55
database proves the full composition twice in the same repeatable-read
transaction. SQL088 is deliberately not a positive composition fixture: its
same-reservation V2 and V3 authorities and unallocated V3 fact must make the
whole fingerprint unavailable. The
marker `SCHEMA56_POSTGRES_ADMIN_PLANE_SCHEMA55_BUSINESS_FINGERPRINT_OK|1` closes
only this prerequisite. It does not supply the external deployment/cluster
mapping or authority fingerprint, and therefore does not complete domain 14.

The same gate records two concrete evidence limits. A current Schema54 restore
manifest has 34 versioned domains, so SQL055's Schema47 24-domain production
fixture and SQL063's Schema51 32-domain DR drill are historical mechanics
evidence, not a current positive fixture. In addition, the released V2 approval
function still checks for clean Schema48 even though current operational
composition expects clean Schema54. The candidate therefore does not repair
the writer, invent a fingerprint split, or count the eleventh audit domain as
complete. The marker
SCHEMA56_POSTGRES_ADMIN_PLANE_RESTORE_ACTIVATION_MAPPING_REQUIREMENTS_OK|1
means only that these shortcuts remain fail-closed; it is not an audit, Store,
mapping approval, migration, or production activation marker.

The caller-supplied crash-owner seam is now closed inside the candidate. A
private bridge accepts the already composed single-root provider and the
comparison-only recovery state machine; its public-to-the-package operations
accept only a stopped receipt or durable key. The same external root that held
the stop lease must synchronously provide exactly one callback-scoped current
owner binding the selector, generation, stopped-receipt hash, root identity,
owner ID and monotone epoch. Persistence and every fresh restart resolution
consume that owner only inside the callback. The owner evidence is never
returned, cached or reusable. Zero, repeated, concurrent or late callbacks,
root panic, cancellation, evidence drift, stale epoch, root splice, or
acquisition/release ambiguity return no record. A late callback is rejected
before it can touch the Store.

This is still only same-root composition. The root is an interface with no
real KMS/IAM/PKI/HBA/host implementation, and the durable Store remains an
abstract authority contract backed only by tests. The runner marker
`SCHEMA56_POSTGRES_ADMIN_PLANE_SAME_ROOT_CRASH_OWNER_OK|1` therefore does not
claim a persistent PostgreSQL owner, process supervisor, migration or
re-admission protocol.

The policy-manifest digest is compiled exclusively from the ten query ABI
descriptors, null/empty encoding, role anchor and precedence, approved login
sources, 19 capability roles, five fixed logins, the frozen writer-function
and protected-relation inventories, nine object-class policies, and the
projector contract version. It is included in the classifier plan and receipt
and is the manifest digest passed to the Role/ACL fence. The executor cannot
replace it with a query hash, file, environment value, or caller allowlist.
The lifecycle runner checks this production file independently with at least
80 percent atomic statement coverage and emits
`SCHEMA56_POSTGRES_ADMIN_PLANE_POLICY_MANIFEST_OK|1` only after all gates pass.
The same gate emits `SCHEMA56_POSTGRES_ADMIN_PLANE_ROLE_CLASSIFICATION_OK|1`
only after the code-owned role-policy and integration checks pass.
It emits `SCHEMA56_POSTGRES_ADMIN_PLANE_QUERY_ROW_POLICY_OK|1` only after the
query ABI, static inventory and first-observation role-setting checks pass.
The same code-owned policy now requires the 70 protected relations to retain
their exact table owner, table/partition kind and canonical RLS flags. It also
cross-checks every database-admission row against the unique ROLE_ATTRIBUTE
anchor and target database, requires one common catalog ACL snapshot and exact
coverage of every LOGIN or `w2cpay_*` role, and refuses a first-observation
unclassified ordinary LOGIN. A separately observed unclassified superuser is
retained only as the already-held external admin-plane lease authority; a
non-LOGIN `w2cpay_*` role is retained without gaining execution authority. The
runner emits `SCHEMA56_POSTGRES_ADMIN_PLANE_DATABASE_ADMISSION_POLICY_OK|1`
only after these failure-closed checks pass.
The broad live relation-DML scan is classified by authority origin rather than
by learning fixture identities. For the 70 money-path relations, live effective
tuples must exactly match the static discovery. Outside that lower bound, only
approved application schemas (plus exact `public.schema_migrations`) are
accepted, the unique RELATION_OWNER must be the migration owner or one of the
two isolated object owners, and effective DML may come only from that exact
owner, another migration/object owner isolated by the same role-level mutation,
or an unclassified superuser already covered by the held external lease.
Runtime LOGINs, capabilities, direct grantees, PUBLIC fanout, unknown schemas
and owner drift are refused. This does not enlarge the 70-item lock/revoke
inventory or the mutation. The live PG16 test injects a direct runtime grant on
an owner-isolated relation and proves first-observation refusal without catalog
mutation. The runner emits
`SCHEMA56_POSTGRES_ADMIN_PLANE_LIVE_RELATION_OWNER_POLICY_OK|1` and
`SCHEMA56_POSTGRES_ADMIN_PLANE_LIVE_RELATION_OWNER_POLICY_PG16_OK|1` only
after the unit and live-catalog checks pass.
A repository-wide activation contract now scans every non-test production
`.go` and `.sql` file rather than only `cmd` and `migrations`. Only the
package-private classifier implementation and its exact stop-chain consumer may
contain the classifier type/domain markers. Copying that authority into another
internal package, command, migration, or SQL file fails the contract; the wider
`internal/platform/migration` directory is deliberately not allowlisted.

Therefore this candidate does **not** close PostgreSQL HA fencing or arbitrary
runtime SQL authority. `ReleaseSchemaMax` remains 54 and Schema56 remains
unregistered.

## Candidate gate

The opt-in runner uses the repository Docker lifecycle, a pinned Go image,
random ownership labels, an explicit module-cache volume, network isolation for
the actual tests, race detection, file-scoped atomic coverage of at least 80%,
and exact residue cleanup.

```powershell
$env:W2CPAY_RUN_SCHEMA56_POSTGRES_ADMIN_PLANE_SERIALIZATION_CANDIDATE = `
  'I_UNDERSTAND_THIS_IS_AN_UNREGISTERED_FAIL_STOPPED_ADMIN_PLANE_CONTRACT'
./tests/candidates/schema56_postgres_admin_plane_serialization/run.ps1
```
