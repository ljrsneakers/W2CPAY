# Finality-anchor Witness durable dispatch fence PG v2 candidate

This directory and `internal/finalityanchorwitnessdispatchfencepgv2` are an
isolated, non-production candidate. They are not a migration, Workflow/payment
adapter, production command, or complete production admission implementation. Load the
witness-intent PG v2 and witness-dispatch PG v2 candidates first.

The exported dispatch construction path is `New(pool, provider, config)`. Its
returned `StoreV2` implements only `CurrentEndpointStoreV2`; it cannot resolve
consumption. `NewConsumptionResolverV2(pool, principalID)` is the separate
narrow construction path. It returns only the core terminal resolver, fixes
the private `FENCE_CONSUMPTION` mode, and has no credential provider, Arm
engine, armed delegate, or full Store authority. Raw Arm, armed endpoint, and
consumption endpoint stores remain private.

## Frozen state and completion contract

The only state created here is permanent `ARMED`:

1. The already-consumed outer dispatch permit reaches the fenced wrapper.
2. A short READ COMMITTED transaction locks the exact current authority in the
   established global order and inserts or exact-loads an ARMED row across the
   intent, global-effect, and `(principal,idempotency)` unique paths.
3. Only a known-successful synchronous commit of a newly inserted row mints a
   second process-local permit. Existing ARMED and commit-unknown results never
   delegate and never authorize wire I/O.
4. The delegate consumes that second permit before checking context, opening a
   transaction, contacting the credential provider, or invoking the callback.
   Its fresh transaction reloads the same current endpoint authority and the
   exact ARMED row in one transaction, with the fence row locked last, then
   holds all locks through the one synchronous callback.
5. The delegate is rollback-only. Callback success/error is returned only
   after signer release and rollback are both acknowledged; ambiguity maps to
   completion unknown and zero successful observation.

ARMED never expires and has no TTL, GC, reset, takeover, resend, or delete
path. A crash after its known commit but before wire permanently sacrifices
availability. Ordinary 404/conflict/gone and local timeout do not terminalize
it. The isolated admission PG candidate now owns the permanent journal,
effect tombstone, state transition, and consumer outbox facts. The Go
Consumption Store independently reloads that 31-column join before locking the
fence last and may advance only exact ARMED to CONSUMED. Caller evidence remains
a comparator; no shadow/copy admission relation or projection from ARMED back
to a new permit exists. Its AST contract freezes the 31-column scan and the
`authoritative join -> fence-last -> consumed candidate -> exact returned raw`
call sequence so an adapter refactor cannot silently reorder the authority.
The runner now proves the same Go resolver call against
the real PG functions. A one-shot wire proxy observes PostgreSQL's durable
`COMMIT` and idle `ReadyForQuery`, suppresses every acknowledgement to the
first resolver, and proves that it returns `UNKNOWN` with no terminal fence;
a fresh direct transaction then converges only to the exact stored terminal.
The symmetric proxy case installs a test-only deferred constraint that makes
PostgreSQL roll the attempted terminal `COMMIT` back, suppresses that rollback
acknowledgement, proves the fence remains `ARMED`, and permits only a fresh
direct transaction to create the sole `CONSUMED` terminal before exact replay.
Once that exact terminal already exists, the adapter does not issue another
COMMIT: it independently reloads and locks the durable row, stages no write,
and closes the transaction with a detached bounded ROLLBACK. A separate
one-shot proxy suppresses the successful ROLLBACK acknowledgement and proves
the resolver still returns the same `ExistingExact` fence rather than
downgrading locked durable evidence to UNKNOWN.
The upstream Admission resolver applies the same rule only to a complete
positive permanent-consumption join. Its no-row `RESOLVE_ONLY` branch remains
UNKNOWN when the ROLLBACK acknowledgement is lost and exposes no retry Record;
only a fresh locked resolver transaction may prove that absence again.
An independent signed state chain then corrupts one authoritative fact at a
time under the disposable superuser fixture: a missing effect tombstone, a
payload/digest mismatch in the consumer outbox, and a state-transition digest
mismatch. Every case must return manual conflict, expose no terminal value, and
leave the fence `ARMED`; only restoration of every exact fact permits the sole
terminal commit and exact replay.
Production terminalization remains STOP until these candidate schemas are
promoted through reviewed migrations and wired into Workflow authority.
A repository-wide release-boundary test additionally fixes
`ReleaseSchemaMax=54` and scans every non-test production `.go` and `.sql`
file. Only the exact Admission and fenced-dispatch candidate adapter
directories may contain their schema names, PG adapter import, authoritative
loader/consumer function names, or terminal fence relation. Test and candidate
SQL fixtures remain isolated under `tests`. Promotion must therefore be an
explicit reviewed contract change; copying candidate SQL or a constructor call
into any `internal`, migration, command, Workflow, or payment path cannot pass
the candidate gate.

The admission PostgreSQL Store, narrow fenced-consumption resolver, and fenced dispatch PostgreSQL Store
also freeze their complete exported function, method, type, alias, constant,
variable, struct-field, embedded-field, and interface-method surfaces, including
the exact public function, method, field, interface, and underlying scalar type
signatures. A future raw transaction accessor, alternate join/consume entry,
caller-selectable authority field, credential capability expansion, or terminal
shortcut cannot silently bypass the authoritative join while the candidate
remains isolated.

Once `COMMIT` may have been sent, any unproved result is commit unknown. Only a
driver's direct positive proof that COMMIT was not sent, or PostgreSQL's
explicit commit-rollback acknowledgement, can be treated as known rollback.
Deadline, EOF, connection loss, mixed/wrapped/joined errors, and unknown
classification dominate and mint no permit.

## Budgets and lock order

The immutable cross-package budget proof is 75 seconds outer dispatch, 70
seconds pre-wire, 10 seconds Arm, 60 seconds after Arm, and 55 seconds minimum
at callback admission. Both PG transactions set local `lock_timeout=3s`,
`statement_timeout=4s`, `idle_in_transaction_session_timeout=70s`, and
`synchronous_commit=on`. Arm keeps two seconds for commit/rollback completion;
the armed delegate uses the bounded acquisition/provider slice and a single
five-second detached completion budget.

Before touching a runtime binding or any other authority row, the fixed
SECURITY DEFINER entry revalidates the current session and owner role
attributes, bidirectional memberships, database TEMP/CREATE, every W2CPAY
schema, relation, column, sequence and function privilege, PUBLIC grants, and
the fence owner's global default function ACL. Its exact runtime/function
allowlist expands only when the separately installed Admission candidate adds
the three consumption façades. After that catalog-wide gate, the protected
lock order is:

1. runtime binding `FOR SHARE`;
2. the intent candidate's three domain-separated advisory identities,
   deduplicated and sorted as signed `bigint` values;
3. policy root, active effect, immutable endpoint manifest, CA generation and
   canonical CA material, current client mapping and immutable credential;
4. the durable intent, global-effect, and `(principal,idempotency)` paths;
5. the three fence uniqueness paths for Arm, or exact ARMED fence for dispatch,
   always last.

The public Arm projection returns only selector scalars, canonical durable
intent/request bytes, current policy digest, and current principal binding.
The full endpoint/CA/certificate/opaque-locator projection is owner-only and is
available to the armed callback transaction only after fresh exact ARMED
revalidation. Go independently parses canonical intent/request/manifest, CA
bundle, and public certificate chain and compares all hashes, revisions,
generations, mappings, and raw bytes before acquiring a signer.

The existing protected effect revoker is replaced. It pre-reads identities
only to acquire the same sorted advisory barrier, then locks root and effect,
rechecks them, rejects every same-principal ARMED fence, and only then mutates.
The base candidates have no CA or client-mapping rotation writer. Such writers
remain STOP; future sole entry points must take the same barrier/root-first
order and reject a matching principal or shared-CA ARMED fence before mutation.

## ACL and trusted-application boundary

In the base fence phase each dispatcher login receives schema usage and exactly three fixed-search-path
SECURITY DEFINER primitives: minimal Arm authority load, insert/exact-load Arm,
and exact ARMED endpoint load. It receives no table DML/SELECT, TEMP, base
schema usage, legacy raw dispatch entry, owner helper, creator, or revoker
authority. The old raw dispatch login bindings are removed and its entry point
is revoked from both old and new runtime logins. Only the new NOLOGIN fence
owner may call the nested raw endpoint loader.

After the Admission candidate installs the authoritative join, each separate
consumption login receives only the three fixed-search-path consumption
facades. Dispatcher logins are explicitly denied those facades; consumption
logins are explicitly denied all Arm/dispatch facades. Both modes retain zero
relation, column, sequence, TEMP, CREATE, membership, raw helper, and unrelated
schema capability. Consumption bindings stay inactive until every facade,
revoke, grant, and owner dependency is installed, then activate last.
The real PostgreSQL consumer suite injects relation, column, sequence, extra
function, unrelated-schema USAGE, schema CREATE, database TEMP, high role
attribute, membership, and owner default-ACL drift one at a time. Each drifted
call must return manual conflict while the fence remains ARMED; only after the
exact revoke/restore sequence may the consumer create the sole terminal fence
and replay it exactly.

This remains a trusted Go factory/call-graph candidate rather than a database
one-shot capability protocol. PostgreSQL cannot verify a process-local permit
CAS. The Store now owns an internal credential broker: only after the trusted
ARMED permit is consumed and the exact locked endpoint/fence join succeeds does
the broker mint a non-exported HMAC-bound ticket for that fence, locator,
principal, mapping generation, and client SPKI. The broker atomically consumes
the ticket before calling the underlying provider; copied tickets race to one
provider acquisition, while wrong-issuer, wrong-fence, wrong-locator, and zero
tickets touch no provider. Thus a database login issuing the three SQL
primitives cannot by itself acquire the Store-owned signer lease.

Production must additionally give the broker exclusive ownership of the HSM
provider capability. If arbitrary application code, an old process, or the SQL
credential holder can independently call the same HSM/provider, it can still
bypass the Go ticket. Application/HSM split brain therefore remains a STOP,
and the database role or endpoint material alone is not wire authority. A
separate process broker or Witness-verifiable one-shot capability is still
required when the application process itself is inside the threat model.

The isolated `internal/finalityanchorwitnesshsmbrokerv3` composition now keeps
the first process-local creation permit entirely inside the future broker
process as well. Its only production constructor accepts the concrete durable
intent creator and concrete fenced dispatcher; `SubmitV3` calls creation once
and passes a known-new result directly to the sole dispatch call without ever
returning `CreationResultV2`, a permit, endpoint, signer, locator, certificate,
or raw client. Existing/unknown/unavailable/conflicting creation outcomes make
zero dispatch calls, and every post-permit dispatch failure becomes permanently
resolve-only or unknown rather than a resend. Shutdown rejects new submissions
before draining the dispatcher. A failed drain remains closed to submissions
but retryable; it cannot turn a later shutdown call into a false success, so an
external startup fence or HSM provider must remain held until shutdown returns
nil.

The broker contract proves one-shot dispatch across every layer: the HTTP
boundary authenticates, seals, and submits once; `BrokerV3.SubmitV3` creates
and dispatches once; and the concrete pipeline invokes `CreatorV2.Create` and
`DispatcherV2.Dispatch` once. Those authority paths cannot add a retry loop or
goroutine without failing the candidate gate.

This composes the future process boundary but does not yet authenticate an IPC
peer or create a separate executable. Production still requires a broker-only
database login, exclusive HSM mount/identity, external startup-fence lease, and
an authenticated bounded local RPC carrying only comparator IntentSpec fields.

The isolated `internal/finalityanchorwitnesshsmbrokerhttpv3` package now defines
that bounded RPC surface as an internal candidate: exact POST path and JSON
media type, strict four-field decoding with duplicate/unknown/null rejection,
transport-supplied peer-to-principal authorization, decoded request limits, and
a status-only response that always says mutation retry is forbidden. It accepts
no permit, endpoint, signer, locator, certificate, Record, operation override,
or caller-selected policy. Its concrete mTLS candidate independently verifies a
TLS 1.3 client-auth chain against a canonical ordered root set and maps only the
verified leaf SPKI to one peer/principal pair; HTTP identity headers are ignored,
session resumption is rejected, and the returned server TLS configuration is
defensively cloned. There is still no protected root/mapping provisioning or
rotation writer, listener, separate executable, broker-only login, Unix-peer
alternative, or exclusive HSM deployment assembly.

`internal/finalityanchorwitnesshsmbrokerserverv3` now composes the concrete
broker handler and mTLS authority into a one-shot, caller-listener-owned server
with fixed read/write/header limits and no hidden production goroutine. Its
one-shot state is permanent even when the first listener fails: the same
server identity and broker instance cannot be restarted on a second listener.
Constructor, Serve, and Shutdown authority paths also reject loop-based retry.
Its
shutdown first stops acceptance and drains every HTTP handler, then drains the
retryable Broker/Dispatcher, and only then releases an idempotent protected
server-identity lease. Any failure keeps the server closed to new work but
returns non-nil so the startup gate must retain its external fence and HSM
provider. The server validates that the protected server certificate is a
bounded ServerAuth chain whose signer public key exactly matches its leaf; a
failed identity release retries without redraining the already stopped broker.
This remains a library candidate, not a process executable or credential
provider.

A repository-wide composition AST keeps that status enforceable: broker core
may be consumed only by the broker HTTP/server packages, broker HTTP only by
the server, and the server itself by no production package or command. A future
executable must therefore make the HSM/startup-fence review an explicit contract
change instead of silently importing the library.
The same boundary now fixes `ReleaseSchemaMax=54` and scans every non-test
production `.go` and `.sql` file, not only ordinary Go imports. Outside the
fenced PostgreSQL adapter and the three isolated broker candidate directories,
copying the private submit path, broker package paths, armed-fence SQL ABI, or
ticket/server-identity capability names is rejected. This prevents an internal
package or SQL file from recreating the raw RPC or signer path while avoiding
the protected constructors. It is an activation guard only: no broker process,
HSM mount, database login, startup lease, migration, command, or route is added.
The same contracts now enumerate every exported function, method, type,
constant and variable across the broker, HTTP/mTLS and server packages. An
accessor or alternate constructor that could expose the creator, dispatcher,
permit, signer lease or restart authority cannot be added without an explicit
security-contract change.
They also enumerate every exported type alias, struct field, embedded field,
and interface method.
This prevents a future field or interface expansion from silently turning an
otherwise frozen type into a new creator, dispatcher, permit, signer, identity,
or lifecycle capability channel.
The shared broker surface matrix additionally freezes the exact parameter and
result types of every exported function, receiver method, and interface method,
plus each public field type. Retaining an allowed name while widening its
signature can therefore no longer create a hidden authority path.

## STOPs before production

- PostgreSQL ARMED is durable on one acknowledged primary, but it is not an HA
  or split-brain fence. Old-primary writes, asynchronous failover, lost WAL,
  snapshot restore, and a copied runtime/HSM credential can escape it. Startup
  must remain disabled until the old primary is fenced and authoritative
  Witness/admission high-water reconciliation completes. A production HA
  design needs a Witness-verified epoch/token or equivalent external fencing.
- Restore must default all fenced runtime bindings disabled. There is no
  restore/re-enable protocol here.
- Credential providers must accept only preconfigured opaque locator IDs and
  return stable, concurrency-safe leases whose `SignerV2`, `Public`, `Sign`,
  and idempotent `ReleaseV2` are provider-hard-bounded. Arbitrary software/HSM
  signers can otherwise make shutdown unbounded.
- There is no protected CA/client-mapping writer. The admission-owner complete
  join, Go resolver, direct real-PG call, canonical Engine admission, fence
  terminal, and exact Workflow journal application exist as isolated candidate
  evidence; production migration and production assembly remain absent.
- PostgreSQL catalog ACL checks do not fence a concurrent administrator
  `GRANT`/`ALTER ROLE`; the production admin plane must serialize role changes.
  The isolated
  `tests/candidates/schema56_postgres_admin_plane_serialization` model freezes
  the local `ACTIVE -> CHANGING -> STOPPED` lifecycle and exact stopped-evidence
  join, but deliberately provides no production re-admission or superuser
  fence.

## Candidate runner

The opt-in runner uses the repository-owned Docker lifecycle, one disposable
PG16 fixture and explicit data volume, pinned images, bounded diagnostics,
exact run-label cleanup, race tests, atomic coverage, and SQL/ACL contracts.
Do not use ad-hoc Docker commands.

```powershell
$env:W2CPAY_RUN_FINALITY_ANCHOR_WITNESS_DISPATCH_FENCE_PG_V2_CANDIDATE = `
  'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_WITNESS_DISPATCH_FENCE_PG16_FIXTURE'
./tests/candidates/finality_anchor_witness_dispatch_fence_pg_v2/run.ps1
```

For an offline rerun, `W2CPAY_WITNESS_DISPATCH_FENCE_PG_V2_MODULE_CACHE_SEED`
may point at an existing read-only Go module cache containing pgx v5.7.6. The
runner keeps its normal disposable labeled cache and network preload when this
optional seed is absent; either path still executes tests with `-mod=readonly`.

The runner is candidate evidence only. It must not be interpreted as closing
the HA, restore, arbitrary-SQL/HSM, writer, or production admission terminal STOPs above.

The runner also freezes the final V28 exact-paid receipt constituent: a
code-owned 23-field `HOLD_PENDING` creation snapshot. Its narrow encoder
derives the Hold state, version, eleven NULL lifecycle facts, one owner time,
and the exact 24-hour ACK deadline; it does not reuse the mutable dark-candidate
whole-row Hold digest. This completes the candidate row-codec set only. The
sole SQL source, replacement of the legacy random-ID/time Hold trigger,
migration, runtime roles and executable remain unassigned, so both production
H1 markers remain absent and H1 stays open.
The package-private grouped generation plan then composes the five frozen
codecs and canonical receipt from one simulated locked fact set, rejecting
cross-table identity, amount, event, version and owner-clock splices. Its fixed
write-order inventory is planning evidence only: it has no SQL, pgx handle,
callback, transaction or exported constructor and does not assign
`EXACT_PAID_SQL_SOURCE`.
The next non-activating gate freezes the exact-paid SQL source and atomic
Schema57 cutover requirements. Its package-private inventories bind the sole
facade shape, authority/lock/clock/write-order rules, the old M28 matcher and
M34 Hold-trigger identities, the no-dual-writer ordering and explicit
refusals. The inventory has a stable digest, but its approval accessor always
returns `UNASSIGNED`. There is still no SQL body, migration, role, grant,
command or production consumer.
The package-private fresh locked-facts trace now validates the scalar pre-read,
sealed consumption authority and all 12 M55 money-lock families before calling
the grouped plan. It binds only step, code-owned lock mode, canonical scope
keys and observed target keys. It rejects order/cardinality/key/residue drift
and reproduces the existing receipt exactly, but defines no SQL column or NULL
ABI and proves no database lock, SERIALIZABLE transaction, loader or writer.
`EXACT_PAID_LOCKED_FACTS_SQL_ROW_ABI` and `EXACT_PAID_SQL_SOURCE` remain
`UNASSIGNED`.

Candidate A5 extends only the next raw ABI boundary after chain-asset A4. It
uses two separate code-owned queries: the complete Schema54 transaction row
`FOR UPDATE`, then the complete current finality-policy row `FOR SHARE` through
the scanned `chain_asset_id`. Its dedicated managed PG16 runner verifies all
47 physical cells, native nullable/numeric/JSONB types and both real lock
conflicts in one rollback-only SERIALIZABLE transaction. It assigns no
BusinessRoot, finality decision, loader or production consumer.

Candidate A6 freezes only the following 12-column finality-decision row by its
single code-owned UUID scope and locks it `FOR UPDATE`. Its dedicated managed
PG16 proof validates native nullable cells, the transaction identity binding,
a real second-session update conflict and exact fixture cleanup. Decision
evidence, policy snapshots, quorum evaluation and all later families remain
outside this candidate, and no production consumer is added.

Candidate A7 then freezes three separate provider-configuration observations
using only the already-locked A6 decision UUID. Selected immutable evidence and
attestations derive the group/provider/endpoint identities, after which the
complete 16/14/22-column rows are UUID ordered and locked in the fixed
group -> provider -> endpoint `FOR SHARE` order. Its dedicated managed PG16
proof scans two complete topologies and proves all three real lock conflicts.
It does not evaluate status, config versions, quorum, independence, freshness,
finality or payment authority, and adds no production consumer.

Candidate A8 is a newly assigned test-only number for the next already-ordered
`provenance-aggregation-promotion` family; it was not historically preapproved.
Three independent literal queries scan complete 8/13/19-column rows through the
code-owned transaction -> scanned aggregation -> promotion key chain and lock
only their own relations `FOR SHARE`. Its managed PG16 proof reuses SQL069's
real capability-driven EXACT Activation/promotion path, validates all native
cells and three lock conflicts, and leaves the legal fixture unchanged. It
does not join or classify these rows, prove the full A6/A7 anti-splice chain,
or add a loader, source, migration, role, command or production consumer.

Candidate A9 is a newly assigned test-only number for the following already
ordered `observations-groups-manifests` family. Observation A then B are read
from the A8 aggregation semantic slots as separate complete 13-column rows and
locked `FOR SHARE`. Their derived group and manifest UUID pairs are sorted and
verified as exact sets; complete 16-column groups are locked `FOR SHARE`, then
complete 12-column manifests are first locked `FOR UPDATE`. Its managed PG16
proof retains A5 and A8 locks in the same current-primary SERIALIZABLE
transaction, rejects incomplete/non-canonical sets, proves real update and FK
lock conflicts, and leaves SQL069's legal fixture unchanged. It proves only
A8 -> A9, does not close the A6/A7 -> A8 anti-splice gap, and does not read or
decide revocation, activation, finality or payment authority.

Candidate A10 is a newly assigned test-only number for the following
`activation-attestation-and-request` family; it was not historically
preapproved. Retained A8 provenance and promotion must agree on the attestation
UUID before a complete 14-column attestation row is locked `FOR UPDATE`. The
complete 27-column request row is then located only through the scanned
attestation `request_id` and locked `FOR UPDATE`. A9 manifests remain held and
are not reacquired. Its managed PG16 proof retains the local A5/A8/A9 suffix,
rejects missing and cross-slot spliced keys, proves both row lock conflicts and
FK-backed activation/revocation conflicts, and leaves SQL069's legal fixture
unchanged. It still does not prove the complete A4/A5-policy/A6/A7 prefix, M55
loader, production wiring or H1 closure.
Candidate A11 is likewise newly assigned and test-only for the next
Wallet -> latest compliance -> Store -> Merchant family. It scans complete
30/13/18/10-column rows and takes `FOR UPDATE`, `FOR SHARE`, `FOR SHARE`,
`FOR SHARE` locks in that order. Latest compliance is selected by the locked
Wallet UUID with `(checked_at DESC, id DESC)` ordering and must match the
protected pre-read candidate. Its SQL071 PG16 proof retains only the local
A5/A8/A9/A10 suffix. It does not add `wallet.store_wallets`, prove full
phantom/SSI retry behavior, close the A4/A5-policy/A6/A7 prefix, or assign a
loader, production wiring or H1 closure.
Candidate A12 is newly assigned and test-only for the following
PaymentIntent -> Invoice family. Protected pre-read UUIDs select the complete
17-column PaymentIntent and complete 47-column Invoice rows, each `FOR UPDATE`.
Only after both locks are held are current-Invoice and A11 tenant/Wallet/asset
bindings checked. Its SQL071 PG16 proof retains the local A5/A8/A9/A10/A11
suffix and rolls back unchanged. It does not place `wallet.store_wallets`,
close the A4/A5-policy/A6/A7 prefix, implement steps 10-12, prove complete
whole-transaction SSI retry, or assign loader, production wiring or H1 closure.
Candidate A13 is newly assigned and test-only for Reservation -> suffix policy.
The protected Reservation UUID locks its complete 16-column row `FOR UPDATE`;
only the scanned Store/asset/config-version tuple then locates the complete
12-column policy row `FOR SHARE`. Status, release, Wallet, amount and time are
not locator predicates. Its SQL071 PG16 proof retains the local
A5/A8/A9/A10/A11/A12 suffix and rolls back unchanged. It does not close the
A4/A5-policy/A6/A7 prefix, steps 11-12, final reread, whole-transaction retry,
loader, production wiring or H1 closure; `wallet.store_wallets` remains unplaced
at A13 and is assigned only by the later test-only A18 integration gate.
Candidate A14 is newly assigned and test-only for the complete existing
Allocation set. The retained locked Invoice UUID selects all 24 Schema54
columns with only `invoice_id=$1`, orders `(allocation_sequence NULLS FIRST,
id)`, and holds `FOR UPDATE`; the amount total is computed only after complete
row iteration. SQL071 proves the legitimate empty-set path and an observable
predicate lock, but no approved positive Allocation fixture or concurrent
`40001` proof exists. Step 12, final reread, retry, loader, production wiring
and H1 closure remain open.
Candidate A15 is newly assigned and test-only for the M45 mutable effect
suffix. It locks active attempts, all paid deliveries, unpublished paid Outbox
rows and the Hold, in that exact relation order and UUID-ID order, while using
immutable `webhook.events` only as the Invoice scope bridge. SQL071 proves the
four empty-set queries and rollback-only behavior; it does not provide a
positive effect graph, real `40001`, final reread, retry, loader, production
wiring or H1 closure.
Candidate A16 is an unapproved test-only placement probe for the four-column
Schema54 `wallet.store_wallets` row left out of A11. The exact Store/Wallet pair
is read without a status predicate and held `FOR SHARE`; Go rejects missing,
inactive or spliced rows. A two-session PG16 case proves only that the proposed
Wallet -> latest compliance -> mapping -> Store -> Merchant sequence composes
with migration 22's Merchant/Store-share then Wallet-`SKIP LOCKED` admission
shape. Global placement, every-writer audit, phantom closure, A11-A15 retained
integration, final reread, retry, loader, production wiring and H1 closure stay
unassigned.
Candidate A17 is the separate Schema54 closed-world StoreWallet writer and
missing-pair INSERT gate. It enumerates W2CPAY table/column ACLs, recursive owner
membership, default ACLs, function/procedure bodies and EXECUTE grants, views,
triggers, rules and policies, plus non-test Go/SQL. Only NOLOGIN
`w2cpay_table_owner` has W2CPAY write reachability; the sole catalog reader is
the state-owner SECURITY DEFINER PaymentIntent primitive with its API-session
guard. A Wallet lock blocks an exact missing-pair INSERT through the FK, and the
INSERT succeeds only after release with zero paid-business residue. Superuser,
migration-admin, table-owner and session-replication controls remain an
external admin boundary. A16 global placement, A11-A15 integration, final
reread, retry, loader, production wiring and H1 closure remain unassigned.
Candidate A18 is the test-only retained-prefix integration gate. It splits A11
after Wallet and latest compliance, acquires the exact A16 StoreWallet row once,
then continues with Store, Merchant and the unchanged A12-A15 chain. SQL071
proves the complete mapping fact reaches the empty effect suffix in one
current-primary SERIALIZABLE transaction; missing and disabled mappings stop
before Store, splices fail closed, and full-prefix UPDATE/DELETE conflicts are
retained. This assigns only the test-only StoreWallet lock position. Final
semantic reread/projector, whole-transaction retry, loader, production wiring
and H1 closure remain unassigned.
The following candidate-only PG16 propagation case uses the same 970-byte Go
golden as an explicit admin test seed. In one rollback-only transaction it
proves exact bytes and SHA survive Admission, `consumer_outbox`, the complete
StoredConsumption join and the ConsumedFence outcome binding. It also proves
the binary envelope cannot enter generic Workflow and leaves projection,
receipt and ACK counts unchanged. The transaction rollback restores the
original ARMED fixture. A self-hashed malformed seed is intentionally shown to
fit the physical columns, so the owner-only provisioner remains an explicit
production blocker.
The package-private PostgreSQL row-ABI/loader requirements gate now freezes the
future pinned-current-primary, one-SERIALIZABLE-transaction, authority-first
and 14-family ordering constraints. It requires code-owned typed raw rows and
separate fresh absence/replay cardinality proofs while forbidding decisions,
digests, dynamic queries, row text, loader writes, callbacks and caller-owned
transaction handles. The inventory has a stable digest, but its approval
accessor always refuses and no query, column, scan type, pgx adapter or loader
exists.
The test-only exact-paid nonactivation surface guard now freezes every exported
type, field, interface, function, method, constant, variable and signature in
the assembly package. It permits only the generic assembly/Workflow surface
and the reviewed exact-paid receipt codec. Its whole-repository non-test scan
also rejects renamed exact-paid wrappers, aliases, interfaces, raw facade SQL
and new production importers. This adds no carrier, row ABI, loader, source,
migration, runtime role or command.
The package-private stored-envelope Invoice mapper also replaces
fixture-populated authority strings and caller-provided payloads. Its anchor
contains only the sealed Workflow handle, `StoredConsumptionV2` and the exact
`ConsumedFenceV2`. It parses the immutable consumer-outbox bytes as the
protected-effect envelope, binds the outer digest through Stored outcome into
the fence, and matches the inner locator to the locked Invoice ID/version.
Cross-root/effect/intent/Invoice/version/Record/outcome/fence splices fail
closed, and the resulting receipt is fed through the same fresh trace and
grouped plan. This pure mapper still proves no PostgreSQL load, lock,
transaction, physical carrier, row ABI or writer.
The package-private exact replay conformance validator then rechecks one
permanent receipt against exactly one current PAID Invoice, Allocation,
three-row History set, three logical Outbox rows, Hold creation projection and
immutable consumer-outbox ACK. It returns the original receipt bytes with no
commit and no write order. The predecessor Invoice row is intentionally absent:
its digest remains only the receipt's permanent historical commitment, while
mutable Outbox delivery state is outside the replay input. Missing, duplicate,
partial or cross-bound facts fail closed. This remains a pure candidate and
does not define a PostgreSQL row ABI or source.
The replay-specific locked-facts trace then joins that already validated
permanent result to the same 14 code-owned semantic families used by the fresh
trace. Its last two families require the exact receipt-bound Allocation, three
History rows, three logical Outbox rows, Hold, permanent Workflow receipt and
immutable protected ACK. It returns the same receipt with no commit or writes,
and excludes mutable delivery state. The keys remain semantic evidence only:
they do not define PostgreSQL rows, scan columns, NULL encoding, a loader or
real lock acquisition.
The protected Invoice locator candidate now freezes a separate three-field
typed preimage (`intent_id`, Invoice UUID, expected pre-transition version),
with a 120-byte golden. Its durable-effect carrier remains explicitly
`UNASSIGNED`, and an unconditional refusal prevents the canonical bytes from
being treated as sealed authority. The generic Workflow journal target/version
remain unrelated mechanics fields and cannot substitute for this locator.
The private protected-effect envelope candidate then groups one canonical
`EffectPayloadV2` and that locator under a separate domain and outer digest,
rejecting cross-intent or noncanonical pairs. It still selects no relation,
column, provisioner or cutover: the carrier is `UNASSIGNED`, the envelope is
accepted only when already sealed inside a synthetic StoredConsumption in the
pure mapper tests, and the existing Workflow wire shape is unchanged.
The package-private durable-carrier requirements gate now freezes the required
outer-envelope-to-Stored-outcome-to-ConsumedFence digest chain, exact-one
immutability, same carrier bytes for fresh/replay, and the future review fields
for physical ownership, ACL, provisioning, lock order, commit resolution and
restore. Its stable inventory does not select any relation or column and its
approval accessor always refuses; test/admin fixture inserts are not a
production provisioner.
Candidate A now narrows the physical binding to the existing immutable
`effect_consumer_authorities.payload_raw/payload_sha256` pair. The PG16
catalog contract proves its exact columns, effect/intent/outbox uniqueness,
owner-only ACL, digest constraint and immutable trigger, and proves the generic
Workflow route remains a strict 13-key JSON route with no exact-paid fallback.
The candidate does not approve a production carrier or provisioner: fixture
inserts remain seeds, malformed self-hashed envelopes are not business
authority, and `EXACT_PAID_PROTECTED_EFFECT_ENVELOPE_CARRIER` remains
`UNASSIGNED`.
The package-private owner-only provisioner requirements now freeze the next
review boundary: one pinned current-primary SERIALIZABLE owner transaction,
authority locks before the global money locks, sealed-intent plus locked-Invoice
locator derivation, exact insert or exact replay, and fresh resolution after an
unknown commit. The approval accessor still always refuses and no callable
provisioner, PG adapter, SQL source, role, migration or command is added.
The package-private owner-derived envelope source requirements additionally
freeze the 13-key generic Workflow mechanics inventory before any envelope
producer can be reviewed. Seven fields have protected-row or code-owned
comparator sources; `operation_id`, target aggregate, expected/next versions
and expected/next state digests remain explicitly `UNASSIGNED`. The gate never
constructs an `EffectPayloadV2`, locator, envelope or carrier row, and fixture
journal values remain non-authoritative.
Candidate A1 now narrows the six still-generic mechanics comparators to columns
11 through 16 of the existing protected Intent `effect_authorizations` row.
The PG16 contract proves their exact types, ranges, `expected+1` relationship,
distinct state digests, owner-only ACL, and immutability across legal
revocation, while keeping them out of `load_current_authority_v2`. This is a
catalog-shape candidate only: the fixture literals are not an owner-derived
source, and no producer, provisioner, loader, migration, runtime grant or
command has been approved or added.
The test-only private A1 conformance oracle then proves that a seal-valid Handle, locked
DurableIntent comparator, canonical EffectPayload and private A1 observation
agree on all 13 payload fields. It is error-only and has no payload constructor,
raw bytes, digest input, PostgreSQL access, envelope/locator output or non-test
consumer or production Intent import. The check therefore closes a semantic splice gap without turning A1
fixture values into an owner-derived source; source approval remains refused.
The same test-only oracle also accepts separate fresh and replay comparator
sets only when both are independently valid and their canonical payload bytes
and A1 mechanics observations are identical. This closes a path-parity gap in
which two locally valid paths could otherwise select different operation,
target, version or state comparators. It still creates no payload or envelope,
selects no source and leaves source/provisioner approval refused.
The next test-only private candidate models the complete owner-source and
provisioner state machine without defining a production adapter. A lookup may
name only the business root and effect. The private transaction binds that
root before creation/Admission locks, then completes the money/Invoice lock
boundary, derives the canonical payload/locator/envelope, and performs either
one exact carrier insert or an exact locked replay. It exposes only five sealed
statuses. COMMIT acknowledgement loss is `UNKNOWN`, is never retried inside the
attempt, and a fresh invocation resolves the immutable row. The candidate adds
no production importer, PG row ABI, SQL function, role, grant, migration,
command or business write; source, carrier and provisioner remain unassigned.
The partial A2 follow-up freezes two private literal query/scan ABIs without
turning the state-machine Store into a production adapter. The creation-source
query projects 31 ordered non-NULL cells from `effect_authorizations` joined
to `durable_intents`; the carrier query projects its exact five physical cells.
Both take only the effect ID, use `FOR UPDATE`, and reject wildcard, row-text,
JSON-text and dynamic projections. A real PG16 test executes the queries in one
SERIALIZABLE current-primary transaction, verifies canonical raw bytes and Go
scan types, then rolls back and proves zero fixture rows remain. This is not the
complete locked-facts ABI: BusinessRoot and all fourteen money/Invoice
families remain unassigned, as do the loader, SQL source, migration, roles,
grants and command.
The partial A3 follow-up adds one test-only exact-positive raw observation. Its
literal 64-cell query projects the four immutable Admission tables (37 cells)
and the unique terminal Fence row (27 cells), locks Admission `FOR SHARE` and
the already-`CONSUMED` Fence `FOR UPDATE`, and scans bytea/timestamptz values
without text conversion. The real PG16 proof reuses the committed Admission ->
Fence fixture, compares all cross-table identity, record and outcome bindings
inside one current-primary SERIALIZABLE transaction, and rolls that read
transaction back. It does not query BusinessRoot, construct sealed domain
objects, choose fresh/replay, classify absence/partial/duplicate/splice states,
or add any callable or production consumer.
The partial A4 follow-up moves to the next code-owned lock family without
changing this runner's isolated witness schema. A separate managed Schema54
runner applies migrations 000001 through 000054 and freezes the complete
14-cell `chain.chain_assets` row: one native UUID lookup, exact catalog
order/type/non-NULL metadata, native pgx scan types and `FOR SHARE`. Its PG16
SERIALIZABLE fixture is rollback-only. BusinessRoot, downstream money/Invoice
families, cardinality classification and the production loader remain
unassigned.
Its real-pgx case provisions canonical durable intent/request, CA, client
certificate, mapping, and credential rows, then proves a known NEW Arm commit,
one exact ARMED callback, and an existing-ARMED second call with zero callback.
After installing the admission candidate, a second real-pgx phase runs the
actual admission `EngineV2.Admit` path to atomically create its journal,
tombstone, state transition, ledger state, and consumer outbox. A following
fresh-resolution case first forces PostgreSQL to roll the Admission transaction
back while suppressing the COMMIT response. The caller receives UNKNOWN, then
a new bounded resolver transaction proves the durable intent is still
`RESOLVE_ONLY`, all four consumption fact families and ledger writes are absent,
and only the Store-pinned exact Record is available for a later local Admit.
The real-PG recovery then discards the caller's original Record variable and
uses that returned Store-pinned value as the sole input to the successful local
Admit, proving the persistent pin rather than caller memory drives recovery.
The same fixture then exercises the committed-ACK-loss branch. A following
fence phase reloads that authoritative join and proves
the narrow resolver returns unknown after the deliberately lost
durable-COMMIT acknowledgement, exact replay thereafter, and leaves one
CONSUMED fence. The real PostgreSQL phase also submits 100
concurrent copies of that exact StoredConsumption comparator; every call must
reload the authoritative join, return the same sealed CONSUMED fence, and
leave the single terminal row unchanged.
The base real-PostgreSQL phase also injects role-attribute, role-membership,
database TEMP, schema CREATE, relation, column-only, sequence, helper-function,
and owner-default-ACL drift one at a time. Every case must fail before Arm with
zero durable fence, signer acquisition, callback, or wire authority, and each
grant is removed before the next case. Only after all drift grants are removed
does the test run the ordinary trusted path once to restore the standard ARMED
fixture consumed by the later Admission chain.
While the normal callback holds the endpoint/fence transaction, a revoker for a
different effect of the same principal must be blocked by the exact dispatch
backend; after release it must fail `P2103` and leave both root revision and
the other effect unchanged. The runtime login must also receive `42501` from
the legacy raw endpoint and the owner-only nested endpoint loader.
