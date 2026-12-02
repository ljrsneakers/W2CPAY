# Finality anchor Witness HA fence PostgreSQL V3 candidate

Status: **isolated candidate; H1 remains open**.

The pure HA-fence envelope package now has a repository-wide AST contract that
freezes its two canonical entry points, exact request-digest construction and
strict parse sequence, import set, and the three explicitly allowed consumers.
The PostgreSQL executor keeps its separate call-graph isolation contract.

The Witness HTTP V3 adapter now has its own repository-wide AST contract. It
freezes authentication, route permission, framing and body limits, generation
promotion, and fenced mutation in source order, and permits only the HA-fence
executor plus the disposable exact-ledger integration harness to import it.

This add-on installs `begin_fenced_key_v3` beside the exact-ledger V2
candidate. It locks the request key, singleton deployment epoch, and current
principal authorization generation in the same READ COMMITTED transaction
used by the exact-ledger Engine. A mismatch raises `P3001`; the Go Store maps
that to a conflict without invoking the result factory.

The add-on revokes the mutator runtime's access to bare `begin_key_v2`, so that
database login cannot select between fenced and unfenced mutation entry points.
Historical Resolve remains V2 and uses the separate resolver login.

A repository-wide Go AST contract freezes the candidate executor while this
authority remains unreleased. Only `New` and `ExecuteFencedMutationV3` form its
public authority surface. Envelope/request validation must precede construction
of exactly one request-scoped fenced Store and Engine, followed by exactly one
Engine execution with no retry loop or goroutine. The only permitted repository
consumer is the existing disposable integration harness.

The shared HA-fence surface contract additionally enumerates every exported
type, field, constant, variable, function, method, JSON tag, and exact signature
in the core and PostgreSQL packages. Adding an alternate factory, exposing the
pool or request-scoped Store, or widening `ExecuteFencedMutationV3` therefore
fails the candidate gate before it can become a new authority path.

The exact-ledger dependency has a separate narrow surface contract for its HA
delta: `FenceExpectationV3`, `FencedStoreV3`, `NewFencedStoreV3`, the sole
transaction method, and the fixed eight-argument `begin_fenced_key_v3` SQL ABI.
The rest of the established V2 package is intentionally outside that V3 delta
allowlist.

Every fenced mutation now begins with an owner-only dynamic ACL assertion,
before input classification, the base ledger prelude, advisory locking, or a Go
result factory. It requires the exact mutator login, low-privilege runtime and
NOLOGIN owner attributes, zero bidirectional role membership, no database TEMP
or CREATE, no cross-`w2cpay_*` schema capability, no table/column/sequence
authority, and exactly nine callable functions. It also rejects PUBLIC function
execution and any owner default ACL grant to another role. The candidate sets a
global owner default function ACL because PostgreSQL's built-in PUBLIC EXECUTE
default cannot be removed by a per-schema default REVOKE.

The real PostgreSQL contract injects table, column, function, cross-schema,
membership, role-attribute, TEMP, and default-ACL drift in rollback-only test
transactions. Each must fail with `42501` while `synchronous_commit` remains
unchanged, proving rejection precedes the ledger prelude.

This is not a production migration. `advance_ha_fence_v3` is only a candidate
CAS primitive: it does not prove Witness acknowledgement, old-primary STONITH,
old application/HSM lease fencing, synchronous-replication RPO0, or safe
restore/re-enable. Those remain mandatory before `H1_POSTGRESQL_HA_FENCE` can
close.
The pure-core release-boundary test scans every non-test production `.go` and
`.sql` file and permits these SQL/Store capabilities only in the exact-ledger
fenced Store, HA-fence PostgreSQL executor, and fixed generation-promotion
PostgreSQL adapter. Formal migrations, commands and every other production
package remain rejected while `ReleaseSchemaMax` is 54.
