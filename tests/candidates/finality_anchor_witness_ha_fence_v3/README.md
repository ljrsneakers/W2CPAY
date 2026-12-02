# Finality-anchor Witness HA fence V3 core candidate

This isolated package introduces a canonical outer envelope without changing
the historical V2 mutation request or result-query digest. The envelope binds:

- immutable deployment root;
- monotonic cluster epoch;
- Witness authorization generation;
- exact canonical V2 mutation request bytes and SHA-256.

Parsing rejects unknown fields, noncanonical JSON/base64, digest drift, invalid
SQL-bigint generations, oversized input, and seal mutation. Returned bytes are
defensive copies.

This is not yet a production HA fence. The Witness HTTP/Store mutation
linearization point must atomically require envelope epoch/generation equal its
protected current values. Promotion must advance that Witness-visible value and
receive an authenticated acknowledgement before enabling the new runtime. Old
generations must remain resolvable by exact historical V2 request digest but
must never mutate again. Old-primary application and HSM access must also be
fenced. Until those pieces are connected, `H1_POSTGRESQL_HA_FENCE` remains
`ABSENT`.

The core contract additionally fixes `ReleaseSchemaMax=54` and scans every
non-test production `.go` and `.sql` file. Only the exact-ledger fenced Store,
HA-fence PostgreSQL executor, and generation-promotion PostgreSQL adapter may
contain the fenced-key SQL ABI, HA state/advance identifiers, request-scoped
fenced Store capability, or fixed generation load/persist/resolve functions.
Candidate SQL fixtures remain isolated under `tests`. Copying those identifiers
into another internal package, migration, command, payment, promotion core, or
HSM path therefore fails before the missing Witness acknowledgement, STONITH
and signer-fence requirements can be bypassed.

The candidate gate also freezes the complete exported declarations and exact
function and method signatures of both the pure envelope package and its
PostgreSQL executor. This prevents a future alternate constructor, mutable
authority field, raw Store accessor, or second execution method from bypassing
the existing call-graph isolation without an explicit security review.
