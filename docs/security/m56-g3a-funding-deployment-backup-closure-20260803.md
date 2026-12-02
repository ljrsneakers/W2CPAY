# M56-G3A funding, deployment and backup safety closure

Date: 2026-08-03  
Decision: **identified G3 P1 defects contained; Schema56 activation remains blocked**

## Closed defects

### Complete-set money reduction

`paymentmodel.Apply` can no longer accept a single Allocation. Money enters the
reference aggregate only through `ApplyCompleteSet`, whose input must contain
the complete immutable confirmed fact set. Missing existing facts, same-event
conflicts, unconfirmed facts and malformed historical PAID keysets reject the
entire operation. `{100,1}`, `{40,60,1}` and distinct V1/V3 transfers of `100`
reduce directly to `OVERPAID` without a transient paid fact or `EmitPaid`.
Post-paid additional money preserves the first paid generation and moves to
`MANUAL_REVIEW` without a second paid event.

The proof fields are an executable reference assertion, not a database lock.
No Schema56 persistence adapter is approved until a real PostgreSQL overlap
test proves SERIALIZABLE isolation, the Invoice row lock and an unpaginated
closed-set read. This remains an activation blocker, not a reducer bypass.

### Forward migration and release ceiling

Ordinary migration is bounded by the compiled `ReleaseSchemaMax=54`; unbounded
`up` is absent. The wrapped PostgreSQL driver acquires golang-migrate's own lock
before checking dirty state, current direction, release ceiling and exact
candidate authorization. A concurrent raw marker advance to V55 therefore
causes target V54 to refuse without writing a dirty/down marker.

`migrate lease-version 54` additionally holds the W2C operation fence and the
underlying migration lock after validating exact clean V54. Rollback retains
this lease through image replacement and all runtime health checks. The image
compatibility manifest binds `schema_lease_abi=1` so an older image cannot be
treated as implementing this protocol.

### Release and rollback authority

Production and staging cannot bypass the read-only release gate. Its only
stdout line binds the application, Admin Web, Checkout Web, Nginx and approved
rollback image digests plus the migration tree. Under the shared update lock,
Update first freezes the entire safe environment file through one descriptor
to a private mode-`0600` snapshot. Environment selection, secret/config checks,
Gate and all later Compose commands use only that snapshot, so a post-check
rewrite cannot change infrastructure images, mounts, endpoints or secret
paths. The snapshot is removed before the inode-checked lock is released.

Migration helper runs do not coordinate dependencies. Final startup explicitly
names the nine release services and uses `--no-deps`, so this release path
cannot replace PostgreSQL or Redis with an image outside release admission.

Update separately freezes the four pullable digest-qualified references before
admission, passes them into the gate and explicitly injects the same values
into every later Compose command. A post-gate environment rewrite therefore
cannot choose a different release image either.

Update adds a fresh 256-bit release-authority identity, writes canonical
mode-0600 V2 state atomically, and labels all nine release containers with that
generation. Before success it resolves each admitted registry reference to a
local Docker image ID and verifies both the expected image and generation on
each container. A healthy container with a different image or generation is a
failed release.

Update and rollback acquire the same inode-checked deployment lock. Rollback
requires every current runtime to match both the target image ID and the fresh
generation label. It atomically renames the approval to `.in-progress` before
the first image mutation; success deletes it and failure leaves it
non-replayable. A directory, symlink, stale generation, different target image,
consumed authority, ambiguous lease output or incompatible migration bytes all
fail before service replacement.

### Backup schema authenticity

The backup coordinator begins a read-only `REPEATABLE READ` transaction,
acquires the W2C operation fence, validates the sole clean V54 migration marker
and exports its PostgreSQL snapshot. `pg_dump --snapshot` imports that exact
snapshot. The framed Schema54 claim and dump bytes are now one database view;
before/after checks on a different dump snapshot are no longer used.

`backup.sh` accepts only the exact clean-V54 frame, encrypts the binary dump,
and signs metadata containing the database-reported schema version and archive
digest. A failed coordinator, invalid snapshot identity, dump error or invalid
frame removes partial artifacts.

## Verification evidence

```text
gofmt: PASS
go test -race ./internal/paymentmodel ./internal/platform/migration ./cmd/migrate: PASS
go test ./...: PASS
deploy 001/002/008/010/011: PASS
bash syntax and docker compose config: PASS
update.sh shellcheck: PASS

Release configuration TOCTOU:
  post-Gate application/PostgreSQL/Redis/secret-path poisoning was isolated
  frozen environment remained an ordinary mode-0600 file and was cleaned up
  nine services x image/generation drift (18 cases) all failed closed
  symlink and group/world-writable source environments failed before Docker

PostgreSQL 16.14 bounded migration:
  V54 clean with V55 present; lower target refused
  raw marker V55 race stayed clean V55; no down/dirty write

PostgreSQL 16.14 release lease:
  raw migration lock blocked while lease active
  raw marker advanced to clean V55 only after lease release

PostgreSQL 16.14 backup snapshot:
  backup was running after its V54 frame
  live marker changed V54 -> V55 -> V54 and a row was inserted
  restored archive remained marker 54:false and excluded the later row

all disposable checks: containers=0, networks=0, volumes=0
```

## Non-claims and remaining blockers

This closure does not create or approve `000056`, activate cumulative funding,
implement the Schema56 PostgreSQL writer, complete M29 V2/ACK containment, or
make the system production-ready. The release ceiling remains 54.

Before a Schema56 candidate migration can exist, the target-specific business
preflight must drain active chain/money writers and transactionally revoke their
capabilities while the migration-driver lock is held. The isolated candidate
must then prove complete-set persistence, paid-generation keyset/digest,
unknown-commit resolution, immutable ACK behavior, Outbox fencing, restore
domains and the SQL088 negative/behavior tracks described in the Schema56
candidate design.
