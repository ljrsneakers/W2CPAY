# H1 anchor persistent recovery journal candidate contract

Date: 2026-08-08. Status: frozen isolated candidate, not production admission.

## Scope

The journal durably records one active remote-anchor/Floor operation so a
restart can determine which remote or local phase must be reconciled. It is a
protected local recovery aid, not the external non-rollback anchor itself.

Canonical schema:
`w2cpay.finality-anchor-recovery-journal.v1`.

## Identity and bindings

Every record binds operation ID, idempotency key, Floor operation, initial
expected Floor SHA-256, current checkpoint SHA-256 and authenticated handoff
receipt SHA-256. Later phases add exact prepare, pending Floor, next checkpoint
and finalized Floor digests.

Records have positive sequences, immutable creation time, monotonic update
time, previous-record SHA-256 and a domain-separated self hash:

`W2CPAY_FINALITY_ANCHOR_RECOVERY_JOURNAL_V1 || 0x00 || canonical_record_without_record_sha256`

## State machine

Normal progression is exact and cannot skip or reverse:

`CREATED → REMOTE_PREPARED → LOCAL_COMMITTED → REMOTE_FINALIZED → LOCAL_FINALIZED`

Future-phase digest fields must remain zero until their phase. Existing
non-zero evidence cannot change. Any nonterminal phase may enter
`MANUAL_REVIEW` with a mandatory failure class; neither terminal state can be
left automatically.

## Persistence

Initial creation uses absolute protected paths, `O_EXCL`, mode `0600`, expected
UID ownership, file fsync and directory fsync. It never overwrites an existing
journal.

Advancement obtains an exclusive lock, compares the complete expected record,
validates the next hash-chain member and atomically replaces the journal through
a same-directory `.next` file with file and directory fsync. Valid crash
temporaries are cleaned on retry; malformed or incorrectly protected
temporaries fail closed. Concurrent writers produce exactly one success.

Stable exits 158..162 represent path, record, conflict, transition and I/O
failures.

## Remaining work

The journal is not yet orchestrated with the remote recovery coordinator and
Floor V5 CLI. Real subprocess termination must be injected between every remote
and local phase, not only inside journal replacement. Completed journals also
need an independently protected archive/audit retention policy. Production
deployment and all money paths remain unwired; H1 remains open.
