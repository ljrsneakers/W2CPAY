# Witness promotion evidence V3

This isolated candidate defines a canonical generation-advance request and an
Ed25519 Witness receipt. The receipt binds the deployment root, external
incarnation, old/new cluster epoch, old/new authorization generation, restore
manifest digest, nonce, applied time, and validity horizon.

The pure engine also freezes the atomic service boundary: a protected
transaction locks current epoch/generation and database time, a protected
signer lease signs the exact request, and that same transaction persists the
receipt before known commit. Callback cardinality violations and ambiguous
commit/lease completion fail as unknown.

A repository-wide AST contract now freezes the pure engine's exact-once Store
callback, signer acquisition/release, persistence-before-return sequence,
read-only resolver sequence, production import set, and the five explicitly
allowed production consumer packages. Any additional consumer or retry/spawn
path fails the candidate runner.
The startup assembly contract now additionally parses the promotion core and
PostgreSQL adapter and freezes their complete exported declaration surfaces,
all exact signatures, comparator fields and JSON tags, Store interfaces,
status constants, and error variables. It also includes the two exported
authority methods on the private PostgreSQL transaction type. A second signer,
persist, resolve, raw pool/transaction/SQL accessor, or caller-selected key or
clock therefore fails the gate.

It closes only the evidence and in-process engine gap between the HA fence V3
and restore V2 comparators. It does not implement the concrete protected
Witness key registry/HSM provider, PostgreSQL Store and immutable receipt
journal, HTTP control endpoint, commit-unknown resolver, promotion
orchestration, old-primary STONITH, signer revocation, synchronous replication,
or production assembly. Therefore
`H1_POSTGRESQL_HA_FENCE` and `H1_RESTORE_REENABLE_PROTOCOL` remain absent.
