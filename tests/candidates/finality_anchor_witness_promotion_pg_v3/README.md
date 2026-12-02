# Witness promotion PostgreSQL V3 candidate

This candidate adds the fixed transaction ABI and immutable signed-receipt
journal used by `finalityanchorwitnesspromotionpgv3`. The runtime can execute
only the load and persist functions and has no table DML. The signer/private key
remains outside PostgreSQL.

A repository-wide AST contract now freezes the single constructor, the exact
Store and transaction authority methods, callback/commit/rollback shape, fixed
SQL ABI, no-retry/no-goroutine rule, and zero production consumers. This proves
candidate isolation only; it does not connect the promotion path to production.

This is not a production migration. It still lacks a protected production HSM
provider/key registry, exact commit-unknown resolver, authenticated control
HTTP endpoint, old-primary and old-application STONITH, synchronous replication
RPO0, restore high-water reconciliation, and production assembly. H1 remains
open.
