# Schema54 restore candidate and promotion

A restored database must never return directly to the application runtime. The mandatory order is:

1. Stop API, Worker, Watcher, Rate Ingestor, Matcher, and Reconciler for a primary restore.
2. Freeze, authenticate, decrypt, and restore the backup.
3. Run the bounded migrator through clean schema V54 with the restore-only migrator DSN.
4. As the first non-migration write, call `restore-candidate mark-v2 --execute` through the fixed marker LOGIN and DSN.
5. Stage all 34 manifest domains, build bounded V2 chunks, finalize the root, reconcile the chain RPO gap, and retain the database in `RESTORE_CANDIDATE`.
6. A separate verifier calls `verify-v2 --execute`; a different approver then calls `approve-v2 --execute`.
7. Confirm the read-only release exporter `status-v2` reports schema V54, `LIVE`, `APPROVED`, verified, approved, complete 34-domain evidence, global activation clearance PASS, and a matching approval generation.
8. Revoke non-superuser database connections again. Starting services and reopening runtime CONNECT are separate release actions.

Schema54 backup creation emits canonical `w2cpay-backup-metadata-v1` bytes containing `backup_id`, `completed_at`, encrypted archive SHA-256, and the database-reported clean schema version, plus a detached signature. The backup entrypoint holds the W2C migration-operation fence, validates exact clean V54 in a read-only `REPEATABLE READ` transaction, exports that snapshot, and passes the same snapshot identity to `pg_dump --snapshot`. The reported schema marker and every dump byte are therefore one database view even if an unsupported raw migrator ignores the cooperative fence. Restore freezes and verifies the archive, metadata and both signatures, then derives marker backup identity/time from that signed metadata. Environment variables cannot override them. Legacy backups without this metadata are rejected and must not be promoted by an exception.

`restore.sh` requires a restore-run UUID, RPO/RTO limits, a reason, and independent evidence/idempotency SHA-256 values. `promote-restore.sh` requires the marker ID plus separate verifier and approver evidence. Every CLI receives `--expected-database TARGET_DATABASE` and verifies `current_database()` before its capability call, preventing a DSN for one database from marking or approving another. The four clients use different files and LOGIN roles:

- `/run/w2cpay-secrets/restore_marker_dsn`
- `/run/w2cpay-secrets/restore_verifier_dsn`
- `/run/w2cpay-secrets/restore_approver_dsn`
- `/run/w2cpay-secrets/restore_exporter_dsn`

Never reuse one DSN or LOGIN for multiple duties. A failed marker, verification, approval, exporter check, or final isolation is fail-closed. Neither script directly updates `infra.runtime_disposition_v1`, starts application services, nor grants runtime access.

The current V2 manifest covers exactly 34 domains and builds bounded chunks before finalizing one immutable root. Any domain/chunk limit error, incomplete staged domain, root mismatch, or SQLSTATE `54000` is a mandatory stop, not an override condition. Extend and rehearse the versioned manifest rather than weakening a limit.
