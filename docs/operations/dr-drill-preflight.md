# Isolated DR drill preflight

Run this admission check immediately before a real encrypted-backup drill. It
authenticates and decrypt-inspects the backup, but it does **not** create,
restore, migrate, or drop a database.

```bash
export W2CPAY_BACKUP_SIGNING_PUBLIC_KEY_SHA256='<64 lowercase hex>'
export W2CPAY_DR_DRILL_SIGNING_PUBLIC_KEY_SHA256='<different 64 lowercase hex>'
export W2CPAY_DR_DRILL_MAX_RPO_SECONDS=900
export W2CPAY_DR_DRILL_MAX_RTO_SECONDS=7200
export W2CPAY_DR_DRILL_MAX_CLOCK_SKEW_SECONDS=30
export W2CPAY_DR_DRILL_CAPACITY_FACTOR=4

deploy/scripts/dr-drill-preflight.sh \
  /root/backups/w2cpay.dump.enc \
  w2cpay_dr_20260802 \
  018f6f70-7b9e-7c10-8b27-001122334455
```

The command fails closed unless Docker/Compose/OpenSSL/PostgreSQL tooling is
available; backup metadata and both detached signatures validate; the backup
and drill public keys match their pins and are distinct; the drill private key
matches the pinned drill public key; PostgreSQL is major version 16; the target
is neither primary nor existing; host/database clock skew and backup age meet
policy; capacity is at least the encrypted archive size multiplied by the
configured safety factor; and the evidence directory is a non-symlink mode
`0700` directory with an unused run ID.

On success it atomically writes a mode `0400`, drill-key-signed canonical
`w2cpay-dr-drill-preflight-v1` report and detached signature. The report binds
the authenticated backup identity/hash/time, target and primary databases,
PostgreSQL major, clock skew, RPO/RTO objectives, capacity, and the exact future
cleanup confirmation. A preflight report is admission evidence only: it is not
DR success evidence and cannot open the production release gate.

After review, execute the destructive drill separately:

```bash
deploy/scripts/dr-drill.sh BACKUP.dump.enc TARGET_DATABASE RUN_ID
```

If the drill preserves a failed candidate, retain its signed failure/run-state
materials and follow `isolated-dr-drill.md`. Never fabricate cleanup evidence
from the preflight report.
