# Production release gate

The Schema54 release path has a read-only, fail-closed admission check before a production or staging update can build or pull images, stop services, quiesce database principals, or run migrations. It does not publish, restore, tag, restart, or migrate anything.

Set `W2CPAY_ENVIRONMENT=production` (or `staging`) in the protected environment file. `update.sh` invokes the gate automatically for those environments; `W2CPAY_PRODUCTION_RELEASE=0` cannot bypass it. Development/test may request the same read-only gate explicitly. Production mode requires:

- `W2CPAY_RELEASE_MANIFEST`: an operator-approved file pinning immutable application, web, Nginx, rollback image digests and the deterministic migration-tree digest;
- `W2CPAY_RESTORE_DRILL_ATTESTATION`: canonical V3 evidence that an isolated signed/encrypted backup restore drill passed recently (seven days by default) against the same migration bytes. V3 directly binds the signed backup ID, canonical UTC completion time, and archive digest;
- detached signatures in `W2CPAY_RELEASE_MANIFEST_SIGNATURE` and `W2CPAY_RESTORE_DRILL_ATTESTATION_SIGNATURE`. Release and drill evidence use different root-owned public keys, independently pinned by SHA-256;
- `W2CPAY_DISCOVERY_DB_ACTIVATION_ATTESTATION_FILE` and `W2CPAY_DATABASE_ACTIVATION_VERIFIER_SERVICE_FILE`: the existing root-controlled activation export and verifier service;
- `W2CPAY_DATABASE_RELEASE_SUMMARY_SERVICE_FILE`: a root-owned `[restore-release-exporter]` libpq service fixed to `w2cpay_restore_exporter_login`;
- healthy API, Worker, Watcher, Rate Ingestor, Matcher, Reconciler, PostgreSQL, and Redis containers;
- the database-wide release summary is `LIVE`, clean schema V54, and has zero unresolved impacts and zero unassessed historical revocations. Restored generations also require matching V2 verification and approval across all 34 domains. A never-restored generation 1 is allowed only when the signed release manifest explicitly sets `allow_initial_live=true`;
- a locally available, signed-manifest-approved rollback digest whose image declares exact Schema54 compatibility, `schema_lease_abi=1`, and every required runtime binary. The successful gate result is the only source that `update.sh` may persist for later `rollback.sh` use.

The gate emits one machine-only line binding the application, Admin Web,
Checkout Web, Nginx and rollback image digests plus the migration tree.
Before reading deployment settings, `update.sh` acquires the shared update lock
and copies the complete environment file through one verified file descriptor
to a private mode-`0600` snapshot. The source must be an ordinary, non-symlink,
update-user-owned file with no group/world write bits. All secret/config path
checks, admission and later Compose commands use only that snapshot, preventing
a concurrent `.env` rewrite from changing PostgreSQL/Redis images, mounts,
endpoints or other deployment inputs.

Migration helper runs use `--no-deps`, and the final `up` is limited to the
fixed nine-service release set with `--no-deps`. A routine application release
therefore cannot reconcile or replace PostgreSQL/Redis; infrastructure image
changes require their own separately controlled operation.

The updater also freezes the four pullable
`registry/repository@sha256:...` target references and makes the gate validate
that exact set. Every later Compose command receives those references as
explicit environment overrides. After all nine release containers are
healthy, the updater compares each container's local image ID with the admitted
reference's resolved image ID and verifies a fresh 256-bit release-authority
label before reporting success. The private environment snapshot is removed
before the inode-checked update lock is released.

The updater stores canonical `w2cpay-approved-rollback-v2` state with mode
`0600`. `rollback.sh` accepts the state only while the six money-runtime
containers still have the exact target application image ID and generation
label. It shares the update lock, atomically consumes the authority before
mutation, and leaves a failed attempt as a non-replayable `.in-progress`
record.

Rollback also starts `migrate lease-version 54` from the approved image. That
process holds both the W2C operation fence and golang-migrate's PostgreSQL lock
from the exact clean-V54 check through image replacement and all six health
checks. The lease is released only after success or fail-closed cleanup, so a
concurrent candidate or raw migrator cannot change the schema between check
and use.

Generate the migration digest from the release checkout:

```bash
(find migrations -type f -name '*.sql' | LC_ALL=C sort | while IFS= read -r file; do sha256sum "$file"; done | sha256sum)
```

Generate drill evidence with `dr-drill.sh`; do not hand-edit it from the example. Sign release and drill bytes with their respective offline keys, then make the evidence, signatures, and pinned public keys root-owned mode `0400` or `0600`. The gate opens each source once, freezes it into a private temporary directory, verifies the detached signature, and parses only that frozen copy. It requires exactly 21 bounded V3 fields and recomputes observed RPO from the signed drill completion epoch and backup completion timestamp. V2 evidence is deliberately rejected for release admission; rerun the drill instead of granting a compatibility exception.

Run admission without releasing:

```bash
sudo DRY_RUN=1 \
  W2CPAY_RELEASE_MANIFEST=/etc/w2cpay/release-v54.env \
  W2CPAY_RESTORE_DRILL_ATTESTATION=/var/lib/w2cpay/drills/latest.env \
  W2CPAY_DISCOVERY_DB_ACTIVATION_ATTESTATION_FILE=/etc/w2cpay/production-activation.env \
  W2CPAY_DATABASE_ACTIVATION_VERIFIER_SERVICE_FILE=/etc/w2cpay/database-activation-verifier.service.conf \
  /opt/w2cpay/deploy/scripts/production-release-gate.sh
```

Any unavailable, malformed, stale, mismatched, unhealthy, consumed, or ambiguous input blocks the release. Do not bypass the gate after a failure; correct the evidence or runtime condition and rerun it. An `.in-progress` authority requires an explicit incident review or a newly admitted release; do not rename it back to the approved filename. Application rollback remains schema-forward only: `rollback.sh` never reverses database migrations.
