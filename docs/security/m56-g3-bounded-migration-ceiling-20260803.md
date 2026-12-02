# M56-G3 bounded migration ceiling

Date: 2026-08-03  
Decision: **release ceiling and forward-direction race contained; Schema56 money work still blocked**

## Defect

The application image contains every canonical migration, including candidate
Schema55, while its immutable compatibility file approves only Schema54.
Compose, update and restore previously invoked unbounded `migrate up`. A normal
deployment could therefore upgrade the database to 55 and only then have the
old Schema54 startup/release gate refuse application startup.

## Implemented boundary

- `migration.Runner.UpTo(target)` is hard-bound to the binary's
  `ReleaseSchemaMax=54`; an ordinary caller cannot request 55 even though the
  migration file is present.
- A wrapping database Driver first obtains golang-migrate's own PostgreSQL
  advisory lock and only then validates dirty state, current version, forward
  direction, release ceiling and candidate authorization. A rejected check
  explicitly unlocks and never calls `SetVersion`, so a raw/old migrator cannot
  race the earlier check and make target 54 execute a down migration.
- CLI `migrate up-to VERSION` accepts only canonical positive 31-bit decimal
  versions at or below 54.
- Unbounded `Runner.Up()` and CLI `migrate up` no longer exist. A disposable
  candidate must name one exact `candidate-up-to VERSION`, set
  `W2CPAY_ALLOW_CANDIDATE_MIGRATION=true`, and set
  `W2CPAY_APPROVED_CANDIDATE_MIGRATION_TARGET` to that identical version.
- Command syntax and candidate/down authorization are parsed before
  configuration loading or any database connection is opened.
- Compose, Make, update and restore production paths now use `up-to 54`.
- The Docker compatibility manifest and the compiled ceiling are regression
  tested to remain exactly 54. Raw `golang-migrate ... up` is removed from the
  operator database guide.

The application image still contains Schema55 for controlled evidence runs,
but ordinary deployment no longer crosses the released ceiling.

## Dynamic evidence

An isolated PostgreSQL `16.14-alpine3.23` database was migrated from fresh state
using the real migration directory while `000055` was present.

```text
TestRunnerUpToBoundedIntegration: PASS
durable schema_migrations: 54|false
later_migration_present: true
repeat UpTo(54): no change
UpTo(53): typed refusal, durable state remains 54|false
cleanup: containers=0 networks=0
```

The fake-driver concurrency regression changes the raw version only after its
underlying migration lock is acquired. The guarded runner then returns
`ErrMigrationTargetBehindCurrent`, calls no `SetVersion`, unlocks once and
leaves the raw marker clean. A separate opt-in real PostgreSQL test
(`W2CPAY_UP_TARGET_RACE_INTEGRATION_DATABASE_URL`) exercises the same overlap on
a disposable database.

Targeted Go tests, Bash syntax checks and `docker compose config
--no-interpolate --quiet` pass.

## Non-claims

This change does not approve Schema55/56, activate cumulative funding, implement
M29 V2, or make the project production-ready. No `000056` exists. Before a
future candidate may claim evidence-bearing `55->56` refusal with clean V55,
its business-data preflight must also run under this driver lock before
golang-migrate writes a dirty target marker. The current release ceiling stays
54 until a separately reviewed image/release/restore/startup contract moves it.
