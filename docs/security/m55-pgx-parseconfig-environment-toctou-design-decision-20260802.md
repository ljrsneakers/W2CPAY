# M55 startup gate: pgx ParseConfig environment TOCTOU design decision

Date: 2026-08-02  
Status: **design decision only; vulnerability not resolved**  
Scope: read-only review. No Go source, `go.mod`, or `go.sum` was changed.

## Decision

The acceptable minimum is **parse exactly once, validate that exact parsed
`*pgxpool.Config`, and pass the same config object (or its documented deep
copy) to `pgxpool.NewWithConfig`**. The startup gate and the connector must not
independently call `ParseConfig` on the same string.

This is simpler and safer than trying to make process environment reads atomic.
Once parsing returns, connection identity, runtime parameters, TLS material,
fallbacks and passfile-derived password are represented in the parsed config.
`NewWithConfig` creates connections from copies of that config and does not
reparse the DSN or reread PostgreSQL environment variables.

M55 must remain blocked until this architecture is implemented and the tests
below pass.

## Current condition

The project locks `github.com/jackc/pgx/v5 v5.7.6` in `go.mod`. The startup
boundary in `internal/platform/config/config.go:913-987` calls
`pgxpool.ParseConfig(raw)` to validate effective user/host/port/database. Normal
pool construction in `internal/platform/postgres/postgres.go:12-26` calls
`pgxpool.ParseConfig(cfg.URL)` again before `NewWithConfig`.

The validation result is therefore a statement about parse A, while the
connection uses parse B. Between A and B, any goroutine in the process can call
`os.Setenv`, `os.Unsetenv`, or `os.Clearenv`. PG environment changes can alter
TLS, service-file, passfile, runtime `options`, application name, target-session
attributes and other effective settings. Authority fields happen to be present
in the URL and are checked, but checking only four fields does not make the
remaining connection contract stable.

This is a process-local TOCTOU. It does not require another Unix process to
rewrite `/proc/.../environ`; code executing inside the Go process is sufficient.

## Upstream facts

Both locked v5.7.6 and current v5.10.0 construct settings in this order:
built-in defaults, PostgreSQL environment, optional service file, then explicit
connection-string settings. v5.7.6 calls `parseEnvSettings` at the beginning of
`ParseConfigWithOptions`, then merges service and connstring settings
([v5.7.6 source](https://github.com/jackc/pgx/blob/v5.7.6/pgconn/config.go#L227-L260)).

v5.10.0 retains that model. Its documentation explicitly lists the PG
environment inputs, file-reading parameters and service-file redirection risk;
the implementation reads environment before parsing/merging the connstring
([v5.10.0 source](https://github.com/jackc/pgx/blob/v5.10.0/pgconn/config.go#L206-L337)).

v5.10.0 adds `ConnStringAllowedKeys`, but its own contract says the allow-list
checks only keys originating in the connstring, not environment variables or
built-in defaults. It is valuable input hardening, not a TOCTOU fix
([v5.10.0 options](https://github.com/jackc/pgx/blob/v5.10.0/pgconn/config.go#L112-L134)).

`pgxpool.NewWithConfig` requires a config created by `ParseConfig`; pool
connections are made from `ConnConfig.Copy()` and passed to `pgx.ConnectConfig`,
without parsing the DSN again
([v5.10.0 pool path](https://github.com/jackc/pgx/blob/v5.10.0/pgxpool/pool.go#L188-L265)).
The same architectural behavior exists in the locked release.

## Required architecture

1. The configuration-loading boundary obtains each DSN secret once.
2. It calls `pgxpool.ParseConfig` once per logical pool.
3. All security checks operate on the full effective parsed config, including:
   primary and fallback hosts/ports/TLS modes, user/database, runtime params,
   connect timeout, target-session validation, password/passfile result and
   forbidden service/file-derived behavior.
4. Pool sizing/lifetime hooks are applied to that already-parsed config.
5. The connector accepts only `*pgxpool.Config` and calls `NewWithConfig`.
   It must not accept the original DSN on this security-sensitive path.
6. Ownership is explicit: hand off one config or use `Config.Copy()` before
   mutation. Do not mutate it after pool construction.
7. After authentication, `ValidateConnect` or `AfterConnect` verifies the
   server-side identity and invariants (`session_user`, `current_database()`,
   primary/read-write disposition as required, and TLS/channel binding policy).
   This is defense in depth for DNS/server substitution, not a substitute for
   single parsing.

The original DSN should be zeroed/released where practical and must never be
logged. Go strings cannot be reliably wiped, so this is exposure reduction,
not a secrecy proof.

## Alternatives evaluated

| Option | Security conclusion | Maintenance conclusion |
|---|---|---|
| Complete connstring coverage | **Reject as primary fix.** Explicit keys override current environment values, but safely representing every absence is awkward (`PGSERVICE` is especially problematic), file defaults remain relevant, and new upstream PG parameters can reopen the gap. | Large brittle allow/deny inventory tied to every pgx update. Useful defense in depth only. |
| Process environment policy | **Accept only as defense in depth.** Launch with no unexpected `PG*`, restrict code from mutating environment after startup, and alert on violations. Policy cannot make two parses atomic against in-process code. | Low cost, but not an enforceable security boundary in Go. |
| Global mutex plus unset/restore or `os.Clearenv` | **Reject.** A mutex works only if all packages use it. `Clearenv` is process-wide, races with unrelated reads, can break secret/config loading, and restore creates another exposure window. | Fragile, globally invasive and difficult to test under libraries and telemetry agents. |
| `unsafe` / `go:linkname` into pgx parser internals | **Reject.** It bypasses pgx's supported API and couples security to unexported symbols/layout. | High upgrade and compiler risk; unacceptable for a payment gate. |
| Audited pgx fork with `ParseConfigWithEnv(map)` | **Conditionally acceptable**, if single-parse handoff cannot be adopted. A supplied immutable environment map removes ambient reads, but the fork must also control service/pass/TLS file access. | Significant permanent patch/rebase/SBOM burden. Not the minimum solution. |
| Replace pgxpool / parser | **Reject for M55.** A replacement can have the same ambient defaults, while changing pooling, cancellation, TLS and error semantics. | Excessive migration and regression surface. |
| Isolated helper process | **Strong only if the helper owns the actual DB connections** and receives an explicit minimal environment. A helper that merely validates or serializes a config does not bind the parent connection and cannot faithfully serialize TLS callbacks/functions. | Operationally complex sidecar/RPC lifecycle. Reserve for a future high-assurance privilege-separated design. |

## Why a mutex is not a substitute

Go's environment is process-global. There is no transaction that snapshots the
environment for arbitrary library calls. A project mutex cannot serialize code
that calls `os.Getenv` or `os.Setenv` without acquiring it. Holding a mutex only
around validation and connection creation still does not cover future lazy
pool connections if any configuration were reparsed later. Single parsing and
immutable config handoff remove the ambient input from the later operation
instead of attempting to schedule it safely.

## Acceptance tests

All tests must run with `-race`; integration cases must use disposable
PostgreSQL endpoints with distinguishable roles/databases and TLS policies.

### 1. Deterministic unit TOCTOU test

Introduce test seams around parse and pool construction. Parse a safe URL, then
deterministically change all recognized PG variables before connector entry:
`PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD`, `PGSERVICE`,
`PGSERVICEFILE`, `PGPASSFILE`, `PGOPTIONS`, `PGSSLMODE`, TLS file variables,
`PGTARGETSESSIONATTRS`, `PGAPPNAME`, `PGTZ` and connect timeout. Assert:

* parsing occurs exactly once;
* connector receives the already validated config;
* effective primary/fallback targets, TLS config, runtime params and identity
  are byte/field equivalent to the validated snapshot;
* the malicious second environment state is never observed.

This test must fail against the current parse-twice architecture.

### 2. Concurrent mutation stress test

Continuously toggle hostile PG variables from multiple goroutines while
creating and closing pools from immutable parsed configs. Across thousands of
iterations, every authenticated connection must reach only the allowed server,
role and database. There must be no race report and no dependency on a project
environment mutex.

### 3. Service/pass/TLS file redirection tests

Use hostile temporary `PGSERVICEFILE`, `PGPASSFILE`, `PGSSLROOTCERT`,
`PGSSLCERT`, and `PGSSLKEY` values after the single parse. Assert that pool
construction and later replacement connections perform no reads of those
hostile paths and retain the parsed TLS/fallback policy. Include `PGOPTIONS`
attempts such as runtime `role` or `search_path` manipulation.

### 4. Pool replacement-connection test

Force connection retirement and creation after startup while hostile PG
variables are active. The replacement must use `ConnConfig.Copy()` from the
validated pool config and preserve the same server identity and TLS properties.

### 5. Server-side startup identity gate

For every pool, deliberately point DNS/fallback or credentials at a server with
the wrong `session_user`, database, recovery/read-write state or TLS posture.
The connection callback must reject it before readiness and before any worker,
watcher, webhook or API route becomes active.

### 6. Static/architectural regression test

Enforce that production pool constructors on the startup-gated path accept a
parsed config, not a string. A focused AST test should fail if they call
`pgxpool.ParseConfig`, `pgxpool.New(connString)`, `pgx.Connect(connString)` or
the stdlib string-based connector. Maintain an explicit allow-list for CLI and
migration paths that are outside this gate and review those separately.

### 7. Version matrix

Run the tests on locked v5.7.6. Before any pgx upgrade, inspect upstream parser
and pool construction changes and rerun the hostile-environment suite. For
v5.10.0, `ConnStringAllowedKeys` may additionally restrict DSN keys, but tests
must demonstrate that the design does not rely on it to control environment.

## Security conclusion

The current parse-twice design does not bind startup validation to the config
that opens the pool and is not acceptable for a payment-system startup gate.
Neither clearing environment nor enumerating every connection-string option is
a durable fix. Parse once, validate the complete effective config, and connect
with that same parsed config through the supported `NewWithConfig` API. This is
the smallest maintainable solution with a clear, testable security invariant.
