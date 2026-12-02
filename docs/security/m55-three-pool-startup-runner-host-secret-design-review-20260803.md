# M55 three-pool startup runner host-secret design review

Date: 2026-08-03  
Scope: read-only review of
`tests/deploy/run_m55_three_pool_startup_gate.ps1`. No runner was modified.  
Reviewed SHA-256:
`85D45DF0E2F0FF50459E1920C18AB2EC16DB9F6ABDD1FF1511CD2A6D7E314FE9`.

## Finding

The runner writes four live passwords to two ordinary host temporary files:

* `pgEnv`: PostgreSQL bootstrap administrator password;
* `goEnv`: dispatcher, reconciler and primary-promoter passwords.

Normal `finally` handling overwrites and removes both files, but forced process
termination, host restart or PowerShell crash bypasses `finally`. Ordinary
`Set-Content` also inherits temp-directory ACLs. Therefore this is not an
acceptable secret lifecycle even though the database and test containers have
no published port.

## Minimum recommended design

For this disposable integration test, stop treating the four credentials as
secrets. Use four **fixed, conspicuously named, test-only public credentials**
and pass them directly to the two containers with individual `--env/-e`
arguments. Do not create `pgEnv` or `goEnv`.

This is safe only with all of these containment invariants:

1. create a unique `docker network create --internal` network;
2. publish no PostgreSQL or test-container port;
3. create a fresh uniquely named PostgreSQL data volume on every run;
4. prohibit any configurable external database host in this runner;
5. use an unmistakable database/role fixture namespace and fixed values such as
   `W2CPAY_PUBLIC_TEST_ONLY_*`, never production-shaped secrets;
6. explicitly initialize host authentication as SCRAM-SHA-256 and set
   `password_encryption=scram-sha-256`;
7. prove three separate role passwords are stored as SCRAM verifiers and that
   the test connections negotiate TLS;
8. remove the containers, network and volumes normally, while treating residue
   as test-resource leakage rather than credential disclosure.

Passing public fixture values with `-e` exposes them through the local process
command line and `docker inspect`. That is acceptable precisely because they
are non-secret, disposable credentials that cannot reach any service outside
the internal network. Randomizing them adds no authentication-test value and
turns inspect/command-line visibility back into a secret-handling problem.

This approach is smaller and easier to audit than adding a secret distribution
system to a one-shot isolated integration fixture. It preserves actual password
authentication: a credential does not need to be confidential to verify SCRAM
challenge/response, role separation and rejection of the wrong password.

## Options assessed

### Internal network plus `POSTGRES_HOST_AUTH_METHOD=trust` for bootstrap

**Not recommended as the minimum.** `trust` applies to host connections written
by the official image entrypoint, so the application roles may bypass passwords
unless the runner rewrites `pg_hba.conf` to `hostssl ... scram-sha-256`, reloads
it, and proves the resulting rules before starting the Go test. Merely setting
`password_encryption=scram-sha-256` controls verifier creation; it does not make
`trust` authenticate passwords.

It can be made acceptable with an internal, unexposed network, local-socket
admin bootstrap, deterministic `pg_hba.conf` replacement, reload, and negative
wrong-password tests. That is more stateful and easier to get subtly wrong than
using a public test-only bootstrap password with explicit SCRAM host auth.

### Public test-only role credentials through `-e`

**Recommended.** Use fixed public values for the PostgreSQL bootstrap role and
all three test roles. Pass only non-secret fixture values through `-e`; retain
the existing output-canary check as defense against accidental future use of a
real secret. Add a comment and runtime assertion that the target is the newly
created container on the unique internal network.

Environment values remain visible in container metadata until container
removal, but their disclosure has no value outside that disposable fixture.

### Docker secret volume

**Conditionally acceptable but not minimal.** Standalone Docker has no Swarm
secret lifecycle equivalent. A named volume populated by a helper container can
keep credential files out of the host filesystem and mount them read-only into
PostgreSQL/test containers. Feed random values over stdin rather than `-e` if
they must remain secret.

However, a killed runner can leave the named volume containing credentials, so
this moves the residual-secret problem into Docker rather than eliminating it.
It requires owner-only file modes, labels, startup stale-volume cleanup and an
incident-safe janitor. Compose file-backed secrets still require a host source
file and do not solve this finding. Use the volume design only if policy insists
that even isolated test credentials remain confidential.

## SCRAM/TLS acceptance tests

The redesigned runner must fail unless every item below is proven:

1. `docker inspect` shows no published ports and the only attached application
   network is the unique `--internal` test network.
2. `pg_hba_file_rules` has an effective `hostssl` SCRAM-SHA-256 rule for the
   fixture database/roles, with no matching `trust`, `password` or `md5` rule.
3. `password_encryption` reports `scram-sha-256`; privileged fixture inspection
   confirms all three login roles have `SCRAM-SHA-256$...` verifiers. Verifier
   text must not be printed.
4. Each of dispatcher, reconciler and promoter connects with its own credential
   and cannot connect with either of the other two credentials or a deliberately
   wrong password.
5. On every successful role connection, query `pg_stat_ssl` for the current
   backend and require `ssl=true`; verify the server certificate against the
   generated CA and require hostname matching the PostgreSQL container name.
6. The startup gate still proves `session_user`, `current_user`, database OID,
   system identifier, timeline, cluster identity and catalog/ACL digests before
   readiness.
7. Search the host temp directory before and after the run for the runner prefix
   and require no newly created `.env`, DSN, password or secret file.
8. Search container logs and captured output for all four public canaries. Even
   public fixtures should not normalize credential logging.
9. On normal success and injected failures at every setup phase, assert zero
   matching containers, networks, data/certificate/secret volumes and images.
10. Run a forced-termination test. It may leave labelled disposable Docker
    resources, but it must leave no host secret file. A documented label-scoped
    cleanup command must remove only resources belonging to this runner.

## Residual risks and conclusion

Fixed public credentials are unacceptable if ports are published, the network
is not internal, the database target is configurable, the data volume is reused,
or the same credentials exist anywhere outside this fixture. Those invariants
must be executable assertions, not comments alone.

Under the stated containment, public test-only credentials passed via `-e` are
the smallest safe change: they eliminate crash-persistent host secrets while
preserving real TLS and SCRAM authentication for three distinct roles. Do not
use host `trust` without a verified SCRAM `pg_hba.conf` transition, and do not
claim a named secret volume is crash-clean unless its residual lifecycle is
also tested.
