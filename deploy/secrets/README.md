# Runtime secrets

Run `make secrets` from the repository root. The generator creates files with
mode `0600` and never overwrites an existing secret.

Do not commit this directory's generated contents. In production, replace local
files with Docker Swarm, Kubernetes, Vault, SOPS, or another audited secret
delivery mechanism while preserving the container-side `*_FILE` contract.

`init-secrets` creates nine separated application LOGIN password/DSN pairs:
API, administrator Auth, bootstrap CLI, Worker, Watcher, Rate Ingestor,
Matcher, read-only operations, and backup. The API process receives both
`database_api_url` for normal work and `database_auth_url` for the narrow
administrator-authentication path; the two credentials are never
interchangeable. The initial administrator uses the dedicated
`database_bootstrap_url`; neither the normal API DSN nor the Auth DSN can
execute the one-shot creation function or the initial-admin TOTP load/activate
functions. The bootstrap login has a database connection limit of one. Once
initialization succeeds, disabling the administrator does not reopen
bootstrap; once the permanent TOTP marker exists, later method revocation does
not reopen enrollment.

The API also receives four deliberately independent key files:
`jwt_signing_key` for access-token HMAC, `config_encryption_key` for encrypted
configuration and MFA-secret derivation, and the exact 32-byte
`auth_rate_limit_key` for pseudonymizing administrator-authentication
rate-limit dimensions, plus `api_key_kek_keyring` for API Secret
AES-256-GCM envelopes. The keyring uses strict
`<positive-version>=<64-lowercase-hex>` lines and every decoded KEK must be
independent and exactly 32 bytes. Never reuse or derive one of these files from
another.
Existing deployments must run `make secrets` (or provision the configured
`W2CPAY_AUTH_RATE_LIMIT_KEY_FILE` and
`W2CPAY_API_KEY_KEK_KEYRING_FILE` through their secret manager) before starting
an API image that requires these boundaries.

The built-in guarded rotation covers eight operational LOGIN password/DSN
pairs: API, administrator Auth, Worker, Watcher, Rate Ingestor, Matcher,
read-only operations, and backup:

```sh
export W2CPAY_DB_ROTATE_CONFIRM=ROTATE_RUNTIME_DATABASE_CREDENTIALS
make rotate-db-credentials
unset W2CPAY_DB_ROTATE_CONFIRM
```

The bootstrap credential is intentionally outside that eight-principal rotation
bundle. Store it offline after initialization and the one-time local TOTP
enrollment, and rotate it only through an audited maintenance procedure; the
repository does not provide an automatic bootstrap-credential rotation command,
and rotating it cannot create a second initial administrator or reopen TOTP
enrollment.

`database_finality_attestor_a_url` and
`database_finality_attestor_b_url` are intentionally outside both
`init-secrets` and the generic runtime rotation bundle. Create them only after
the matching provider groups have been independently reviewed and their
group-bound `w2cpay_finality_*_login` identities have been provisioned through
the dedicated Finality Attestor procedure. The two files, LOGINs, passwords and
DSNs must be distinct. Neither Attestor receives the other file.

The backup signing private key authenticates encrypted archives. Store it and the
encryption passphrase separately from backup objects. Retain every historical
public key needed to verify backups created before a signing-key rotation.

Blocked-promotion recovery uses four independently provisioned private DSN
files: `discovery_recovery_requester_dsn`,
`discovery_recovery_security_dsn`, `discovery_recovery_operations_dsn`, and
`discovery_recovery_executor_dsn`. Each LOGIN must map to only its matching V52
capability and human principal. Never copy a DSN between these files. These
credentials are intentionally excluded from generic secret generation and
rotation; provision them only after the four principals have been approved.
