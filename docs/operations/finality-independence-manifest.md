# Finality A/B deployment independence gate

The `finality-collector-a` and `finality-collector-b` profiles are deployment
slots for the two finality attestors. Separate containers and Docker bridge
networks are process-isolation controls only. They do **not** prove that the
upstream Providers, operators, credentials, infrastructure, or Internet paths
are independent.

Before either slot starts, both line-oriented manifests are validated. Replace
the fail-closed example paths through:

```text
W2CPAY_FINALITY_MANIFEST_A_FILE=/secure/config/finality-a.env
W2CPAY_FINALITY_MANIFEST_B_FILE=/secure/config/finality-b.env
```

Each file must contain exactly one value for every key shown in
`deploy/finality/manifests/*.env.example`. A and B must differ across every
declared independence dimension. `credential_fingerprint` is lowercase
SHA-256 of the provisioned credential material, calculated by an operator
without placing the credential in the manifest.

The gate verifies that two reviewed declarations are structurally distinct; it
does not verify their truth. Promotion additionally requires evidence from the
two upstream operators, route/ASN observations from the actual egress paths,
separate billing/control accounts, separate database LOGINs and an incident
exercise where either Provider is independently disabled.

Use distinct DSN secret files. The Attestors reach PostgreSQL through separate
internal `finality-database-*` networks and attach to separate
`finality-egress-*` networks. Host firewall or dedicated egress proxies must
enforce the actual destination policy. A Docker bridge name is not an egress
allowlist and does not stop both bridges reaching the same Provider.

Validation:

```powershell
tests/deploy/verify-finality-isolation.ps1
```

Start both reviewed slots:

```bash
docker compose --profile finality-attestors up -d finality-attestor-a finality-attestor-b
```

Or operate one slot for a planned failure exercise with
`--profile finality-collector-a` or `--profile finality-collector-b`. Payment
finality must remain fail-closed unless the database observes the configured
quorum from both eligible Provider Groups.

## Discovery limitation

These profiles collect finality evidence for already discovered transfers.
They are not two independent discovery scanners. The current `watcher` process
still consumes the database-leased discovery path. Creating two copies of that
container would not prove independent discovery and could still expose both to
the same censored upstream view. Independent discovery A/B requires runtime
support for slot-pinned Provider Groups, separate database capabilities and a
deterministic union/conflict protocol. Until that exists, discovery
independence remains a production blocker rather than a Compose feature.
