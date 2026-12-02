# H1 finality anchor recovery candidate command

Status: **isolated candidate; H1 remains open**. The command is not referenced by Docker Compose, deployment manifests, migrations, or payment paths.

Executable: `finality-anchor-recovery-candidate`

```text
finality-anchor-recovery-candidate --config /protected/recovery.json --uid 10001
```

The config must be canonical JSON, a regular file owned by the supplied UID, and exact mode `0600`. Every configured path is absolute and clean. CA, client certificate, client private key, and operator executable identities are pinned by lowercase SHA-256.

```json
{"schema":"w2cpay.finality-anchor-recovery-candidate-config.v1","endpoint":"https://anchor.example.com","server_name":"anchor.example.com","server_spki_sha256":"<64 lowercase hex>","root_ca_path":"/protected/anchor-ca.pem","root_ca_sha256":"<64 lowercase hex>","client_cert_path":"/protected/client.pem","client_cert_sha256":"<64 lowercase hex>","client_key_path":"/protected/client-key.pem","client_key_sha256":"<64 lowercase hex>","request_timeout_seconds":10,"operator_path":"/protected/finality-trust-floor-operator","operator_sha256":"<64 lowercase hex>","operator_timeout_seconds":30,"journal_path":"/protected/recovery-journal.json","artifact_directory":"/protected/artifacts","work_directory":"/protected/operator-inputs","floor_path":"/protected/floor.json","policy_path":"/protected/operator-policy.json","receipt_path":"/protected/receipt.json","challenge_path":"/protected/challenge.json","attestation_path":"/protected/attestation.json","prepare_request_sha256":"<64 lowercase hex>"}
```

Runtime chain:

1. validate protected config and credential files;
2. establish TLS 1.3 mTLS with DNS public-address enforcement and leaf SPKI pin;
3. use ambiguity-safe remote prepare/finalize recovery;
4. reopen the protected Journal and content-addressed Artifact Store;
5. verify the protected Floor Operator executable before and after each no-shell execution;
6. rebuild operator inputs from Journal plus artifacts, including the exact
   canonical Handoff Receipt addressed by `Journal.HandoffReceiptSHA256`;
7. execute the four-phase crash-recoverable Workflow;
8. emit only the final canonical Journal record.

The finalize request does not embed `StateV5` JSON directly. The trust-floor
canonical serializer preserves struct field order, while the anchor-client
evidence ABI canonicalizes object keys lexicographically. Direct embedding
would therefore fail closed for valid states. The candidate uses this canonical
envelope instead:

```json
{"artifact_base64":"<unpadded base64url StateV5 bytes>","artifact_sha256":"<SHA-256 of exact StateV5 bytes>","schema":"w2cpay.finality-anchor-finalize-evidence.v1"}
```

Both the exact artifact bytes and their digest are bound into the witness
finalize request.

Candidate CLI failures use exits 183 through 187. Component-specific failures retain their existing stable exits where available.

A command-level integration test now covers the complete `CREATED` through
`LOCAL_FINALIZED` lifecycle with a real TLS 1.3 mTLS witness, public-DNS
validation path, SPKI pin, protected Journal/Artifact Store, a cryptographically
valid verifier-to-floor Handoff Receipt, and a separately executed pinned
operator protocol fixture. Restart from `CREATED`, `REMOTE_PREPARED`,
`LOCAL_COMMITTED`, and `REMOTE_FINALIZED` is tested independently, and each
remaining Journal boundary is observed before its durable `Advance`. A fresh
command-package subprocess is forcibly terminated with exit 77 at each of the
four boundaries. The parent verifies that the Journal did not cross the target
boundary, then reopens the same Journal and artifacts and reaches
`LOCAL_FINALIZED`. The same matrix also executes the release-built Floor
Operator rather than relying only on the protocol fixture.

The managed suite now builds `finality-trust-floor-operator` with the pinned Go
toolchain using `-trimpath -buildvcs=false`. Operator Client verifies the built
file's UID, mode, and SHA-256 before and after executing a real `snapshot-v5`;
the returned bytes must equal the protected canonical StateV5 exactly. The
release-built external process is also exercised with the complete valid V5
cryptographic fixture through `commit-v5-bundle-or-recover` and
`finalize-v5-or-recover`, including threshold anchor signatures and verifier
handoff validation. Candidate command
argument orchestration is tested end to end with both the lightweight protocol
fixture and the shared real V5 cryptographic fixture. The combined test feeds
the signed Prepare and Checkpoints from a TLS 1.3 mTLS witness through the
candidate command into the release-built operator and reaches
`LOCAL_FINALIZED`. The commit command requires a protected expected-Handoff
Receipt path; the Adapter verifies its ordinary artifact SHA and canonical
self-hash, and rejects output bytes that differ from the durable artifact.
Candidate command statement coverage is above the 80 percent gate. This command
and the release Floor Operator each have an independent 80 percent gate. The
command remains isolated and unwired despite passing the candidate gates.
