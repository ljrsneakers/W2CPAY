# Schema54 selected-critical-75 Atomic B6 failure record (2026-08-03)

## Decision

Atomic B6 is **FAILED / DELETED / NOT APPROVED**. It provides no Schema54
approval, no production activation, and no full-schema-closure evidence. The
repository remains at Schema54 and the overall release decision remains
**REJECT / UNWIRED**.

The B6 inventory scope was explicitly limited to
`selected_security_critical_75` with `full_schema_closure=false`.

## Frozen candidate

Before the single dynamic attempt, two independent static reviews confirmed the
following SHA-256 values and zero PowerShell parser errors:

| Candidate file | SHA-256 |
| --- | --- |
| `tests/sql/schema54_object_count_evidence_v1.sql` | `1F1B939A3D9D2BD506E5200000BD2E525D990C7B444CCF84D3FA7D53F18BFBB6` |
| `cmd/schema54-evidence-candidate/main.go` | `A9B7C0595218B51EE7E189271CF047E27BBF609CE575CF796057414E1DF9C07B` |
| `cmd/schema54-evidence-candidate/main_test.go` | `5184B5E9CACEC219F76D06F85C94537F140401A1111EC400F934C9DE8317118C` |
| `tests/approved/Dockerfile.schema54-evidence-tools` | `08271ABF0DF884CC2424C53A6D2E4A003BF9D1AADEE6123EAC872CED47DF3E76` |
| `tests/approved/run_schema54_object_count_evidence_v1.ps1` | `BCA32F194EB4247394E1725179C97D0CB3A7580081E7CDC2A04BAB9148ABE182` |
| `tests/approved/run_schema54_object_count_evidence_v1_child.ps1` | `1E45682747140AA1DD455D95A692A0E9534538A86519A28F6637E1B068EA2749` |

The preceding read-only Go 1.26.5 `gofmt -l` preflight exited zero with empty
output and zero container residue.

## Dynamic result

- Run ID: `86733651fde04997876e6623b063b1b2`
- Final exit code: `1`
- Wall clock: `132.1s`
- Last successful build stage: `stage=tools_build_done`
- Failure stage: first fresh cluster, immediately after `stage=cluster1_start`
- Exception: `catalog query JSON cardinality is 0` at child line 279
- Cleanup: both `stage=cleanup_start` and `stage=cleanup_done` were emitted

The immutable builder resolved to
`sha256:3f6236bd765f898a2a3c2946112b04097814c4529d44534674700cd07b9c6b4c`.
Inside the frozen build snapshot, `gofmt`, `go vet`, and `go test -race` passed
for `internal/schema54approval` and `cmd/schema54-evidence-candidate`, and both
candidate binaries built successfully.

The run did **not** reach the second cluster, the eight catalog mutations, or a
candidate comparison. A Dockerfile linter warning reported that the default
`${GO_BUILD_IMAGE}` value is empty; the run supplied the resolved digest, so
this warning was not the observed failure, but it remains a diagnostic P1.

## Failure boundary

The evidence proves a catalog transport/parser-boundary failure. It does not
prove that the selected database inventory was empty or incorrect. The failed
path recorded neither bounded raw query output nor an accepted/rejected
transport envelope, so the available log cannot distinguish an empty psql
output from a rejected marker or a meta-command/output-stream mismatch.

No PASS line from this attempt may be cited. In particular, build success is
not Schema54 evidence success.

## Cleanup verification

After child cleanup, an independent root-side check found zero containers by
run name or run label, zero matching tool images, zero matching networks, and
zero matching volumes. All six B6 candidate files were then deleted with
`apply_patch`; the candidate CLI directory is empty.

Any successor must be a new atomic candidate. It must use one explicit,
strictly parsed catalog transport envelope and preserve the existing
`CANDIDATE_NOT_APPROVED`, `activation=none`, selected-scope, cleanup, and
zero-residue boundaries. The parent supervisor remains statically reviewed but
not dynamically verified.
