# M55 config-static and Schema54 identity inventory final delta

Date: 2026-08-03  
Verdict: **REJECT / UNWIRED**

## Frozen bytes

| Artifact | SHA-256 |
|---|---|
| `internal/m55startupgate/config_static_test.go` | `ACA1B3C840C2438FE153C2946F1DB10612439BE0AEBB799DF7D851E2DBAE04C8` |
| `tests/approved/schema54-object-identity-inventory-v1.md` | `E099A7BA72019FB2017FD033A86557AE3DCFE7DA8703A5C551B9F99CEEB9AFDC` |
| `tests/sql/086_m55_schema54_legacy_manifest.sql` | `247F68365A60D9CD6F5AEF659D5F25099E3C01125F94588309B5BB1405238229` |

## A. Config-static delta

No new P0 was introduced. The ACA1B3 delta only tightens the prior auxiliary
policy test: it rejects security-relevant dot imports, additionally bans direct
`pgconn.Connect`, `database/sql.Open/OpenDB`, and `os` environment mutation
calls. The companion malicious-environment test covers exactly these 20 pgx
v5.7.6 variables:

`PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGPASSWORD`, `PGPASSFILE`,
`PGAPPNAME`, `PGCONNECT_TIMEOUT`, `PGSSLMODE`, `PGSSLKEY`, `PGSSLCERT`,
`PGSSNI`, `PGSSLROOTCERT`, `PGSSLPASSWORD`, `PGSSLNEGOTIATION`,
`PGTARGETSESSIONATTRS`, `PGSERVICE`, `PGSERVICEFILE`, `PGTZ`, and `PGOPTIONS`.

That test still applies the variables after the parser seed has been parsed and
owned. Therefore it proves final config copies ignore post-template ambient
state; it does not prove the initial `ParseConfig(ParserSeedDSN)` avoids reading
service/pass/TLS files. The remaining P1 from the previous report is narrowed,
not closed. Function aliases, cross-package wrappers, `os.ExpandEnv`, syscall or
new APIs also remain outside this simple AST matcher. These are policy-coverage
limitations, not a current effective-DSN bypass.

Quick verification passed:

```text
go test ./internal/m55startupgate \
  -run 'TestProductionFilesDoNotParseDSNOrReadProcessEnvironment|TestSingleTemplateCopiesIgnoreMaliciousPostValidationPGEnvironment' \
  -count=10
go vet ./internal/m55startupgate
```

## B. Schema54 identity inventory

### Static self-consistency confirmed

Parsing the four fenced sections gives exactly:

- 31 functions;
- 23 relations;
- 17 trigger bindings;
- one pgcrypto extension plus three required overloads;
- 75 total member lines.

The function, relation and trigger sections are bytewise sorted and have no
visible duplicate line. The 31 function names and 23 relation names match the
explicit SQL086 `manifest_function_names` and `manifest_relations` sets. The
extension and three overload identities match SQL086's exact pgcrypto guard.
SQL086 includes all non-internal triggers of the 23 relations in its relation
documents, so the listed 17 bindings are plausible members of that closure.

This is static agreement with SQL086 source, not independent observation of a
real Schema54 database. SQL086 itself does not emit this 75-line member ABI or
an explicit expected trigger count of 17.

### P0

None, because the file is explicitly `CANDIDATE_NOT_APPROVED`, has no activation
value, and the current validator has no success path.

### P1 — claimed `c03d...` hash is not reproducible from repository evidence

The document claims
`c03d7b17ab9a26e4b4615fbb41de3aa9d3fc7803f2ca95d9abda38474595cb18`
as a catalog identity-document hash from two runs. The repository contains no
query/generator that emits the shown 75 members, no exact serialization ABI, no
raw run outputs, and no per-run transcript hashes. The prose also says the hash
binds full argument/result/owner data, complete trigger definitions, enabled
state and extension details. It therefore is not demonstrably the same value as
the validator's `MemberSHA`, which hashes only an exact ordered string array with
64-bit length prefixes. The displayed `WHEN=BOUND` abbreviation and human
signatures cannot reconstruct the claimed full identity document.

The count statement is self-consistent; the hash statement remains an
unverifiable candidate assertion and must not be copied into an approval.

### Candidate evidence still required

Before review, add all of the following reproducible artifacts:

1. a separately reviewed, versioned catalog query with exact file SHA-256 that
   emits the five counts, exact 75-member strings, missing/extra/duplicate arrays
   and member hash;
2. the exact collision-safe serialization/domain/version specification and a
   small verifier that recomputes the hash from committed raw output;
3. two independent raw transcripts with distinct run IDs/hashes, PostgreSQL
   system identifiers, source commit/clean-worktree proof, timestamps and
   database/schema status;
4. immutable OCI index plus platform-manifest digest and exact OS/architecture;
5. SQL086 and migrations collection hashing algorithm, ordered filenames and
   per-file hashes, not only aggregate values;
6. complete trigger definitions and WHEN expressions, exact function identity
   argument/result bytes, owners, relation kind/RLS/owner, extension version and
   extension-owned overload evidence;
7. proof that the 17 triggers are exactly the direct bindings for the intended
   23-relation closure, including missing and extra detection;
8. negative mutation transcripts for missing, extra, swapped and
   same-count/different-identity members in every family;
9. an explicit mapping between the catalog identity-document hash and the
   validator's `MemberSHA`/`EvidenceSHA` fields, or separate names if they bind
   different documents.

Until those artifacts exist, the inventory is useful reviewer input only. Keep
both deltas **REJECT / UNWIRED**.
