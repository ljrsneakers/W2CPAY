# Exact-paid StoredConsumption plus ConsumedFence PostgreSQL candidate A21

A21 is a test-only raw-to-canonical conformance seam. In A20's single
current-primary PostgreSQL 16 `SERIALIZABLE` transaction, it reconstructs the
complete immutable Admission join as `StoredConsumptionV2`, parses the
persisted ARMED bytes, and then parses the persisted CONSUMED bytes as
`ConsumedFenceV2`.

The reconstruction uses A3's journal, transition and outbox cells verbatim,
normalizes PostgreSQL timestamps to the canonical UTC microsecond layout, and
checks the Stored record/outcome chain against the parsed fence. The immutable
consumer-outbox payload must remain byte-for-byte equal to A20's protected
carrier. A21 deliberately parses the database's permanent consumed-fence bytes;
it never calls `NewConsumedFenceV2` to manufacture an expected fact.

The earlier Candidate-A propagation fixture intentionally uses noncanonical
placeholder Record/State JSON and therefore remains A20-only raw evidence. The
A21 runner adds a separate test-only canonical RecordV2/StateV2 fixture in the
same managed database, retains the exact-paid envelope in its protected outbox,
and terminalizes its ARMED fence through the restricted consumption runtime.
This prevents placeholder bytes from being mistaken for sealed evidence while
preserving the earlier A20 proof unchanged.

A2/A3 do not provide an independently protected BusinessRoot source. A21
therefore returns only `StoredConsumptionV2` and `ConsumedFenceV2`: it does not
construct `EffectHandleV2` or `exactPaidSealedAuthorityAnchorV1`, read an owner
clock, project final business fields, retry, mutate, commit, add migrations,
grant authority, or activate a production consumer. H1 remains open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_STORED_CONSUMED_A21_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_STORED_CONSUMED_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_stored_consumed_pg_a21/run.ps1
```
