# Exact-paid wallet/compliance/Store/Merchant PostgreSQL raw ABI candidate A11

This is a newly assigned test-only candidate, not a historically approved A11.
It proposes the already ordered four-query family: Wallet `FOR UPDATE`, latest
wallet compliance check `FOR SHARE`, Store `FOR SHARE`, then Merchant
`FOR SHARE`. The four protected IDs come from the candidate pre-read and the
locked Wallet; no query decides health, compliance, status, validity or payment
eligibility.

The compliance lookup deliberately uses the locked Wallet UUID and canonical
`checked_at DESC, id DESC LIMIT 1` ordering, then compares the returned ID with
the pre-read candidate. Looking up only by the pre-read compliance UUID would
miss a newer row. The query scans all 13 physical columns. Wallet, Store and
Merchant scan all 30, 18 and 10 physical columns respectively. No query uses a
join, CTE, clock, digest, status predicate, validity predicate or `SELECT *`.

The managed proof creates one randomly named and exactly labeled PostgreSQL 16
fixture with an explicit volume, applies migrations 000001 through 000054, and
commits SQL071's legal full-funding fixture. One current-primary SERIALIZABLE
transaction retains the local A5/A8/A9/A10 suffix, locks the four A11 rows in
the frozen order, verifies physical catalogs and cells, proves the compliance
tie-break, rejects missing/spliced candidates, exercises real row-lock and
current-schema FK conflicts, then rolls back unchanged.

The Wallet row lock currently blocks a concurrent compliance insert through
the Schema54 foreign key, but that is not a complete proof against every newer
compliance phantom. Full SERIALIZABLE retry/SSI behavior remains an integration
and loader obligation. The standalone A11 four-query proof does not acquire
`wallet.store_wallets`; A18 separately splits its retained-prefix helper and
places that mapping between Compliance and Store for A12-A15 callers. A11 does
not retain the full A4/A5-policy/A6/A7 prefix, implement steps 9-12 or the final
semantic reread/projector, or assign any production loader, migration, role,
command or consumer. H1 remains open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_WALLET_COMPLIANCE_STORE_MERCHANT_RAW_ABI_A11_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_WALLET_COMPLIANCE_STORE_MERCHANT_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_wallet_compliance_store_merchant_pg_raw_abi_a11/run.ps1
```
