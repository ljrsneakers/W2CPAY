# Exact-paid PaymentIntent/Invoice PostgreSQL raw ABI candidate A12

This is a newly assigned test-only candidate, not a historically approved A12.
It proposes the frozen step-9 family: complete `payments.payment_intents` row
`FOR UPDATE`, followed by the complete `payments.invoices` row `FOR UPDATE`.
The two UUIDs come from the protected candidate pre-read corresponding to
`InvoiceBefore.PaymentIntentID` and `InvoiceBefore.ID`.

The queries filter only by their native UUID. They do not filter on current
Invoice, version, status, merchant, Store, Wallet, asset, amount or time window.
After both rows are locked, the test validates the bidirectional current-Invoice
binding and the Merchant/Store/Wallet/asset identities against retained A11
facts. All 17 PaymentIntent and 47 Invoice physical columns are scanned using
native pgx types, including nullable UUID/time/text/inet values.

The managed proof creates one randomly named and exactly labeled PostgreSQL 16
fixture with an explicit volume, applies migrations 000001 through 000054, and
commits SQL071's legal full-funding fixture. One current-primary SERIALIZABLE
transaction retains the local A5/A8/A9/A10/A11 suffix, locks PaymentIntent then
Invoice, rejects missing and spliced rows, proves real competing `FOR UPDATE`
conflicts, and rolls back with zero Allocation or other business side effects.

A18 now makes the retained A11 helper carry the exact StoreWallet row between
Compliance and Store before this A12 family begins; A12 does not reacquire it.
A12 still does not close the full A4/A5-policy/A6/A7 prefix, step 10
reservation/policy, step 11 Allocation set, step 12 mutable suffix, final
semantic reread/projector, bounded whole-transaction `40001`/`40P01` retry, or
any loader, migration, role, command or production consumer. H1 remains open.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_PAYMENT_INTENT_INVOICE_RAW_ABI_A12_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_PAYMENT_INTENT_INVOICE_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_payment_intent_invoice_pg_raw_abi_a12/run.ps1
```
