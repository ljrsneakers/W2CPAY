# Exact-paid StoreWallet PostgreSQL raw ABI candidate A16

This is a newly assigned, test-only placement probe, not a historically
approved A16 and not the final post-lock projector. It closes the physical ABI
inventory for the `wallet.store_wallets` row that A11 deliberately left
unplaced: `store_id`, `wallet_id`, `status`, and `created_at`.

The literal query uses the protected Store and locked Wallet scalar IDs as one
exact primary-key locator. It has no status predicate and takes `FOR SHARE`, so
the complete row is materialized before Go rejects missing, inactive, or
spliced bindings. While retained, competing mapping status updates and deletes
must time out.

The proposed probe position is Wallet, latest compliance, exact StoreWallet,
Store, Merchant. A two-session PostgreSQL 16 test reproduces migration 22's
existing admission shape: Merchant and Store `FOR SHARE`, then Wallet `FOR
UPDATE ... SKIP LOCKED` through the ACTIVE mapping. The admission side must
skip the matcher-locked Wallet, while the matcher must still acquire the Store
and Merchant share locks without a `40P01` or mutual wait.

That proof is intentionally narrow. It does not approve the global placement,
audit every possible StoreWallet writer, integrate A16 into the A11-A15 retained
prefix, prove phantom closure for mapping insertion, or implement the mandatory
post-lock semantic reread/projector and whole-transaction `40001`/`40P01`
retry. No loader, migration, role, command, or production consumer is added;
Schema54 and `H1_STATUS=OPEN` remain unchanged.

Run explicitly:

```powershell
$env:W2CPAY_RUN_EXACT_PAID_STORE_WALLET_RAW_ABI_A16_CANDIDATE = 'I_UNDERSTAND_THIS_CREATES_AND_DESTROYS_ONE_DISPOSABLE_SCHEMA54_STORE_WALLET_PG16_FIXTURE'
& tests/candidates/finality_authority_exact_paid_store_wallet_pg_raw_abi_a16/run.ps1
```
