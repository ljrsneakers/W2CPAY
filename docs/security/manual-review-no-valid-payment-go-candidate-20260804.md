# Manual-review no-valid-payment Go candidate boundary

Status: **capability-disabled candidate; unregistered and not deployable**.

`internal/manualreviewresolution` defines an isolated Go service and HTTP
boundary for one action only: resolving a `MANUAL_REVIEW` Invoice after the
authoritative database proves there is no valid or unresolved payment. This
candidate does not modify `cmd/api`, migrations, runtime grants, production
configuration or a Schema descriptor.

Schema54 does not have a common fence and unified lock order spanning the
producer, V28 matcher and this M5 consumer. Consequently this boundary must
remain unreachable until producer and consumer protocols migrate together and
their common lock/fence contract is reviewed. Merely implementing a Repository
for the historical Schema54 function is prohibited.

The proposed administrator request shape is:

```text
POST /api/admin/v1/invoices/{invoice_no}/actions/resolve-no-valid-payment
Idempotency-Key: <opaque scalar>
X-W2CPay-Step-Up: <opaque proof>

{
  "expected_invoice_version": 7,
  "reason": "Watcher and finality evidence prove no valid payment"
}
```

The body is an exact two-field JSON object. Duplicate or unknown fields are
rejected, including JSON-escaped duplicate names. In particular, the caller
cannot submit `target_status`, an amount, `txid`, `watcher_safe_at`, Allocation
facts or any other money-path fact. `ActionCode=invoice.resolve_no_valid_payment`
and `ResolutionCode=NO_VALID_PAYMENT` are derived inside the service.

The HTTP boundary requires the existing administrator CSRF/origin checks,
step-up proof plus independent binding cookie, a scalar idempotency key, trusted
principal resolution, trusted proxy-normalized client IP, a bounded body and a
bounded operation context. Raw proof and idempotency carriers do not cross into
the service; only SHA-256 digests do. The command additionally binds the exact
raw-body hash and a canonical semantic fingerprint.

## Future atomic database contract

After the common producer/consumer fence exists, the package's one Repository
method may call one future narrow database function. That function must perform
all of these operations in one transaction and under the reviewed lock order:

1. resolve public `invoice_no` to exactly one Invoice, Store and Merchant;
2. lock the aggregate and compare `expected_invoice_version`;
3. recheck the live User, Session and `invoice.manual_confirm` grant for the
   resolved Merchant scope;
4. consume a recent proof bound to the fixed action, Invoice, Session and
   independent browser binding;
5. claim or replay `(action, actor, invoice, Idempotency-Key)` and compare both
   raw-body hash and canonical request fingerprint;
6. prove watcher/finality safety, zero received and confirmed amount, and zero
   active or unresolved Allocation evidence;
7. derive only `PENDING`, `EXPIRED` or `CANCELLED` from authoritative database
   state; and
8. transition the Invoice, resolve its case, emit history/outbox and audit rows,
   then return the complete identity-bound result.

The existing historical SQL function accepts an internal Invoice UUID and does
not provide this complete idempotency, public-identity, Session/browser-binding,
common-fence and atomic live-scope ABI. The Go service rejects repository
responses whose actor, Merchant/Store, Invoice, expected/new version,
prior/derived status, consumed Step-up grant identity/time, proof and browser
binding hashes, fixed action/resolution, raw-body/idempotency/fingerprint binding
or disposition differs from the command. Unknown repository errors are collapsed
to a generic unavailable error so database details cannot escape.
