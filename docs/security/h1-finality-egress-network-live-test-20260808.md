# Stage 2d2 opt-in live integration test

The default Stage 2d2 suite is hermetic and runs with Docker `--network none`.
It never reaches RIPEstat, RouteViews, Routinator, IANA or RDAP.

The live test is enabled only when all inputs below are explicitly supplied:

```text
W2CPAY_LIVE_EGRESS_NETWORK=1
W2CPAY_LIVE_EGRESS_PREFIX=<public /32 or /128>
W2CPAY_LIVE_ROUTINATOR_ORIGIN=https://<pinned-routinator-origin>
W2CPAY_LIVE_ROUTINATOR_SYNC_STATUS=<absolute canonical sync-status path>
W2CPAY_LIVE_ROUTINATOR_SYNC_STATUS_SHA256=<lowercase nonzero sha256>
```

Run only from a controlled test host with an explicit outbound allowlist:

```powershell
go test -run '^TestLiveCompositeObserverOptIn$' -count=1 -v ./internal/finalityegressnetwork
```

The test verifies that RIPEstat and RouteViews agree on the covering route and
origin ASN, RDAP returns a normalized owner, and the pinned Routinator reports
`valid` for the agreed route/origin pair. It does not create a production
receipt and does not authorize a payment or finality decision.
