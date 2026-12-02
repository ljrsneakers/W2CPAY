// Package finalityanchorwitnessdispatchfencev2 defines a pure-Go durable
// dispatch-fence core. It performs no database, network, Workflow, payment, or
// outbox action itself.
//
// ARMED is permanent authority state: after its known commit the associated
// exact mutation may already have been sent. Only an independently loaded exact
// admission StoredConsumptionV2 may advance it to CONSUMED. There is no reset,
// lease expiry, negative/404 terminal, or mutation outbox.
//
// STOP: this local ledger is not an HA fence. Database failover can release a
// protected endpoint transaction while an old process is still on the wire.
// Production still requires a Witness-verified fencing generation/token and a
// fail-closed restore/re-enable protocol.
package finalityanchorwitnessdispatchfencev2
