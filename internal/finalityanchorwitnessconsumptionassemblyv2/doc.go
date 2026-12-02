// Package finalityanchorwitnessconsumptionassemblyv2 composes the independent
// admission resolver with the authoritative dispatch-fence terminalizer.
//
// It deliberately accepts no StoredConsumptionV2 from its caller. The only
// StoredConsumptionV2 passed to the fence is extracted from a sealed exact
// result produced by the admission resolver's fresh-primary transaction.
package finalityanchorwitnessconsumptionassemblyv2
