// Package finalityanchorwitnessdispatchv2 defines an isolated, non-authorizing
// one-shot bridge from a known-new durable Witness intent to the strict Witness
// mutual-TLS client.
//
// The package is absent from Workflow, production commands, migrations, and
// payment paths. A successful DispatchObservationV2 is consistency evidence;
// it is not local admission or payment authority.
package finalityanchorwitnessdispatchv2
