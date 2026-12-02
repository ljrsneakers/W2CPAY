// Package finalityanchorwitnessdispatchfencepgv2 is an isolated PostgreSQL
// candidate for the durable dispatch-fence core. Its exported Store composes
// only Arm and armed endpoint acquisition. The separate narrow consumption
// constructor returns only the core resolver and never receives a credential
// provider or an Arm/dispatch capability. None of the raw transaction
// primitives is exposed separately. The consumption resolver treats caller evidence only as a comparator and
// independently reloads the admission-owner complete StoredConsumption join
// before locking the fence last. A mirror or shadow table is not sufficient.
//
// STOP: the local ARMED row is not an HA or split-brain fence. Production also
// requires a Witness-visible fencing token/generation, fail-closed restore and
// re-enable protocol, and a bounded stable application/HSM credential lease.
package finalityanchorwitnessdispatchfencepgv2
