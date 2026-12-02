// Package finalityanchorwitnessdispatchpgv2 contains an isolated PostgreSQL
// candidate for finalityanchorwitnessdispatchv2.CurrentEndpointStoreV2.
//
// It is intentionally absent from workflows, production migrations, and
// production commands. PostgreSQL locks are held across the synchronous
// callback in the ordinary healthy-backend case. Backend termination,
// failover, or an idle-transaction timeout can nevertheless release those
// locks before an in-flight Witness mutation stops; that HA fencing gap keeps
// H1 open and is not repaired by detecting rollback/completion failure afterwards.
package finalityanchorwitnessdispatchpgv2
