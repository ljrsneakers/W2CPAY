// Package finalityanchorwitnesscredentialrotationpgv2 is an isolated candidate
// for rotating a protected Witness client credential and endpoint manifest.
//
// The database login is an administrative capability, not Workflow authority.
// The package validates canonical endpoint material and the X.509 leaf SPKI,
// then invokes one SECURITY DEFINER transaction boundary. Only the approved
// constructor and approved rotation method are exported; the unapproved Store
// and Rotate path are deliberately package-private. It does not provide HA
// fencing, HSM policy, restore re-enable, or production migration wiring.
package finalityanchorwitnesscredentialrotationpgv2
