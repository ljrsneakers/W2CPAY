// Package finalityanchorwitnesscredentialrotationapprovalv2 verifies two
// independent signatures over one canonical credential-rotation command.
//
// The package deliberately does not call the rotation Store: production must
// persist the approved command, immutable audit record, and rotation outcome in
// the same protected transaction. A verify-then-rotate wrapper would leave an
// unaudited commit window and is therefore not provided.
package finalityanchorwitnesscredentialrotationapprovalv2
