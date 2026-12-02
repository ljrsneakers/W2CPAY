// Package finalityanchorwitnessstartupgatev3 freezes the process startup
// boundary between externally fenced restore authority and construction of a
// Witness mutation runtime.
//
// It is deliberately not production authority. A production AuthorityV3 must
// be backed by an external monotonic incarnation source and must keep the old
// application and signer holders fenced while its callback runs. PostgreSQL
// state, including an EXACT_ENABLED restore row, is only a comparator.
package finalityanchorwitnessstartupgatev3
