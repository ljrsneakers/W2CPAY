// Package finalityanchorwitnesshsmbrokerv3 composes durable intent creation and
// fenced dispatch inside one trusted broker process. It never exposes the
// process-local creation permit, endpoint material, client certificate, signer,
// HSM locator, or raw client to callers.
//
// The package is a deployment-neutral candidate. Production still requires a
// separately authenticated process that exclusively owns its PostgreSQL role
// and HSM provider, plus the external startup fence contract.
package finalityanchorwitnesshsmbrokerv3
