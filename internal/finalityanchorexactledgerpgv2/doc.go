// Package finalityanchorexactledgerpgv2 contains an isolated PostgreSQL/pgx
// candidate implementation of finalityanchorexactledgerv2.TransactionalStoreV2.
//
// It is deliberately not wired into a Witness HTTP server, Workflow, payment,
// production migrations, or ReleaseSchemaMax. The SQL installation and role
// mapping remain candidate artifacts under tests/candidates. Consequently this
// package supplies no production authority and does not close H1.
package finalityanchorexactledgerpgv2
