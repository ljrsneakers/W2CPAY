package process

import "errors"

const (
	// legacyPaymentRuntimeSchemaVersion is deliberately separate from the
	// migration release ceiling. Bumping the migration ceiling must never
	// activate the legacy V1 Matcher/Reconciler call chain implicitly.
	legacyPaymentRuntimeSchemaVersion = "54"
	paymentRuntimeSchemaVersionEnv    = "W2CPAY_PAYMENT_RUNTIME_SCHEMA_VERSION"
)

var errPaymentRuntimeSchemaNotApproved = errors.New(
	"payment runtime schema generation is not approved",
)

// requireLegacyPaymentRuntimeReleaseBoundary is a deployment-generation
// tripwire, not a database attestation. The production Compose topology binds
// it to the same literal version as the bounded migrate service. Consequently,
// a future schema-ceiling change cannot silently start these legacy V1 money
// writers: their runtime wiring must be reviewed and changed explicitly.
//
// The database remains authoritative. Candidate Schema 55/56 work must keep
// runtime EXECUTE revoked and must not use this assertion as evidence that a
// database is safe or at a particular version.
func requireLegacyPaymentRuntimeReleaseBoundary(
	getenv func(string) string,
) error {
	if getenv == nil ||
		getenv(paymentRuntimeSchemaVersionEnv) !=
			legacyPaymentRuntimeSchemaVersion {
		return errPaymentRuntimeSchemaNotApproved
	}
	return nil
}
