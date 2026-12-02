package finalityanchorwitnessconsumptionassemblyv2

import "bytes"

type exactPaidOwnerCarrierRowV1 struct {
	effectID      string
	intentID      string
	outboxID      string
	payloadRaw    []byte
	payloadSHA256 string
}

// exactPaidOwnerCarrierExactV1 accepts replay only when the stored carrier is
// canonical and every identity, byte and digest equals the freshly derived
// owner envelope. Mutable delivery state is intentionally absent.
func exactPaidOwnerCarrierExactV1(
	row exactPaidOwnerCarrierRowV1,
	effectID, intentID string,
	payloadRaw []byte,
	payloadSHA256 string,
) bool {
	parsed, parseErr := parseCanonicalExactPaidProtectedEffectEnvelopeV1(row.payloadRaw)
	parsedRaw, rawErr := parsed.canonicalCopyV1()
	parsedSHA256, shaErr := parsed.sha256V1()
	return parseErr == nil && rawErr == nil && shaErr == nil &&
		exactPaidConstantStringV1(row.effectID, effectID) && row.intentID == intentID &&
		exactPaidIdentifierV1.MatchString(row.outboxID) &&
		bytes.Equal(parsedRaw, row.payloadRaw) && bytes.Equal(row.payloadRaw, payloadRaw) &&
		exactPaidConstantStringV1(parsedSHA256, row.payloadSHA256) &&
		exactPaidConstantStringV1(row.payloadSHA256, payloadSHA256)
}
