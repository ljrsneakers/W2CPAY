package finalityanchorwitnesscredentialrotationv2

import "github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorwitnessintentv2"

// RotationFieldsV2 is non-authorizing. Authority comes from an exact approved
// command and a protected Store transaction, never from possession of this value.
type RotationFieldsV2 struct {
	ExpectedPolicyRevision       int64
	ExpectedOldManifestSHA256    string
	ExpectedOldMappingGeneration int64
	ExpectedOldClientSPKISHA256  string
	NewManifestFields            finalityanchorwitnessintentv2.EndpointManifestFieldsV2
	ClientCertificateChainDER    [][]byte
	CredentialLocator            string
}
