package finalityanchorwitnesshafencev3

import (
	"errors"
)

const (
	EnvelopeSchemaV3       = "w2cpay.finality-anchor-fenced-mutation-envelope.v3"
	EnvelopeDigestDomainV3 = "W2CPAY_FINALITY_ANCHOR_FENCED_MUTATION_ENVELOPE_V3"
	MaximumEnvelopeV3      = 384 << 10
)

type EnvelopeFieldsV3 struct {
	Schema                  string `json:"schema"`
	DeploymentRootID        string `json:"deployment_root_id"`
	ClusterEpoch            uint64 `json:"cluster_epoch"`
	AuthorizationGeneration uint64 `json:"authorization_generation"`
	MutationRequestSHA256   string `json:"mutation_request_sha256"`
	MutationRequestBase64   string `json:"mutation_request_base64"`
}

type EnvelopeV3 struct {
	raw  []byte
	seal [32]byte
}

var ErrCanonicalV3 = errors.New("finality anchor witness HA fence v3 canonical invalid")
