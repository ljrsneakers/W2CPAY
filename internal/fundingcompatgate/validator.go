package fundingcompatgate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"unicode/utf8"
)

var (
	ErrRejected                 = errors.New("funding compatibility approval rejected")
	ErrCompatibilityBlocked     = errors.New("schema54 V2/V3 money compatibility blocked")
	ErrExternalTrustUnavailable = errors.New("external KMS/WORM compatibility trust unavailable")
)

const maxApprovalPayloadBytesV1 = 64 << 10

var (
	approvalIDV1 = regexp.MustCompile(`^appr_[a-f0-9]{32}$`)
	keyIDV1      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// EvidenceV1 keeps independently observed evidence separate from an approval
// artifact. All derived hashes are recomputed by Validate.
type EvidenceV1 struct {
	ABI                                       string
	Candidate                                 CandidateEvidenceV1
	MemberSHA256, FactsSHA256, EvidenceSHA256 string
}

// ApprovalV1 is only a structural placeholder for future external review. G0
// has no caller-supplied public key, trust checkpoint or verified booleans.
type ApprovalV1 struct {
	Status, ApprovalID, SigningKeyID                         string
	PayloadSHA256, MemberSHA256, FactsSHA256, EvidenceSHA256 string
	Members                                                  []string
	MinimumCheckpoint                                        uint64
	Signature                                                []byte
}

// Validate is deliberately incapable of authorization. After all structural
// and digest checks it still returns both the Schema54 compatibility block and
// unavailable-external-trust errors. A real verifier requires a new ABI with a
// package-owned pinned root and non-rollback monotonic floor.
func Validate(approved ApprovalV1, actual EvidenceV1, payload []byte) error {
	memberSHA, err := MemberIdentitySHA256V1(actual.Candidate.Facts.Members)
	if err != nil {
		return ErrRejected
	}
	factsSHA, err := FactsSHA256V1(actual.Candidate.Facts)
	if err != nil {
		return ErrRejected
	}
	evidenceSHA, err := CandidateEvidenceSHA256V1(actual.Candidate)
	if err != nil {
		return ErrRejected
	}
	if actual.ABI != EvidenceABIV1 || !hashEqual(actual.MemberSHA256, memberSHA) ||
		!hashEqual(actual.FactsSHA256, factsSHA) || !hashEqual(actual.EvidenceSHA256, evidenceSHA) {
		return ErrRejected
	}
	if approved.Status != "APPROVED" || !approvalIDV1.MatchString(approved.ApprovalID) ||
		!keyIDV1.MatchString(approved.SigningKeyID) || approved.MinimumCheckpoint == 0 ||
		len(approved.Signature) != ed25519.SignatureSize || len(payload) == 0 ||
		len(payload) > maxApprovalPayloadBytesV1 || !utf8.Valid(payload) {
		return ErrRejected
	}
	payloadSum := fmt.Sprintf("%x", sha256.Sum256(payload))
	if !hashEqual(approved.PayloadSHA256, payloadSum) ||
		!hashEqual(approved.MemberSHA256, memberSHA) ||
		!hashEqual(approved.FactsSHA256, factsSHA) ||
		!hashEqual(approved.EvidenceSHA256, evidenceSHA) ||
		!slices.Equal(approved.Members, actual.Candidate.Facts.Members) {
		return ErrRejected
	}
	// No public key argument, trust-source callback, verified boolean, pinned
	// root, log verifier or monotonic floor exists in G0. This return is fixed.
	return errors.Join(ErrCompatibilityBlocked, ErrExternalTrustUnavailable)
}

func hashEqual(left, right string) bool {
	if !lowerHex64(left) || !lowerHex64(right) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}
