// Package schema54approval is a fail-closed foundation. It is not wired to CI
// or production and cannot turn the repository example into an approval.
package schema54approval

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"time"
)

var (
	ErrRejected                 = errors.New("schema54 approval rejected")
	ErrExternalTrustUnavailable = errors.New("external KMS/WORM checkpoint trust unavailable")
)

type Counts struct{ Functions, Relations, Triggers, Extensions, Overloads int }
type Evidence struct {
	ABI, QuerySHA, SQL086SHA, MigrationsSHA, MemberSHA, EvidenceSHA   string
	Counts                                                            Counts
	Members                                                           []string
	Digests                                                           map[string]string
	ServerVersionNum, SchemaVersion                                   uint64
	SchemaDirty                                                       bool
	OCIIndexDigest, PlatformManifestDigest, OS, Architecture, Variant string
}
type Approval struct {
	Status, PayloadSHA, EvidenceSHA string
	Counts                          Counts
	Members                         []string
	MinimumCheckpoint               uint64
	ApprovalID, SigningKeyID        string
	Signature                       []byte
}
type Checkpoint struct {
	Sequence                                            uint64
	IssuedAt, NextUpdate                                time.Time
	Revoked                                             map[string]bool
	ActiveKeys                                          map[string]bool
	Signature, Canonical                                []byte
	SignatureVerified, LogProofVerified, FloorPersisted bool
	LocalMonotonicFloor                                 uint64
}
type TrustSource interface{ Current() (Checkpoint, error) }

// Validate accepts actual evidence only through its separate argument. Approved
// counts are never reused as actual values.
func Validate(now time.Time, approved Approval, actual Evidence, payload []byte, publicKey ed25519.PublicKey, trust TrustSource) error {
	if trust == nil || (reflect.ValueOf(trust).Kind() == reflect.Ptr && reflect.ValueOf(trust).IsNil()) {
		return ErrExternalTrustUnavailable
	}
	if approved.Status != "APPROVED" || actual.ABI != "schema54_object_count_evidence_v1" {
		return ErrRejected
	}
	fixed := Counts{Functions: 31, Relations: 23, Triggers: 17, Extensions: 1, Overloads: 3}
	if approved.Counts != fixed || actual.Counts != fixed {
		return ErrRejected
	}
	if !validSortedUnique(approved.Members) || !sameCounts(approved.Counts, actual.Counts) || !sameMembers(approved.Members, actual.Members) {
		return ErrRejected
	}
	if !validSortedUnique(actual.Members) || !validLowerHex(actual.QuerySHA) || !validLowerHex(actual.SQL086SHA) || !validLowerHex(actual.MigrationsSHA) || !validLowerHex(actual.MemberSHA) || !validLowerHex(actual.EvidenceSHA) {
		return ErrRejected
	}
	memberSHA, memberErr := MemberIdentitySHA256V1(actual.Members)
	if memberErr != nil || !hexEqual(actual.MemberSHA, memberSHA) {
		return ErrRejected
	}
	recomputed, err := recomputeEvidence(actual)
	if err != nil || !hexEqual(recomputed, actual.EvidenceSHA) || !hexEqual(approved.EvidenceSHA, actual.EvidenceSHA) {
		return ErrRejected
	}
	payloadSum := fmt.Sprintf("%x", sha256.Sum256(payload))
	if !hexEqual(approved.PayloadSHA, payloadSum) || len(publicKey) != ed25519.PublicKeySize || !ed25519.Verify(publicKey, payload, approved.Signature) {
		return ErrRejected
	}
	cp, err := safeCurrent(trust)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrExternalTrustUnavailable, err)
	}
	if !cp.SignatureVerified || !cp.LogProofVerified || !cp.FloorPersisted || cp.Sequence < cp.LocalMonotonicFloor || cp.Sequence < approved.MinimumCheckpoint || now.Before(cp.IssuedAt) || !now.Before(cp.NextUpdate) || cp.Revoked[approved.ApprovalID] || !cp.ActiveKeys[approved.SigningKeyID] {
		return ErrRejected
	}
	// No pinned-root verifier or opaque persisted-floor implementation exists in
	// this foundation. Caller-supplied keys/booleans can never activate approval.
	return ErrExternalTrustUnavailable
}

func sameCounts(a, b Counts) bool { return a == b }
func sameMembers(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	aa := append([]string(nil), a...)
	bb := append([]string(nil), b...)
	sort.Strings(aa)
	sort.Strings(bb)
	for i := range aa {
		if aa[i] != bb[i] {
			return false
		}
	}
	return true
}
func validSortedUnique(v []string) bool {
	for i := range v {
		if v[i] == "" || (i > 0 && v[i-1] >= v[i]) {
			return false
		}
	}
	return true
}
func validLowerHex(v string) bool {
	if len(v) != 64 {
		return false
	}
	b, err := hex.DecodeString(v)
	if err != nil || len(b) != 32 {
		return false
	}
	return fmt.Sprintf("%x", b) == v
}
func recomputeEvidence(e Evidence) (string, error) {
	if e.ABI != EvidenceABIV1 {
		return "", ErrRejected
	}
	return CandidateEvidenceSHA256V1(CandidateEvidenceV1{QuerySHA256: e.QuerySHA, SQL086SHA256: e.SQL086SHA, MigrationsSHA256: e.MigrationsSHA, ServerVersionNum: e.ServerVersionNum, SchemaVersion: e.SchemaVersion, SchemaDirty: e.SchemaDirty, OCIIndexDigest: e.OCIIndexDigest, PlatformManifestDigest: e.PlatformManifestDigest, OS: e.OS, Architecture: e.Architecture, Variant: e.Variant, Members: e.Members, Digests: e.Digests})
}
func safeCurrent(t TrustSource) (cp Checkpoint, err error) {
	defer func() {
		if recover() != nil {
			cp = Checkpoint{}
			err = ErrExternalTrustUnavailable
		}
	}()
	return t.Current()
}
func hexEqual(a, b string) bool {
	if !validLowerHex(a) || !validLowerHex(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
