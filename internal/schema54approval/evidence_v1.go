package schema54approval

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
)

const EvidenceABIV1 = "schema54_object_count_evidence_v1"

var digestKeysV1 = []string{
	"AUTH_CLOSURE_V1.acl_sha256",
	"M29_M34_EXPLICIT_V1.catalog_sha256",
	"M29_V1.acl_sha256",
	"M29_V1.catalog_sha256",
	"M52_STUB.acl_sha256",
	"M52_STUB.catalog_sha256",
}

var asciiTokenV1 = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/|(), =-]*$`)

// CandidateEvidenceV1 is a non-approval evidence record. Field order is fixed
// by SerializeCandidateEvidenceV1 and must never be inferred from JSON order.
type CandidateEvidenceV1 struct {
	QuerySHA256, SQL086SHA256, MigrationsSHA256 string
	ServerVersionNum, SchemaVersion             uint64
	SchemaDirty                                 bool
	OCIIndexDigest, PlatformManifestDigest      string
	OS, Architecture, Variant                   string
	Members                                     []string
	Digests                                     map[string]string
}

// EncodeLengthPrefixed encodes every field as uint64 big-endian byte length
// followed by the bytes. It is the cross-language collision boundary.
func EncodeLengthPrefixed(fields ...[]byte) []byte {
	size := 0
	for _, f := range fields {
		size += 8 + len(f)
	}
	out := make([]byte, 0, size)
	var n [8]byte
	for _, f := range fields {
		binary.BigEndian.PutUint64(n[:], uint64(len(f)))
		out = append(out, n[:]...)
		out = append(out, f...)
	}
	return out
}

func MemberIdentitySHA256V1(members []string) (string, error) {
	if len(members) != 75 || !validSortedUnique(members) {
		return "", errors.New("members must be 75 sorted unique identities")
	}
	fields := make([][]byte, 0, len(members))
	for _, m := range members {
		if len(m) > 4096 || !asciiTokenV1.MatchString(m) {
			return "", errors.New("invalid member grammar")
		}
		fields = append(fields, []byte(m))
	}
	s := sha256.Sum256(EncodeLengthPrefixed(fields...))
	return hex.EncodeToString(s[:]), nil
}

func SerializeCandidateEvidenceV1(e CandidateEvidenceV1) ([]byte, error) {
	if !lowerHex64(e.QuerySHA256) || !lowerHex64(e.SQL086SHA256) || !lowerHex64(e.MigrationsSHA256) {
		return nil, errors.New("invalid input sha256")
	}
	if e.ServerVersionNum != 160014 || e.SchemaVersion != 54 || e.SchemaDirty {
		return nil, errors.New("invalid schema boundary")
	}
	if !imageDigest(e.OCIIndexDigest) || !imageDigest(e.PlatformManifestDigest) || !asciiTokenV1.MatchString(e.OS) || !asciiTokenV1.MatchString(e.Architecture) || (e.Variant != "" && !asciiTokenV1.MatchString(e.Variant)) {
		return nil, errors.New("invalid image identity")
	}
	memberSHA, err := MemberIdentitySHA256V1(e.Members)
	if err != nil {
		return nil, err
	}
	if len(e.Digests) != len(digestKeysV1) {
		return nil, errors.New("invalid digest cardinality")
	}
	fields := [][]byte{
		[]byte(EvidenceABIV1), []byte(e.QuerySHA256), []byte(e.SQL086SHA256), []byte(e.MigrationsSHA256),
		[]byte(fmt.Sprintf("%d", e.ServerVersionNum)), []byte(fmt.Sprintf("%d", e.SchemaVersion)), []byte("false"),
		[]byte(e.OCIIndexDigest), []byte(e.PlatformManifestDigest), []byte(e.OS), []byte(e.Architecture), []byte(e.Variant),
		[]byte("31"), []byte("23"), []byte("17"), []byte("1"), []byte("3"), []byte("75"),
		[]byte(memberSHA),
	}
	for _, m := range e.Members {
		fields = append(fields, []byte(m))
	}
	for _, k := range digestKeysV1 {
		v, ok := e.Digests[k]
		if !ok || !lowerHex64(v) {
			return nil, errors.New("missing or invalid exact digest key")
		}
		fields = append(fields, []byte(k), []byte(v))
	}
	return EncodeLengthPrefixed(fields...), nil
}

func CandidateEvidenceSHA256V1(e CandidateEvidenceV1) (string, error) {
	b, err := SerializeCandidateEvidenceV1(e)
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:]), nil
}

func lowerHex64(v string) bool {
	if len(v) != 64 {
		return false
	}
	b, err := hex.DecodeString(v)
	return err == nil && hex.EncodeToString(b) == v
}
func imageDigest(v string) bool { return len(v) == 71 && v[:7] == "sha256:" && lowerHex64(v[7:]) }
