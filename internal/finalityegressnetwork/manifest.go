package finalityegressnetwork

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/url"
	"time"
)

const ObserverManifestSchemaV1 = "w2cpay.finality-egress-network-observer-manifest.v1"

type ObserverIdentityV1 struct {
	ObserverID        string `json:"observer_id"`
	OperatorControlID string `json:"operator_control_id"`
	TrustRootID       string `json:"trust_root_id"`
	ImplementationID  string `json:"implementation_id"`
	HTTPSOrigin       string `json:"https_origin"`
}
type ObserverManifestV1 struct {
	Schema                    string             `json:"schema"`
	VerificationPolicyVersion uint64             `json:"verification_policy_version"`
	Sequence                  uint64             `json:"sequence"`
	IssuedAt                  string             `json:"issued_at"`
	NotBefore                 string             `json:"not_before"`
	ExpiresAt                 string             `json:"expires_at"`
	RIPEStat                  ObserverIdentityV1 `json:"ripestat"`
	RouteViews                ObserverIdentityV1 `json:"routeviews"`
	Routinator                ObserverIdentityV1 `json:"routinator"`
	RDAPBootstrap             ObserverIdentityV1 `json:"rdap_bootstrap"`
}

func ParseCanonicalObserverManifestV1(raw []byte) (ObserverManifestV1, error) {
	var value ObserverManifestV1
	if len(raw) == 0 || len(raw) > 64<<10 {
		return value, fail(FailureTrust, ReasonInput)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil {
		return ObserverManifestV1{}, fail(FailureTrust, ReasonInput)
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return ObserverManifestV1{}, fail(FailureTrust, ReasonInput)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) || validateManifest(value) != nil {
		return ObserverManifestV1{}, fail(FailureTrust, ReasonInput)
	}
	return value, nil
}
func CanonicalObserverManifestV1(value ObserverManifestV1) ([]byte, error) {
	if validateManifest(value) != nil {
		return nil, fail(FailureTrust, ReasonInput)
	}
	return json.Marshal(value)
}
func validateManifest(value ObserverManifestV1) error {
	issued, o1 := parseTime(value.IssuedAt)
	from, o2 := parseTime(value.NotBefore)
	until, o3 := parseTime(value.ExpiresAt)
	if value.Schema != ObserverManifestSchemaV1 || value.VerificationPolicyVersion != PolicyVersionV1 || value.Sequence == 0 || !o1 || !o2 || !o3 || from.Before(issued) || !until.After(from) || until.Sub(from) > 90*24*time.Hour {
		return fail(FailureTrust, ReasonInput)
	}
	identities := []ObserverIdentityV1{value.RIPEStat, value.RouteViews, value.Routinator, value.RDAPBootstrap}
	seenObserver, seenControl, seenTrust, seenImplementation := map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}, map[string]struct{}{}
	for _, identity := range identities {
		if !controlID.MatchString(identity.ObserverID) || !controlID.MatchString(identity.OperatorControlID) || !controlID.MatchString(identity.TrustRootID) || !controlID.MatchString(identity.ImplementationID) || !validHTTPSOrigin(identity.HTTPSOrigin) {
			return fail(FailureTrust, ReasonInput)
		}
		for key, set := range map[string]map[string]struct{}{identity.ObserverID: seenObserver, identity.OperatorControlID: seenControl, identity.TrustRootID: seenTrust, identity.ImplementationID: seenImplementation} {
			if _, exists := set[key]; exists {
				return fail(FailureCollision, ReasonCollision)
			}
			set[key] = struct{}{}
		}
	}
	return nil
}
func validHTTPSOrigin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Hostname() != "" && parsed.User == nil && parsed.RawQuery == "" && parsed.Fragment == "" && (parsed.Path == "" || parsed.Path == "/") && parsed.String() == value
}
func NewPinnedObserverManifest(raw []byte, expectedSHA256 string, now time.Time) (ObserverManifestV1, error) {
	value, err := ParseCanonicalObserverManifestV1(raw)
	if err != nil || !validDigest(expectedSHA256) {
		return ObserverManifestV1{}, fail(FailureTrust, ReasonInput)
	}
	actual := shaHex(raw)
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expectedSHA256)) != 1 {
		return ObserverManifestV1{}, fail(FailureTrust, ReasonBinding)
	}
	from, o1 := parseTime(value.NotBefore)
	until, o2 := parseTime(value.ExpiresAt)
	now = now.UTC().Truncate(time.Microsecond)
	if !o1 || !o2 || now.Before(from) || !until.After(now.Add(minimumReceiptValidityV1)) {
		return ObserverManifestV1{}, fail(FailureTrust, ReasonTime)
	}
	return value, nil
}
