package finalitylive

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
)

const (
	timestampLayoutV1  = "2006-01-02T15:04:05.000000Z"
	maximumReceiptSize = 128 << 10
	maximumClockSkew   = 2 * time.Minute
	maximumLiveAge     = 2 * time.Minute
	receiptLifetime    = 5 * time.Minute
	minimumValidity    = 30 * time.Second
)

var uuidV1 = regexp.MustCompile(
	`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`,
)

func CanonicalReceiptV1(receipt ReceiptV1) ([]byte, error) {
	if err := validateReceiptV1(receipt); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(receipt)
	if err != nil || len(raw) == 0 || len(raw) > maximumReceiptSize {
		return nil, fail(FailureUnavailable, ReasonContextInvalid)
	}
	return raw, nil
}

// ParseCanonicalReceiptV1 validates an exact Stage 2a receipt. Its self-hash
// proves integrity only and does not authenticate the process that emitted it.
func ParseCanonicalReceiptV1(raw []byte) (ReceiptV1, error) {
	if len(raw) == 0 || len(raw) > maximumReceiptSize ||
		!utf8.Valid(raw) || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		return ReceiptV1{}, fail(FailureUnavailable, ReasonContextInvalid)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	var receipt ReceiptV1
	if err := decoder.Decode(&receipt); err != nil {
		return ReceiptV1{}, fail(FailureUnavailable, ReasonContextInvalid)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return ReceiptV1{}, fail(FailureUnavailable, ReasonContextInvalid)
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(raw, canonical) || validateReceiptV1(receipt) != nil {
		return ReceiptV1{}, fail(FailureUnavailable, ReasonContextInvalid)
	}
	return receipt, nil
}

type sourceDigestPayloadV1 struct {
	Slot           string               `json:"slot"`
	EndpointID     string               `json:"endpoint_id"`
	EndpointOrigin string               `json:"endpoint_origin"`
	Hostname       string               `json:"hostname"`
	CNAMEChain     []string             `json:"cname_chain"`
	PublicPrefixes []string             `json:"public_prefixes"`
	Resolvers      [2]ResolverReceiptV1 `json:"resolvers"`
	TLSProbes      []TLSProbeReceiptV1  `json:"tls_probes"`
}

func sourceDigestV1(source SourceReceiptV1) (string, error) {
	payload := sourceDigestPayloadV1{
		Slot:           source.Slot,
		EndpointID:     source.EndpointID,
		EndpointOrigin: source.EndpointOrigin,
		Hostname:       source.Hostname,
		CNAMEChain:     source.CNAMEChain,
		PublicPrefixes: source.PublicPrefixes,
		Resolvers:      source.Resolvers,
		TLSProbes:      source.TLSProbes,
	}
	return domainDigest(SourceDomainV1, payload)
}

type receiptDigestPayloadV1 struct {
	Schema                    string             `json:"schema"`
	VerificationPolicyVersion uint64             `json:"verification_policy_version"`
	Stage1BundleSHA256        string             `json:"stage1_bundle_sha256"`
	Stage1ReceiptSHA256       string             `json:"stage1_receipt_sha256"`
	Stage1SourceSetSHA256     string             `json:"stage1_source_set_sha256"`
	Stage1Nonce               string             `json:"stage1_nonce"`
	ResolverOperators         [2]string          `json:"resolver_operators"`
	Sources                   [2]SourceReceiptV1 `json:"sources"`
	VerifierBuildSHA256       string             `json:"verifier_build_sha256"`
	ObservedAt                string             `json:"observed_at"`
	ValidFrom                 string             `json:"valid_from"`
	ValidUntil                string             `json:"valid_until"`
}

func receiptDigestV1(receipt ReceiptV1) (string, error) {
	payload := receiptDigestPayloadV1{
		Schema:                    receipt.Schema,
		VerificationPolicyVersion: receipt.VerificationPolicyVersion,
		Stage1BundleSHA256:        receipt.Stage1BundleSHA256,
		Stage1ReceiptSHA256:       receipt.Stage1ReceiptSHA256,
		Stage1SourceSetSHA256:     receipt.Stage1SourceSetSHA256,
		Stage1Nonce:               receipt.Stage1Nonce,
		ResolverOperators:         receipt.ResolverOperators,
		Sources:                   receipt.Sources,
		VerifierBuildSHA256:       receipt.VerifierBuildSHA256,
		ObservedAt:                receipt.ObservedAt,
		ValidFrom:                 receipt.ValidFrom,
		ValidUntil:                receipt.ValidUntil,
	}
	return domainDigest(ReceiptDomainV1, payload)
}

func domainDigest(domain string, value any) (string, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	hasher := sha256.New()
	_, _ = hasher.Write([]byte(domain))
	_, _ = hasher.Write([]byte{0})
	_, _ = hasher.Write(raw)
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func validateReceiptV1(receipt ReceiptV1) error {
	if receipt.Schema != ReceiptSchemaV1 ||
		receipt.VerificationPolicyVersion != PolicyVersionV1 ||
		!validDigest(receipt.Stage1BundleSHA256) ||
		!validDigest(receipt.Stage1ReceiptSHA256) ||
		!validDigest(receipt.Stage1SourceSetSHA256) ||
		!validNonce(receipt.Stage1Nonce) ||
		receipt.ResolverOperators != [2]string{ResolverCloudflareV1, ResolverGoogleV1} ||
		!validDigest(receipt.VerifierBuildSHA256) ||
		!validDigest(receipt.ReceiptSHA256) {
		return fail(FailureUnavailable, ReasonContextInvalid)
	}
	observedAt, observedOK := parseTime(receipt.ObservedAt)
	validFrom, fromOK := parseTime(receipt.ValidFrom)
	validUntil, untilOK := parseTime(receipt.ValidUntil)
	if !observedOK || !fromOK || !untilOK || validFrom.Before(observedAt) ||
		validFrom.After(observedAt.Add(maximumClockSkew)) ||
		validUntil.After(observedAt.Add(receiptLifetime)) ||
		!validUntil.After(validFrom.Add(minimumValidity)) {
		return fail(FailureTime, ReasonTimeInvalid)
	}
	if receipt.Sources[0].Slot != "A" || receipt.Sources[1].Slot != "B" {
		return fail(FailureUnavailable, ReasonContextInvalid)
	}
	for index := range receipt.Sources {
		if err := validateSourceReceipt(receipt.Sources[index], observedAt); err != nil {
			return err
		}
	}
	if sourcesOverlap(receipt.Sources[0], receipt.Sources[1]) {
		return fail(FailureCollision, ReasonControlOverlap)
	}
	expected, err := receiptDigestV1(receipt)
	if err != nil || !constantEqual(expected, receipt.ReceiptSHA256) {
		return fail(FailureUnavailable, ReasonContextInvalid)
	}
	return nil
}

func validateSourceReceipt(source SourceReceiptV1, receiptObservedAt time.Time) error {
	if (source.Slot != "A" && source.Slot != "B") ||
		!uuidV1.MatchString(source.EndpointID) ||
		source.EndpointOrigin != "https://"+source.Hostname ||
		!finalityadmission.ValidDNSNameV1(source.Hostname) ||
		len(source.CNAMEChain) < 1 || len(source.CNAMEChain) > 8 ||
		source.CNAMEChain[0] != source.Hostname ||
		len(source.PublicPrefixes) < 1 || len(source.PublicPrefixes) > 32 ||
		!sort.StringsAreSorted(source.PublicPrefixes) ||
		len(source.TLSProbes) != len(source.PublicPrefixes) ||
		!validDigest(source.SourceSHA256) {
		return fail(FailureUnavailable, ReasonContextInvalid)
	}
	seenNames := make(map[string]struct{}, len(source.CNAMEChain))
	for _, name := range source.CNAMEChain {
		if !finalityadmission.ValidDNSNameV1(name) {
			return fail(FailureDNSInvalid, ReasonDNSInvalid)
		}
		if _, exists := seenNames[name]; exists {
			return fail(FailureDNSInvalid, ReasonDNSInvalid)
		}
		seenNames[name] = struct{}{}
	}
	for index, prefix := range source.PublicPrefixes {
		if index > 0 && source.PublicPrefixes[index-1] >= prefix {
			return fail(FailureDNSInvalid, ReasonDNSInvalid)
		}
		if _, err := finalityadmission.ParsePublicHostPrefixV1(prefix); err != nil {
			return fail(FailureDNSInvalid, ReasonDNSInvalid)
		}
		if source.TLSProbes[index].IPPrefix != prefix {
			return fail(FailureTLSInvalid, ReasonTLSInvalid)
		}
	}
	if source.Resolvers[0].OperatorID != ResolverCloudflareV1 ||
		source.Resolvers[1].OperatorID != ResolverGoogleV1 {
		return fail(FailureDNSInvalid, ReasonDNSInvalid)
	}
	for _, resolver := range source.Resolvers {
		observedAt, ok := parseTime(resolver.ObservedAt)
		if !ok || !validDigest(resolver.EvidenceSHA256) ||
			observedAt.After(receiptObservedAt.Add(maximumClockSkew)) ||
			observedAt.Before(receiptObservedAt.Add(-maximumLiveAge)) {
			return fail(FailureTime, ReasonTimeInvalid)
		}
	}
	for _, probe := range source.TLSProbes {
		if err := validateTLSProbe(probe, receiptObservedAt); err != nil {
			return err
		}
	}
	expected, err := sourceDigestV1(source)
	if err != nil || !constantEqual(expected, source.SourceSHA256) {
		return fail(FailureUnavailable, ReasonContextInvalid)
	}
	return nil
}

func validateTLSProbe(probe TLSProbeReceiptV1, receiptObservedAt time.Time) error {
	if probe.IPPrefix != probe.RemoteIPPrefix ||
		(probe.TLSVersion != "TLS1.2" && probe.TLSVersion != "TLS1.3") ||
		len(probe.NegotiatedProtocol) > 32 ||
		strings.IndexFunc(probe.NegotiatedProtocol, controlCharacter) >= 0 ||
		!validDigest(probe.LeafCertificateSHA256) ||
		!validDigest(probe.LeafSPKISHA256) ||
		!validDigest(probe.IssuerSHA256) {
		return fail(FailureTLSInvalid, ReasonTLSInvalid)
	}
	if _, err := finalityadmission.ParsePublicHostPrefixV1(probe.IPPrefix); err != nil {
		return fail(FailureTLSInvalid, ReasonTLSInvalid)
	}
	notBefore, beforeOK := parseTime(probe.NotBefore)
	notAfter, afterOK := parseTime(probe.NotAfter)
	observedAt, observedOK := parseTime(probe.ObservedAt)
	if !beforeOK || !afterOK || !observedOK || !notAfter.After(notBefore) ||
		observedAt.Before(notBefore) || !notAfter.After(observedAt) ||
		observedAt.After(receiptObservedAt.Add(maximumClockSkew)) ||
		observedAt.Before(receiptObservedAt.Add(-maximumLiveAge)) {
		return fail(FailureTime, ReasonTimeInvalid)
	}
	return nil
}

func sourcesOverlap(left, right SourceReceiptV1) bool {
	if stringSlicesOverlap(left.CNAMEChain, right.CNAMEChain) ||
		stringSlicesOverlap(left.PublicPrefixes, right.PublicPrefixes) {
		return true
	}
	leftCertificate := make(map[string]struct{}, len(left.TLSProbes))
	leftSPKI := make(map[string]struct{}, len(left.TLSProbes))
	for _, probe := range left.TLSProbes {
		leftCertificate[probe.LeafCertificateSHA256] = struct{}{}
		leftSPKI[probe.LeafSPKISHA256] = struct{}{}
	}
	for _, probe := range right.TLSProbes {
		if _, exists := leftCertificate[probe.LeafCertificateSHA256]; exists {
			return true
		}
		if _, exists := leftSPKI[probe.LeafSPKISHA256]; exists {
			return true
		}
	}
	return false
}

func stringSlicesOverlap(left, right []string) bool {
	values := make(map[string]struct{}, len(left))
	for _, value := range left {
		values[value] = struct{}{}
	}
	for _, value := range right {
		if _, exists := values[value]; exists {
			return true
		}
	}
	return false
}

func validDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		return false
	}
	var combined byte
	for _, item := range decoded {
		combined |= item
	}
	return combined != 0
}

func validNonce(value string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != 32 ||
		base64.RawURLEncoding.EncodeToString(decoded) != value {
		return false
	}
	var combined byte
	for _, item := range decoded {
		combined |= item
	}
	return combined != 0
}

func parseTime(value string) (time.Time, bool) {
	parsed, err := time.Parse(timestampLayoutV1, value)
	return parsed, err == nil && formatTime(parsed) == value
}

func formatTime(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format(timestampLayoutV1)
}

func controlCharacter(value rune) bool {
	return value < 0x20 || value == 0x7f
}

func constantEqual(left, right string) bool {
	return len(left) == len(right) &&
		subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}
