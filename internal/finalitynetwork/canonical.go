package finalitynetwork

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/netip"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
)

const (
	timestampLayout    = "2006-01-02T15:04:05.000000Z"
	maximumReceiptSize = 128 << 10
	minimumValidity    = 30 * time.Second
)

var uuidV1 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func CanonicalReceiptV1(receipt ReceiptV1) ([]byte, error) {
	if err := validateReceipt(receipt); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(receipt)
	if err != nil || len(raw) == 0 || len(raw) > maximumReceiptSize {
		return nil, fail(FailureUnavailable, ReasonContextInvalid)
	}
	return raw, nil
}

func ParseCanonicalReceiptV1(raw []byte) (ReceiptV1, error) {
	if len(raw) == 0 || len(raw) > maximumReceiptSize || !utf8.Valid(raw) ||
		bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		return ReceiptV1{}, fail(FailureUnavailable, ReasonInputInvalid)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	decoder.UseNumber()
	var receipt ReceiptV1
	if err := decoder.Decode(&receipt); err != nil {
		return ReceiptV1{}, fail(FailureUnavailable, ReasonInputInvalid)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return ReceiptV1{}, fail(FailureUnavailable, ReasonInputInvalid)
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(raw, canonical) || validateReceipt(receipt) != nil {
		return ReceiptV1{}, fail(FailureUnavailable, ReasonInputInvalid)
	}
	return receipt, nil
}

type sourceDigestPayload struct {
	Slot           string            `json:"slot"`
	EndpointID     string            `json:"endpoint_id"`
	Hostname       string            `json:"hostname"`
	OriginASN      uint32            `json:"origin_asn"`
	NetworkOwnerID string            `json:"network_owner_id"`
	Prefixes       []PrefixReceiptV1 `json:"prefixes"`
}

func sourceDigest(source SourceReceiptV1) (string, error) {
	return domainDigest(SourceDomainV1, sourceDigestPayload{
		source.Slot, source.EndpointID, source.Hostname, source.OriginASN,
		source.NetworkOwnerID, source.Prefixes,
	})
}

type receiptDigestPayload struct {
	Schema                     string             `json:"schema"`
	VerificationPolicyVersion  uint64             `json:"verification_policy_version"`
	Stage1BundleSHA256         string             `json:"stage1_bundle_sha256"`
	Stage2AReceiptSHA256       string             `json:"stage2a_receipt_sha256"`
	Stage1Nonce                string             `json:"stage1_nonce"`
	ObservationOperator        string             `json:"observation_operator"`
	IANAIPv4BootstrapSHA256    string             `json:"iana_ipv4_bootstrap_sha256"`
	IANAIPv6BootstrapSHA256    string             `json:"iana_ipv6_bootstrap_sha256"`
	Sources                    [2]SourceReceiptV1 `json:"sources"`
	SingleRoutingObserverLimit bool               `json:"single_routing_observer_limit"`
	VerifierBuildSHA256        string             `json:"verifier_build_sha256"`
	ObservedAt                 string             `json:"observed_at"`
	ValidFrom                  string             `json:"valid_from"`
	ValidUntil                 string             `json:"valid_until"`
}

func receiptDigest(receipt ReceiptV1) (string, error) {
	return domainDigest(ReceiptDomainV1, receiptDigestPayload{
		receipt.Schema, receipt.VerificationPolicyVersion, receipt.Stage1BundleSHA256,
		receipt.Stage2AReceiptSHA256, receipt.Stage1Nonce, receipt.ObservationOperator,
		receipt.IANAIPv4BootstrapSHA256, receipt.IANAIPv6BootstrapSHA256, receipt.Sources,
		receipt.SingleRoutingObserverLimit, receipt.VerifierBuildSHA256, receipt.ObservedAt,
		receipt.ValidFrom, receipt.ValidUntil,
	})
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

func validateReceipt(receipt ReceiptV1) error {
	if receipt.Schema != ReceiptSchemaV1 || receipt.VerificationPolicyVersion != PolicyVersionV1 ||
		!validDigest(receipt.Stage1BundleSHA256) || !validDigest(receipt.Stage2AReceiptSHA256) ||
		!validNonce(receipt.Stage1Nonce) || receipt.ObservationOperator != ObserverRIPEStatV1 ||
		receipt.IANAIPv4BootstrapSHA256 != IANAIPv4BootstrapSHA256V1 ||
		receipt.IANAIPv6BootstrapSHA256 != IANAIPv6BootstrapSHA256V1 ||
		!receipt.SingleRoutingObserverLimit || !validDigest(receipt.VerifierBuildSHA256) ||
		!validDigest(receipt.ReceiptSHA256) || receipt.Sources[0].Slot != "A" || receipt.Sources[1].Slot != "B" {
		return fail(FailureUnavailable, ReasonInputInvalid)
	}
	observedAt, observedOK := parseTime(receipt.ObservedAt)
	validFrom, fromOK := parseTime(receipt.ValidFrom)
	validUntil, untilOK := parseTime(receipt.ValidUntil)
	if !observedOK || !fromOK || !untilOK || validFrom.Before(observedAt) ||
		validFrom.After(observedAt.Add(maximumClockSkew)) || validUntil.After(observedAt.Add(receiptLifetime)) ||
		!validUntil.After(validFrom.Add(minimumValidity)) {
		return fail(FailureTime, ReasonTimeInvalid)
	}
	for _, source := range receipt.Sources {
		if err := validateSource(source, observedAt); err != nil {
			return err
		}
	}
	if sourcesCollide(receipt.Sources[0], receipt.Sources[1]) {
		return fail(FailureCollision, ReasonControlCollision)
	}
	expected, err := receiptDigest(receipt)
	if err != nil || !constantEqual(expected, receipt.ReceiptSHA256) {
		return fail(FailureUnavailable, ReasonInputInvalid)
	}
	return nil
}

func validNonce(value string) bool {
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return false
	}
	var combined byte
	for _, item := range decoded {
		combined |= item
	}
	return combined != 0
}

func validateSource(source SourceReceiptV1, receiptObservedAt time.Time) error {
	if !uuidV1.MatchString(source.EndpointID) || !finalityadmission.ValidDNSNameV1(source.Hostname) || source.OriginASN == 0 ||
		privateASN(source.OriginASN) || !validOwnerID(source.NetworkOwnerID) ||
		len(source.Prefixes) == 0 || len(source.Prefixes) > 32 || !validDigest(source.SourceSHA256) {
		return fail(FailureUnavailable, ReasonInputInvalid)
	}
	previous := ""
	for _, prefix := range source.Prefixes {
		if previous != "" && previous >= prefix.IPPrefix {
			return fail(FailureBGP, ReasonObservation)
		}
		if prefix.OriginASN != source.OriginASN || prefix.NetworkOwnerID != source.NetworkOwnerID {
			return fail(FailureMismatch, ReasonClaimMismatch)
		}
		if _, err := finalityPrefix(prefix, receiptObservedAt); err != nil {
			return err
		}
		previous = prefix.IPPrefix
	}
	expected, err := sourceDigest(source)
	if err != nil || !constantEqual(expected, source.SourceSHA256) {
		return fail(FailureUnavailable, ReasonInputInvalid)
	}
	return nil
}

func finalityPrefix(prefix PrefixReceiptV1, now time.Time) (netip.Prefix, error) {
	ip, err := finalityadmission.ParsePublicHostPrefixV1(prefix.IPPrefix)
	route, routeErr := netip.ParsePrefix(prefix.RoutedPrefix)
	start, startErr := netip.ParseAddr(prefix.RDAPStartAddress)
	end, endErr := netip.ParseAddr(prefix.RDAPEndAddress)
	if err != nil || routeErr != nil || !route.IsValid() || route != route.Masked() || route.String() != prefix.RoutedPrefix ||
		!route.Contains(ip.Addr()) || prefix.OriginASN == 0 || privateASN(prefix.OriginASN) || prefix.RPKIStatus != "valid" ||
		!validDigest(prefix.ASNHolderSHA256) || !validDigest(prefix.BGPEvidenceSHA256) ||
		!validDigest(prefix.RPKIEvidenceSHA256) ||
		!validDigest(prefix.RDAPEvidenceSHA256) || !validRDAPText(prefix.RDAPServiceHost) ||
		!validRDAPText(prefix.RDAPHandle) || prefix.NetworkOwnerID != "rir:"+prefix.RDAPServiceHost+":"+prefix.RDAPHandle ||
		startErr != nil || endErr != nil || start.Is4() != end.Is4() || start.Is4() != ip.Addr().Is4() ||
		start.Compare(end) > 0 || ip.Addr().Compare(start) < 0 || ip.Addr().Compare(end) > 0 ||
		start.String() != prefix.RDAPStartAddress || end.String() != prefix.RDAPEndAddress {
		return netip.Prefix{}, fail(FailureUnavailable, ReasonObservation)
	}
	for _, value := range []string{prefix.BGPObservedAt, prefix.RPKIObservedAt, prefix.RDAPObservedAt} {
		observedAt, ok := parseTime(value)
		if !ok || observedAt.Before(now.Add(-maximumAge)) || observedAt.After(now.Add(maximumClockSkew)) {
			return netip.Prefix{}, fail(FailureTime, ReasonTimeInvalid)
		}
	}
	return route, nil
}

func parseTime(value string) (time.Time, bool) {
	parsed, err := time.Parse(timestampLayout, value)
	return parsed, err == nil && formatTime(parsed) == value
}

func formatTime(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format(timestampLayout)
}
