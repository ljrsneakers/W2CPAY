package finalityadmission

import (
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"
)

var rejectedNetworkPrefixesV1 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2620:4f:8000::/48"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("5f00::/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// Policy V1 freezes the ALLOCATED rows from the IANA IPv6 Global Unicast
// Address Space registry, last updated 2025-10-10. The broader 2000::/3 is not
// an allocation: unlisted space inside it is reserved for future allocation.
// 2001::/23 and 2002::/16 remain conservatively denied by the special-use list.
// A registry refresh requires an explicit policy/contract review.
var assignedGlobalIPv6PrefixesV1 = []netip.Prefix{
	netip.MustParsePrefix("2001:200::/23"),
	netip.MustParsePrefix("2001:400::/23"),
	netip.MustParsePrefix("2001:600::/23"),
	netip.MustParsePrefix("2001:800::/22"),
	netip.MustParsePrefix("2001:c00::/23"),
	netip.MustParsePrefix("2001:e00::/23"),
	netip.MustParsePrefix("2001:1200::/23"),
	netip.MustParsePrefix("2001:1400::/22"),
	netip.MustParsePrefix("2001:1800::/23"),
	netip.MustParsePrefix("2001:1a00::/23"),
	netip.MustParsePrefix("2001:1c00::/22"),
	netip.MustParsePrefix("2001:2000::/19"),
	netip.MustParsePrefix("2001:4000::/23"),
	netip.MustParsePrefix("2001:4200::/23"),
	netip.MustParsePrefix("2001:4400::/23"),
	netip.MustParsePrefix("2001:4600::/23"),
	netip.MustParsePrefix("2001:4800::/23"),
	netip.MustParsePrefix("2001:4a00::/23"),
	netip.MustParsePrefix("2001:4c00::/23"),
	netip.MustParsePrefix("2001:5000::/20"),
	netip.MustParsePrefix("2001:8000::/19"),
	netip.MustParsePrefix("2001:a000::/20"),
	netip.MustParsePrefix("2001:b000::/20"),
	netip.MustParsePrefix("2003::/18"),
	netip.MustParsePrefix("2400::/12"),
	netip.MustParsePrefix("2410::/12"),
	netip.MustParsePrefix("2600::/12"),
	netip.MustParsePrefix("2610::/23"),
	netip.MustParsePrefix("2620::/23"),
	netip.MustParsePrefix("2630::/12"),
	netip.MustParsePrefix("2800::/12"),
	netip.MustParsePrefix("2a00::/12"),
	netip.MustParsePrefix("2a10::/12"),
	netip.MustParsePrefix("2c00::/12"),
}

func validEndpointOrigin(raw, expectedHostname string) bool {
	parsed, err := url.Parse(raw)
	return err == nil && parsed.Scheme == "https" && parsed.Hostname() == expectedHostname &&
		validDNSNameV1(parsed.Hostname()) && parsed.Host == parsed.Hostname() &&
		parsed.User == nil && parsed.Opaque == "" && parsed.Path == "" &&
		parsed.RawPath == "" && parsed.RawQuery == "" && !parsed.ForceQuery &&
		parsed.Fragment == "" && parsed.RawFragment == "" &&
		raw == "https://"+expectedHostname
}

func validateDNSV1(
	dns DNSV1,
	networkPrefixes []string,
	bundleIssuedAt time.Time,
	now time.Time,
) error {
	if !validDNSNameV1(dns.Hostname) || !validDNSNameV1(dns.TerminalName) ||
		len(dns.CNAMEChain) < 1 || len(dns.CNAMEChain) > 8 ||
		dns.CNAMEChain[0] != dns.Hostname ||
		dns.CNAMEChain[len(dns.CNAMEChain)-1] != dns.TerminalName ||
		!validNonzeroSHA256(dns.EvidenceSHA256) {
		return fail(FailureDNSEvidence, ReasonDNSInvalid)
	}
	seenNames := make(map[string]struct{}, len(dns.CNAMEChain))
	for _, name := range dns.CNAMEChain {
		if !validDNSNameV1(name) {
			return fail(FailureDNSEvidence, ReasonDNSInvalid)
		}
		if _, exists := seenNames[name]; exists {
			return fail(FailureDNSEvidence, ReasonDNSInvalid)
		}
		seenNames[name] = struct{}{}
	}
	dnsObservedAt, observedOK := parseTimeV1(dns.ObservedAt)
	if !observedOK || dnsObservedAt.After(now.Add(maximumClockSkewV1)) ||
		dnsObservedAt.Before(now.Add(-maximumDNSAgeV1)) ||
		dnsObservedAt.After(bundleIssuedAt.Add(maximumClockSkewV1)) {
		return fail(FailureTimeNonce, ReasonTimeInvalid)
	}
	prefixes, err := parsePublicPrefixSetV1(networkPrefixes)
	if err != nil {
		return err
	}
	if len(dns.ResolverObservations) != 2 {
		return fail(FailureDNSEvidence, ReasonDNSInvalid)
	}
	previousResolver := ""
	resolverOperators := make(map[string]struct{}, 2)
	for _, observation := range dns.ResolverObservations {
		if !validControlIdentifier(observation.ResolverID) ||
			!validControlIdentifier(observation.ResolverOperatorID) ||
			(previousResolver != "" && previousResolver >= observation.ResolverID) ||
			observation.QueryName != dns.Hostname ||
			!equalStringSlices(observation.CNAMEChain, dns.CNAMEChain) ||
			!equalStringSlices(observation.PublicIPPrefixes, networkPrefixes) {
			return fail(FailureDNSEvidence, ReasonDNSInvalid)
		}
		if _, exists := resolverOperators[observation.ResolverOperatorID]; exists {
			return fail(FailureDNSEvidence, ReasonDNSInvalid)
		}
		resolverOperators[observation.ResolverOperatorID] = struct{}{}
		observedAt, ok := parseTimeV1(observation.ObservedAt)
		if !ok || !observedAt.Equal(dnsObservedAt) ||
			observedAt.After(now.Add(maximumClockSkewV1)) {
			return fail(FailureTimeNonce, ReasonTimeInvalid)
		}
		previousResolver = observation.ResolverID
	}
	_ = prefixes
	return nil
}

func parsePublicPrefixSetV1(values []string) ([]netip.Prefix, error) {
	if len(values) < 1 || len(values) > 32 || !sort.StringsAreSorted(values) ||
		hasAdjacentDuplicate(values) {
		return nil, fail(FailureDNSEvidence, ReasonNetworkInvalid)
	}
	result := make([]netip.Prefix, 0, len(values))
	for _, value := range values {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.IsValid() || prefix != prefix.Masked() ||
			prefix.String() != value ||
			(prefix.Addr().Is4() && prefix.Bits() != 32) ||
			(prefix.Addr().Is6() && prefix.Bits() != 128) ||
			!publicAddressV1(prefix.Addr()) {
			return nil, fail(FailureDNSEvidence, ReasonNetworkInvalid)
		}
		result = append(result, prefix)
	}
	return result, nil
}

// ParsePublicHostPrefixV1 applies the frozen Stage 1 public-address policy to
// one exact IPv4 /32 or IPv6 /128 prefix.
func ParsePublicHostPrefixV1(value string) (netip.Prefix, error) {
	prefixes, err := parsePublicPrefixSetV1([]string{value})
	if err != nil || len(prefixes) != 1 {
		return netip.Prefix{}, fail(FailureDNSEvidence, ReasonNetworkInvalid)
	}
	return prefixes[0], nil
}

// ValidDNSNameV1 reports whether value is in the frozen lowercase ASCII LDH
// profile used by Stage 1. IDNA conversion is deliberately not performed.
func ValidDNSNameV1(value string) bool {
	return validDNSNameV1(value)
}

func publicAddressV1(address netip.Addr) bool {
	if !address.IsValid() || address.Is4In6() || !address.IsGlobalUnicast() ||
		address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() ||
		address.IsLinkLocalMulticast() || address.IsMulticast() || address.IsUnspecified() {
		return false
	}
	if address.Is6() && !assignedGlobalIPv6V1(address) {
		return false
	}
	for _, blocked := range rejectedNetworkPrefixesV1 {
		if blocked.Contains(address) {
			return false
		}
	}
	return true
}

func assignedGlobalIPv6V1(address netip.Addr) bool {
	for _, prefix := range assignedGlobalIPv6PrefixesV1 {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

func prefixSetsOverlap(left, right []string) bool {
	leftPrefixes, leftErr := parsePublicPrefixSetV1(left)
	rightPrefixes, rightErr := parsePublicPrefixSetV1(right)
	if leftErr != nil || rightErr != nil {
		return true
	}
	for _, leftPrefix := range leftPrefixes {
		for _, rightPrefix := range rightPrefixes {
			if leftPrefix.Overlaps(rightPrefix) {
				return true
			}
		}
	}
	return false
}

func validDNSNameV1(value string) bool {
	if len(value) < 4 || len(value) > 253 || value != strings.ToLower(value) ||
		strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") ||
		!strings.Contains(value, ".") || net.ParseIP(value) != nil {
		return false
	}
	if value == "metadata.google.internal" || value == "instance-data.ec2.internal" ||
		strings.HasSuffix(value, ".localhost") || strings.HasSuffix(value, ".local") ||
		strings.HasSuffix(value, ".internal") || strings.HasSuffix(value, ".home") ||
		strings.HasSuffix(value, ".lan") || strings.HasSuffix(value, ".invalid") ||
		strings.HasSuffix(value, ".test") || strings.HasSuffix(value, ".example") ||
		strings.HasSuffix(value, ".onion") || strings.HasSuffix(value, ".alt") ||
		strings.HasSuffix(value, ".home.arpa") {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' ||
			label[len(label)-1] == '-' || strings.HasPrefix(label, "xn--") ||
			(len(label) >= 4 && label[2] == '-' && label[3] == '-') {
			return false
		}
		for _, character := range []byte(label) {
			if (character >= 'a' && character <= 'z') ||
				(character >= '0' && character <= '9') || character == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func equalStringSlices(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
