package finalitynetwork

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitylive"
)

const (
	operationTimeout = 6 * time.Second
	maximumAge       = 2 * time.Minute
	maximumClockSkew = 2 * time.Minute
	receiptLifetime  = 5 * time.Minute
)

type Verifier struct {
	observer Observer
	config   Config
}

func newVerifier(observer Observer, config Config) (*Verifier, error) {
	if observer == nil || !validDigest(config.VerifierBuildSHA256) ||
		!constantEqual(config.IANAIPv4BootstrapSHA256, IANAIPv4BootstrapSHA256V1) ||
		!constantEqual(config.IANAIPv6BootstrapSHA256, IANAIPv6BootstrapSHA256V1) {
		return nil, fail(FailureUnavailable, ReasonContextInvalid)
	}
	return &Verifier{observer: observer, config: config}, nil
}

func (verifier *Verifier) Verify(ctx context.Context, now time.Time, canonicalBundle, canonicalStage2AReceipt []byte) (receipt ReceiptV1, err error) {
	defer func() {
		if recover() != nil {
			receipt = ReceiptV1{}
			err = fail(FailureUnavailable, ReasonDependencyPanic)
		}
	}()
	if verifier == nil || verifier.observer == nil || ctx == nil || now.IsZero() || ctx.Err() != nil {
		return ReceiptV1{}, fail(FailureUnavailable, ReasonContextInvalid)
	}
	now = now.UTC().Truncate(time.Microsecond)
	bundle, bundleErr := finalityadmission.ParseCanonicalBundleV1(canonicalBundle)
	stage2a, stage2aErr := finalitylive.ParseCanonicalReceiptV1(canonicalStage2AReceipt)
	if bundleErr != nil || stage2aErr != nil {
		return ReceiptV1{}, fail(FailureStage2A, ReasonInputInvalid)
	}
	bundleDigest := sha256.Sum256(canonicalBundle)
	bundleSHA := hex.EncodeToString(bundleDigest[:])
	stage2aSHA := stage2a.ReceiptSHA256
	if !constantEqual(bundleSHA, stage2a.Stage1BundleSHA256) || bundle.Nonce != stage2a.Stage1Nonce ||
		!validDigest(stage2aSHA) {
		return ReceiptV1{}, fail(FailureStage2A, ReasonInputInvalid)
	}

	var sources [2]SourceReceiptV1
	for index := range bundle.Sources {
		if bundle.Sources[index].Slot != stage2a.Sources[index].Slot ||
			bundle.Sources[index].EndpointID != stage2a.Sources[index].EndpointID ||
			bundle.Sources[index].DNS.Hostname != stage2a.Sources[index].Hostname ||
			!equalStrings(bundle.Sources[index].Network.PublicIPPrefixes, stage2a.Sources[index].PublicPrefixes) {
			return ReceiptV1{}, fail(FailureStage2A, ReasonInputInvalid)
		}
		source, sourceErr := verifier.verifySource(ctx, now, bundle.Sources[index], stage2a.Sources[index])
		if sourceErr != nil {
			return ReceiptV1{}, sourceErr
		}
		sources[index] = source
	}
	if sourcesCollide(sources[0], sources[1]) {
		return ReceiptV1{}, fail(FailureCollision, ReasonControlCollision)
	}
	receipt = ReceiptV1{
		Schema: ReceiptSchemaV1, VerificationPolicyVersion: PolicyVersionV1,
		Stage1BundleSHA256: bundleSHA, Stage2AReceiptSHA256: stage2aSHA, Stage1Nonce: bundle.Nonce,
		ObservationOperator:     ObserverRIPEStatV1,
		IANAIPv4BootstrapSHA256: verifier.config.IANAIPv4BootstrapSHA256,
		IANAIPv6BootstrapSHA256: verifier.config.IANAIPv6BootstrapSHA256,
		Sources:                 sources, SingleRoutingObserverLimit: true,
		VerifierBuildSHA256: verifier.config.VerifierBuildSHA256,
		ObservedAt:          formatTime(now), ValidFrom: formatTime(now), ValidUntil: formatTime(now.Add(receiptLifetime)),
	}
	digest, digestErr := receiptDigest(receipt)
	if digestErr != nil {
		return ReceiptV1{}, fail(FailureUnavailable, ReasonContextInvalid)
	}
	receipt.ReceiptSHA256 = digest
	if validateErr := validateReceipt(receipt); validateErr != nil {
		return ReceiptV1{}, validateErr
	}
	return receipt, nil
}

func (verifier *Verifier) verifySource(ctx context.Context, now time.Time, signed finalityadmission.SourceV1, live finalitylive.SourceReceiptV1) (SourceReceiptV1, error) {
	prefixes := make([]PrefixReceiptV1, 0, len(live.PublicPrefixes))
	for _, prefix := range live.PublicPrefixes {
		operationContext, cancel := context.WithTimeout(ctx, operationTimeout)
		observation, observeErr := verifier.observer.Observe(operationContext, prefix)
		cancel()
		if observeErr != nil {
			var classified *Failure
			if errors.As(observeErr, &classified) && classified != nil {
				return SourceReceiptV1{}, classified
			}
			return SourceReceiptV1{}, fail(FailureUnavailable, ReasonObservation)
		}
		projected, projectErr := projectObservation(observation, now)
		if projectErr != nil {
			return SourceReceiptV1{}, projectErr
		}
		if projected.IPPrefix != prefix || projected.OriginASN != signed.Network.OriginASN ||
			projected.NetworkOwnerID != signed.Network.NetworkOwnerID {
			return SourceReceiptV1{}, fail(FailureMismatch, ReasonClaimMismatch)
		}
		prefixes = append(prefixes, projected)
	}
	sort.Slice(prefixes, func(left, right int) bool { return prefixes[left].IPPrefix < prefixes[right].IPPrefix })
	for index := 1; index < len(prefixes); index++ {
		if prefixes[index].OriginASN != prefixes[0].OriginASN ||
			prefixes[index].NetworkOwnerID != prefixes[0].NetworkOwnerID {
			return SourceReceiptV1{}, fail(FailureMismatch, ReasonClaimMismatch)
		}
	}
	source := SourceReceiptV1{
		Slot: signed.Slot, EndpointID: signed.EndpointID, Hostname: signed.DNS.Hostname,
		OriginASN: signed.Network.OriginASN, NetworkOwnerID: signed.Network.NetworkOwnerID,
		Prefixes: prefixes,
	}
	digest, err := sourceDigest(source)
	if err != nil {
		return SourceReceiptV1{}, fail(FailureUnavailable, ReasonContextInvalid)
	}
	source.SourceSHA256 = digest
	return source, nil
}

func projectObservation(observation Observation, now time.Time) (PrefixReceiptV1, error) {
	ipPrefix, ipErr := finalityadmission.ParsePublicHostPrefixV1(observation.IPPrefix)
	routed, routeErr := netip.ParsePrefix(observation.RoutedPrefix)
	start, startErr := netip.ParseAddr(observation.RDAPStartAddress)
	end, endErr := netip.ParseAddr(observation.RDAPEndAddress)
	if ipErr != nil || routeErr != nil || !routed.IsValid() || routed != routed.Masked() ||
		routed.String() != observation.RoutedPrefix || !routed.Contains(ipPrefix.Addr()) ||
		observation.OriginASN == 0 || privateASN(observation.OriginASN) ||
		!validDigest(observation.ASNHolderSHA256) || !validDigest(observation.BGPEvidenceSHA256) {
		return PrefixReceiptV1{}, fail(FailureBGP, ReasonObservation)
	}
	if observation.RPKIStatus != "valid" || !validDigest(observation.RPKIEvidenceSHA256) {
		return PrefixReceiptV1{}, fail(FailureRPKI, ReasonObservation)
	}
	if startErr != nil || endErr != nil || start.Is4() != end.Is4() || start.Compare(end) > 0 ||
		start.Is4() != ipPrefix.Addr().Is4() || ipPrefix.Addr().Compare(start) < 0 || ipPrefix.Addr().Compare(end) > 0 ||
		!validOwnerID(observation.NetworkOwnerID) || !validRDAPText(observation.RDAPServiceHost) ||
		!validRDAPText(observation.RDAPHandle) || !validDigest(observation.RDAPEvidenceSHA256) {
		return PrefixReceiptV1{}, fail(FailureRDAP, ReasonObservation)
	}
	if observation.NetworkOwnerID != "rir:"+observation.RDAPServiceHost+":"+observation.RDAPHandle {
		return PrefixReceiptV1{}, fail(FailureRDAP, ReasonObservation)
	}
	for _, observedAt := range []time.Time{observation.BGPObservedAt, observation.RPKIObservedAt, observation.RDAPObservedAt} {
		if observedAt.IsZero() || observedAt.After(now.Add(maximumClockSkew)) || observedAt.Before(now.Add(-maximumAge)) {
			return PrefixReceiptV1{}, fail(FailureTime, ReasonTimeInvalid)
		}
	}
	return PrefixReceiptV1{
		IPPrefix: observation.IPPrefix, RoutedPrefix: observation.RoutedPrefix, OriginASN: observation.OriginASN,
		ASNHolderSHA256: observation.ASNHolderSHA256, BGPEvidenceSHA256: observation.BGPEvidenceSHA256,
		RPKIStatus:         observation.RPKIStatus,
		RPKIEvidenceSHA256: observation.RPKIEvidenceSHA256, RDAPServiceHost: observation.RDAPServiceHost,
		RDAPHandle: observation.RDAPHandle, NetworkOwnerID: observation.NetworkOwnerID,
		RDAPStartAddress: start.String(), RDAPEndAddress: end.String(), RDAPEvidenceSHA256: observation.RDAPEvidenceSHA256,
		BGPObservedAt: formatTime(observation.BGPObservedAt), RPKIObservedAt: formatTime(observation.RPKIObservedAt),
		RDAPObservedAt: formatTime(observation.RDAPObservedAt),
	}, nil
}

func privateASN(value uint32) bool {
	return value == 23456 || (value >= 64496 && value <= 131071) ||
		value >= 4200000000
}

func sourcesCollide(left, right SourceReceiptV1) bool {
	if left.OriginASN == right.OriginASN || left.NetworkOwnerID == right.NetworkOwnerID {
		return true
	}
	for _, a := range left.Prefixes {
		leftRoute, _ := netip.ParsePrefix(a.RoutedPrefix)
		leftStart, _ := netip.ParseAddr(a.RDAPStartAddress)
		leftEnd, _ := netip.ParseAddr(a.RDAPEndAddress)
		for _, b := range right.Prefixes {
			rightRoute, _ := netip.ParsePrefix(b.RoutedPrefix)
			rightStart, _ := netip.ParseAddr(b.RDAPStartAddress)
			rightEnd, _ := netip.ParseAddr(b.RDAPEndAddress)
			if leftRoute.Overlaps(rightRoute) || rangesOverlap(leftStart, leftEnd, rightStart, rightEnd) {
				return true
			}
		}
	}
	return false
}

func rangesOverlap(aStart, aEnd, bStart, bEnd netip.Addr) bool {
	return aStart.Is4() == bStart.Is4() && aStart.Compare(bEnd) <= 0 && bStart.Compare(aEnd) <= 0
}

func validOwnerID(value string) bool {
	return len(value) >= 8 && len(value) <= 128 && value == strings.ToLower(value) && strings.HasPrefix(value, "rir:")
}

func validRDAPText(value string) bool {
	if len(value) < 1 || len(value) > 128 || value != strings.ToLower(value) {
		return false
	}
	for _, character := range []byte(value) {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') ||
			character == '.' || character == '-' || character == '_' || character == ':' {
			continue
		}
		return false
	}
	return true
}

func validDigest(value string) bool {
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size || value != strings.ToLower(value) {
		return false
	}
	var combined byte
	for _, item := range decoded {
		combined |= item
	}
	return combined != 0
}

func constantEqual(left, right string) bool {
	return len(left) == len(right) && subtle.ConstantTimeCompare([]byte(left), []byte(right)) == 1
}

func equalStrings(left, right []string) bool {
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
