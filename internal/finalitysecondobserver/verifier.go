package finalitysecondobserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitynetwork"
)

type Verifier struct {
	observer Observer
	config   Config
}

func NewVerifier(observer Observer, config Config) (*Verifier, error) {
	if observer == nil || !validDigest(config.VerifierBuildSHA256) || config.RoutinatorInstanceID == "" || !validDigest(config.RoutinatorBuildSHA256) || !validDigest(config.RoutinatorTALSetSHA256) || !validDigest(config.RoutinatorSPKISHA256) {
		return nil, fail(FailureTrustPin, ReasonPin)
	}
	return &Verifier{observer: observer, config: config}, nil
}

func (verifier *Verifier) Verify(ctx context.Context, now time.Time, canonicalBundle, canonicalStage2B1 []byte) (receipt ReceiptV1, err error) {
	defer func() {
		if recover() != nil {
			receipt = ReceiptV1{}
			err = fail(FailureInternal, ReasonContext)
		}
	}()
	if verifier == nil || ctx == nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonContext)
	}
	select {
	case <-ctx.Done():
		return ReceiptV1{}, fail(FailureInternal, ReasonContext)
	default:
	}
	now = now.UTC().Truncate(time.Microsecond)
	bundle, bundleErr := finalityadmission.ParseCanonicalBundleV1(canonicalBundle)
	stage2b1, networkErr := finalitynetwork.ParseCanonicalReceiptV1(canonicalStage2B1)
	bundleSHA := shaHex(canonicalBundle)
	if bundleErr != nil || networkErr != nil || stage2b1.Stage1BundleSHA256 != bundleSHA || stage2b1.Stage1Nonce != bundle.Nonce {
		return ReceiptV1{}, fail(FailureStage2B1, ReasonInput)
	}
	networkUntil, ok := parseTime(stage2b1.ValidUntil)
	if !ok || !networkUntil.After(now.Add(30*time.Second)) {
		return ReceiptV1{}, fail(FailureStage2B1, ReasonTime)
	}
	receipt = ReceiptV1{Schema: ReceiptSchemaV1, VerificationPolicyVersion: PolicyVersionV1, Stage1BundleSHA256: bundleSHA, Stage2B1ReceiptSHA256: stage2b1.ReceiptSHA256, Stage1Nonce: bundle.Nonce, RouteViewsOrigin: RouteViewsOriginV1, RoutingObserversAgree: true, VerifierBuildSHA256: verifier.config.VerifierBuildSHA256, ObservedAt: formatTime(now), ValidFrom: formatTime(now)}
	for index := range stage2b1.Sources {
		source, sourceErr := verifier.verifySource(ctx, now, stage2b1.Sources[index])
		if sourceErr != nil {
			return ReceiptV1{}, sourceErr
		}
		receipt.Sources[index] = source
	}
	validUntil := now.Add(5 * time.Minute)
	if networkUntil.Before(validUntil) {
		validUntil = networkUntil
	}
	if !validUntil.After(now.Add(30 * time.Second)) {
		return ReceiptV1{}, fail(FailureTime, ReasonTime)
	}
	receipt.ValidUntil = formatTime(validUntil)
	digest, digestErr := receiptDigest(receipt)
	if digestErr != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonContext)
	}
	receipt.ReceiptSHA256 = digest
	return receipt, nil
}

func (verifier *Verifier) verifySource(ctx context.Context, now time.Time, signed finalitynetwork.SourceReceiptV1) (SourceReceiptV1, error) {
	result := SourceReceiptV1{Slot: signed.Slot, EndpointID: signed.EndpointID, Prefixes: make([]PrefixReceiptV1, 0, len(signed.Prefixes))}
	for _, expected := range signed.Prefixes {
		route, err := verifier.observer.ObserveRoute(ctx, expected.IPPrefix)
		if err != nil {
			return SourceReceiptV1{}, classifyContext(ctx, FailureRouteViews)
		}
		rpki, err := verifier.observer.ValidateOrigin(ctx, route.RoutedPrefix, route.OriginASN)
		if err != nil {
			return SourceReceiptV1{}, classifyContext(ctx, FailureRoutinator)
		}
		projected, err := verifier.project(now, expected, route, rpki)
		if err != nil {
			return SourceReceiptV1{}, err
		}
		result.Prefixes = append(result.Prefixes, projected)
	}
	sort.Slice(result.Prefixes, func(i, j int) bool { return result.Prefixes[i].HostPrefix < result.Prefixes[j].HostPrefix })
	digest, err := sourceDigest(result)
	if err != nil {
		return SourceReceiptV1{}, fail(FailureInternal, ReasonContext)
	}
	result.SourceSHA256 = digest
	return result, nil
}

func (verifier *Verifier) project(now time.Time, expected finalitynetwork.PrefixReceiptV1, route RouteObservation, rpki RPKIObservation) (PrefixReceiptV1, error) {
	host, hostErr := finalityadmission.ParsePublicHostPrefixV1(route.HostPrefix)
	routed, routedErr := netip.ParsePrefix(route.RoutedPrefix)
	if hostErr != nil || routedErr != nil || routed != routed.Masked() || routed.String() != route.RoutedPrefix || !routed.Contains(host.Addr()) || route.HostPrefix != expected.IPPrefix || route.RoutedPrefix != expected.RoutedPrefix || route.OriginASN != expected.OriginASN || route.OriginASN == 0 || privateASN(route.OriginASN) || !validDigest(route.EvidenceSHA256) || len(route.Peers) < 3 {
		return PrefixReceiptV1{}, fail(FailureDisagreement, ReasonMismatch)
	}
	if route.ObservedAt.Before(now.Add(-15*time.Minute)) || route.ObservedAt.After(now.Add(2*time.Minute)) {
		return PrefixReceiptV1{}, fail(FailureTime, ReasonTime)
	}
	peers := make([]PeerReceiptV1, 0, len(route.Peers))
	collectors := map[string]struct{}{}
	seenPeers := map[string]struct{}{}
	for _, peer := range route.Peers {
		address, err := netip.ParseAddr(peer.PeerAddress)
		key := strconv.FormatUint(uint64(peer.PeerASN), 10) + "|" + peer.PeerAddress + "|" + peer.CollectorID
		if err != nil || !address.IsValid() || !publicPeerAddress(address) || peer.PeerASN == 0 || privateASN(peer.PeerASN) || peer.CollectorID == "" || !validASPath(peer.ASPath, route.OriginASN) || peer.ObservedAt.Before(now.Add(-15*time.Minute)) || peer.ObservedAt.After(now.Add(2*time.Minute)) {
			return PrefixReceiptV1{}, fail(FailureRouteViews, ReasonObservation)
		}
		if _, exists := seenPeers[key]; exists {
			return PrefixReceiptV1{}, fail(FailureRouteViews, ReasonObservation)
		}
		seenPeers[key] = struct{}{}
		collectors[peer.CollectorID] = struct{}{}
		peers = append(peers, PeerReceiptV1{PeerASN: peer.PeerASN, PeerAddress: peer.PeerAddress, CollectorID: peer.CollectorID, ASPathSHA256: shaHex([]byte(peer.ASPath)), ObservedAt: formatTime(peer.ObservedAt)})
	}
	if len(collectors) < 2 {
		return PrefixReceiptV1{}, fail(FailureRouteViews, ReasonObservation)
	}
	sort.Slice(peers, func(i, j int) bool {
		if peers[i].CollectorID != peers[j].CollectorID {
			return peers[i].CollectorID < peers[j].CollectorID
		}
		if peers[i].PeerASN != peers[j].PeerASN {
			return peers[i].PeerASN < peers[j].PeerASN
		}
		return peers[i].PeerAddress < peers[j].PeerAddress
	})
	collectorIDs := make([]string, 0, len(collectors))
	for value := range collectors {
		collectorIDs = append(collectorIDs, value)
	}
	sort.Strings(collectorIDs)
	if rpki.Prefix != route.RoutedPrefix || rpki.OriginASN != route.OriginASN || rpki.Validity != "valid" || rpki.InstanceID != verifier.config.RoutinatorInstanceID || rpki.BuildSHA256 != verifier.config.RoutinatorBuildSHA256 || rpki.TALSetSHA256 != verifier.config.RoutinatorTALSetSHA256 || !validDigest(rpki.SyncEvidenceSHA256) || !validDigest(rpki.EvidenceSHA256) {
		return PrefixReceiptV1{}, fail(FailureRoutinator, ReasonValidation)
	}
	if rpki.SynchronizedAt.Before(now.Add(-5*time.Minute)) || rpki.SynchronizedAt.After(now.Add(2*time.Minute)) || rpki.ObservedAt.Before(now.Add(-15*time.Minute)) || rpki.ObservedAt.After(now.Add(2*time.Minute)) {
		return PrefixReceiptV1{}, fail(FailureTime, ReasonTime)
	}
	observed := route.ObservedAt
	if rpki.ObservedAt.After(observed) {
		observed = rpki.ObservedAt
	}
	value := PrefixReceiptV1{HostPrefix: route.HostPrefix, RoutedPrefix: route.RoutedPrefix, OriginASN: route.OriginASN, ReportingPeerCount: uint64(len(peers)), CollectorCount: uint64(len(collectorIDs)), CollectorIDs: collectorIDs, PeerSetSHA256: peerSetDigest(peers), RouteViewsEvidenceSHA256: route.EvidenceSHA256, RoutinatorInstanceID: rpki.InstanceID, RoutinatorBuildSHA256: rpki.BuildSHA256, RoutinatorTALSetSHA256: rpki.TALSetSHA256, RoutinatorSyncEvidenceSHA256: rpki.SyncEvidenceSHA256, RoutinatorEvidenceSHA256: rpki.EvidenceSHA256, RPKIValidity: "valid", Peers: peers, ObservedAt: formatTime(observed)}
	digest, err := prefixDigest(value)
	if err != nil {
		return PrefixReceiptV1{}, fail(FailureInternal, ReasonContext)
	}
	value.PrefixSHA256 = digest
	return value, nil
}

func peerSetDigest(peers []PeerReceiptV1) string {
	raw := []byte{}
	for _, peer := range peers {
		raw = append(raw, []byte(peer.CollectorID+"\x00"+strconv.FormatUint(uint64(peer.PeerASN), 10)+"\x00"+peer.PeerAddress+"\x00"+peer.ASPathSHA256+"\x00"+peer.ObservedAt+"\n")...)
	}
	return domainDigest(PeerSetDomainV1, raw)
}
func validASPath(value string, origin uint32) bool {
	if value == "" || strings.ContainsAny(value, "{}(),") {
		return false
	}
	fields := strings.Fields(value)
	if len(fields) == 0 || len(fields) > 256 {
		return false
	}
	for _, field := range fields {
		number, err := strconv.ParseUint(field, 10, 32)
		if err != nil || number == 0 || privateASN(uint32(number)) {
			return false
		}
	}
	last, err := strconv.ParseUint(fields[len(fields)-1], 10, 32)
	return err == nil && uint32(last) == origin
}
func privateASN(value uint32) bool {
	return value == 0 || (value >= 64512 && value <= 65534) || (value >= 4200000000 && value <= 4294967294) || value == 23456 || value == 65535 || value == 4294967295
}
func publicPeerAddress(address netip.Addr) bool {
	bits := 128
	if address.Is4() {
		bits = 32
	}
	_, err := finalityadmission.ParsePublicHostPrefixV1(netip.PrefixFrom(address, bits).String())
	return err == nil
}
func classifyContext(ctx context.Context, class FailureClass) error {
	if ctx == nil || ctx.Err() != nil {
		return fail(FailureInternal, ReasonContext)
	}
	return fail(class, ReasonObservation)
}
func shaHex(raw []byte) string { digest := sha256.Sum256(raw); return hex.EncodeToString(digest[:]) }
