package finalityegressnetwork

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityegress"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityruntime"
)

const (
	timestampLayout          = "2006-01-02T15:04:05.000000Z"
	minimumReceiptValidityV1 = 30 * time.Second
)

var digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
var controlID = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{0,127}$`)

type Verifier struct {
	observer Observer
	config   Config
	clock    verifierClock
}
type verifierClock interface{ Now() time.Time }
type systemVerifierClock struct{}

func (systemVerifierClock) Now() time.Time { return time.Now() }

type sourceObservations struct {
	ripe                                RouteObservation
	views                               RouteViewsObservation
	rpki                                RPKIObservation
	rdap                                RDAPObservation
	ripeErr, viewsErr, rpkiErr, rdapErr error
}

func NewVerifier(observer Observer, config Config) (*Verifier, error) {
	return newVerifier(observer, config, systemVerifierClock{})
}

func newVerifier(observer Observer, config Config, clock verifierClock) (*Verifier, error) {
	manifestRaw, manifestErr := CanonicalObserverManifestV1(config.ObserverManifest)
	if observer == nil || clock == nil || manifestErr != nil || !validDigest(config.ObserverManifestSHA256) || shaHex(manifestRaw) != config.ObserverManifestSHA256 || !validDigest(config.VerifierBuildSHA256) || !validDigest(config.IANAIPv4BootstrapSHA256) || !validDigest(config.IANAIPv6BootstrapSHA256) || !controlID.MatchString(config.RoutinatorInstanceID) || !validDigest(config.RoutinatorBuildSHA256) || !validDigest(config.RoutinatorTALSetSHA256) || !validDigest(config.RoutinatorSPKISHA256) {
		return nil, fail(FailureTrust, ReasonInput)
	}
	return &Verifier{observer: observer, config: config, clock: clock}, nil
}

func (verifier *Verifier) Verify(ctx context.Context, now time.Time, canonicalStage2C, canonicalStage2D1 []byte) (receipt ReceiptV1, err error) {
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
	startedNow := now.UTC().Truncate(time.Microsecond)
	if startedNow.IsZero() {
		return ReceiptV1{}, fail(FailureTime, ReasonTime)
	}
	manifestFrom, manifestFromOK := parseTime(verifier.config.ObserverManifest.NotBefore)
	manifestUntil, manifestUntilOK := parseTime(verifier.config.ObserverManifest.ExpiresAt)
	if !manifestFromOK || !manifestUntilOK || !windowActiveAtV1(startedNow, manifestFrom, manifestUntil) {
		return ReceiptV1{}, fail(FailureTrust, ReasonTime)
	}
	runtimeReceipt, runtimeErr := finalityruntime.ParseCanonicalReceiptV1(canonicalStage2C)
	egressReceipt, egressErr := finalityegress.ParseCanonicalReceiptV1(canonicalStage2D1)
	if runtimeErr != nil || egressErr != nil || egressReceipt.Stage2CReceiptSHA256 != runtimeReceipt.ReceiptSHA256 {
		return ReceiptV1{}, fail(FailurePredecessor, ReasonBinding)
	}
	runtimeFrom, runtimeFromOK := parseTime(runtimeReceipt.ValidFrom)
	runtimeUntil, runtimeUntilOK := parseTime(runtimeReceipt.ValidUntil)
	egressFrom, egressFromOK := parseTime(egressReceipt.ValidFrom)
	egressUntil, egressUntilOK := parseTime(egressReceipt.ValidUntil)
	if !runtimeFromOK || !runtimeUntilOK || !egressFromOK || !egressUntilOK ||
		!windowActiveAtV1(startedNow, runtimeFrom, runtimeUntil) ||
		!windowActiveAtV1(startedNow, egressFrom, egressUntil) {
		return ReceiptV1{}, fail(FailureTime, ReasonTime)
	}
	for index := 0; index < 2; index++ {
		slot := "A"
		if index == 1 {
			slot = "B"
		}
		if runtimeReceipt.Sources[index].SourceSlot != slot || egressReceipt.Sources[index].SourceSlot != slot || egressReceipt.Sources[index].Stage2CSourceSHA256 != runtimeReceipt.Sources[index].SourceSHA256 || egressReceipt.Sources[index].ObservedPeerHostPrefix != runtimeReceipt.Sources[index].ObservedEgressHostPrefix {
			return ReceiptV1{}, fail(FailurePredecessor, ReasonBinding)
		}
	}
	var observed [2]sourceObservations
	var sourceWG sync.WaitGroup
	sourceWG.Add(2)
	for index := 0; index < 2; index++ {
		go func(sourceIndex int) {
			defer sourceWG.Done()
			prefix := egressReceipt.Sources[sourceIndex].ObservedPeerHostPrefix
			var wg sync.WaitGroup
			wg.Add(3)
			go func() {
				defer wg.Done()
				observed[sourceIndex].ripe, observed[sourceIndex].ripeErr = verifier.observer.ObserveRIPEStat(ctx, prefix)
			}()
			go func() {
				defer wg.Done()
				observed[sourceIndex].views, observed[sourceIndex].viewsErr = verifier.observer.ObserveRouteViews(ctx, prefix)
			}()
			go func() {
				defer wg.Done()
				observed[sourceIndex].rdap, observed[sourceIndex].rdapErr = verifier.observer.LookupRDAP(ctx, prefix)
			}()
			wg.Wait()
		}(index)
	}
	sourceWG.Wait()
	select {
	case <-ctx.Done():
		return ReceiptV1{}, fail(FailureInternal, ReasonContext)
	default:
	}
	var rpkiWG sync.WaitGroup
	for index := 0; index < 2; index++ {
		if observed[index].ripeErr != nil || observed[index].viewsErr != nil {
			continue
		}
		rpkiWG.Add(1)
		go func(sourceIndex int) {
			defer rpkiWG.Done()
			observed[sourceIndex].rpki, observed[sourceIndex].rpkiErr = verifier.observer.ValidateRPKI(ctx, observed[sourceIndex].ripe.RoutedPrefix, observed[sourceIndex].ripe.OriginASN)
		}(index)
	}
	rpkiWG.Wait()
	select {
	case <-ctx.Done():
		return ReceiptV1{}, fail(FailureInternal, ReasonContext)
	default:
	}
	completedNow := verifier.clock.Now().UTC().Truncate(time.Microsecond)
	if completedNow.IsZero() || completedNow.Before(startedNow) {
		return ReceiptV1{}, fail(FailureTime, ReasonTime)
	}
	if !windowActiveAtV1(completedNow, manifestFrom, manifestUntil) {
		return ReceiptV1{}, fail(FailureTrust, ReasonTime)
	}
	if !windowActiveAtV1(completedNow, runtimeFrom, runtimeUntil) || !windowActiveAtV1(completedNow, egressFrom, egressUntil) {
		return ReceiptV1{}, fail(FailureTime, ReasonTime)
	}
	validUntil := completedNow.Add(2 * time.Minute)
	for _, candidate := range []time.Time{manifestUntil, runtimeUntil, egressUntil} {
		if candidate.Before(validUntil) {
			validUntil = candidate
		}
	}
	for index := 0; index < 2; index++ {
		source, sourceValidUntil, verifyErr := verifier.validateSource(completedNow, index, runtimeReceipt.Sources[index], egressReceipt.Sources[index], observed[index])
		if verifyErr != nil {
			return ReceiptV1{}, verifyErr
		}
		receipt.Sources[index] = source
		if sourceValidUntil.Before(validUntil) {
			validUntil = sourceValidUntil
		}
	}
	if !validUntil.After(completedNow.Add(minimumReceiptValidityV1)) {
		return ReceiptV1{}, fail(FailureTime, ReasonTime)
	}
	if sourceCollides(receipt.Sources[0], receipt.Sources[1]) {
		return ReceiptV1{}, fail(FailureCollision, ReasonCollision)
	}
	receipt.Schema = ReceiptSchemaV1
	receipt.VerificationPolicyVersion = PolicyVersionV1
	receipt.Stage2CReceiptSHA256 = runtimeReceipt.ReceiptSHA256
	receipt.Stage2D1ReceiptSHA256 = egressReceipt.ReceiptSHA256
	receipt.ObserverManifestSHA256 = verifier.config.ObserverManifestSHA256
	receipt.IANAIPv4BootstrapSHA256 = verifier.config.IANAIPv4BootstrapSHA256
	receipt.IANAIPv6BootstrapSHA256 = verifier.config.IANAIPv6BootstrapSHA256
	receipt.RoutinatorInstanceID = verifier.config.RoutinatorInstanceID
	receipt.RoutinatorBuildSHA256 = verifier.config.RoutinatorBuildSHA256
	receipt.RoutinatorTALSetSHA256 = verifier.config.RoutinatorTALSetSHA256
	receipt.RoutinatorSPKISHA256 = verifier.config.RoutinatorSPKISHA256
	receipt.VerifierBuildSHA256 = verifier.config.VerifierBuildSHA256
	receipt.ObservedAt = formatTime(completedNow)
	receipt.ValidFrom = formatTime(completedNow)
	receipt.ValidUntil = formatTime(validUntil)
	for index := range receipt.Sources {
		digest, digestErr := sourceDigest(receipt.Sources[index])
		if digestErr != nil {
			return ReceiptV1{}, fail(FailureInternal, ReasonContext)
		}
		receipt.Sources[index].SourceSHA256 = digest
	}
	digest, digestErr := receiptDigest(receipt)
	if digestErr != nil {
		return ReceiptV1{}, fail(FailureInternal, ReasonContext)
	}
	receipt.ReceiptSHA256 = digest
	return receipt, nil
}

func (verifier *Verifier) validateSource(now time.Time, index int, runtimeSource finalityruntime.SourceReceiptV1, egressSource finalityegress.SourceReceiptV1, value sourceObservations) (SourceReceiptV1, time.Time, error) {
	if value.ripeErr != nil {
		return SourceReceiptV1{}, time.Time{}, fail(FailureRIPEStat, ReasonUnavailable)
	}
	if value.viewsErr != nil {
		return SourceReceiptV1{}, time.Time{}, fail(FailureRouteViews, ReasonUnavailable)
	}
	if value.rpkiErr != nil {
		return SourceReceiptV1{}, time.Time{}, fail(FailureRPKI, ReasonUnavailable)
	}
	if value.rdapErr != nil {
		return SourceReceiptV1{}, time.Time{}, fail(FailureRDAP, ReasonUnavailable)
	}
	observationValidUntil, timeErr := observationValidUntilV1(value, now)
	if timeErr != nil {
		return SourceReceiptV1{}, time.Time{}, timeErr
	}
	prefix, err := finalityadmission.ParsePublicHostPrefixV1(egressSource.ObservedPeerHostPrefix)
	if err != nil {
		return SourceReceiptV1{}, time.Time{}, fail(FailurePredecessor, ReasonInput)
	}
	if !validRoute(value.ripe, prefix, now) || !validDigest(value.ripe.EvidenceSHA256) {
		return SourceReceiptV1{}, time.Time{}, fail(FailureRIPEStat, ReasonInput)
	}
	peerDigest, viewsOK := validRouteViews(value.views, prefix, now)
	if !viewsOK {
		return SourceReceiptV1{}, time.Time{}, fail(FailureRouteViews, ReasonInput)
	}
	if value.ripe.RoutedPrefix != value.views.RoutedPrefix || value.ripe.OriginASN != value.views.OriginASN {
		return SourceReceiptV1{}, time.Time{}, fail(FailureDisagreement, ReasonMismatch)
	}
	if value.ripe.OriginASN != runtimeSource.EgressOriginASN {
		return SourceReceiptV1{}, time.Time{}, fail(FailureDisagreement, ReasonMismatch)
	}
	if !validRPKI(value.rpki, value.ripe, verifier.config, now) {
		return SourceReceiptV1{}, time.Time{}, fail(FailureRPKI, ReasonMismatch)
	}
	if !validRDAP(value.rdap, prefix, runtimeSource.EgressNetworkOwnerID, verifier.config, now) {
		return SourceReceiptV1{}, time.Time{}, fail(FailureRDAP, ReasonMismatch)
	}
	slot := "A"
	if index == 1 {
		slot = "B"
	}
	observed := latestTime(value.ripe.ObservedAt, value.views.ObservedAt, value.rpki.ObservedAt, value.rdap.ObservedAt)
	return SourceReceiptV1{SourceSlot: slot, Stage2CSourceSHA256: runtimeSource.SourceSHA256, Stage2D1SourceSHA256: egressSource.SourceSHA256, HostPrefix: prefix.String(), RoutedPrefix: value.ripe.RoutedPrefix, OriginASN: value.ripe.OriginASN, NetworkOwnerID: value.rdap.NetworkOwnerID, RIPEStatEvidenceSHA256: value.ripe.EvidenceSHA256, RouteViewsEvidenceSHA256: value.views.EvidenceSHA256, RouteViewsPeerSetSHA256: peerDigest, RoutinatorSyncEvidenceSHA256: value.rpki.SyncEvidenceSHA256, RoutinatorEvidenceSHA256: value.rpki.EvidenceSHA256, RDAPEvidenceSHA256: value.rdap.EvidenceSHA256, ObservedAt: formatTime(observed)}, observationValidUntil, nil
}
func validRoute(value RouteObservation, host netip.Prefix, now time.Time) bool {
	route, err := netip.ParsePrefix(value.RoutedPrefix)
	return err == nil && route.String() == value.RoutedPrefix && value.HostPrefix == host.String() && route.Contains(host.Addr()) && route.Bits() > 0 && value.OriginASN > 0 && fresh(value.ObservedAt, now)
}
func validRouteViews(value RouteViewsObservation, host netip.Prefix, now time.Time) (string, bool) {
	route, err := netip.ParsePrefix(value.RoutedPrefix)
	if err != nil || route.String() != value.RoutedPrefix || value.HostPrefix != host.String() || !route.Contains(host.Addr()) || route.Bits() <= 0 || value.OriginASN == 0 || !validDigest(value.EvidenceSHA256) || !fresh(value.ObservedAt, now) || len(value.Peers) < 3 {
		return "", false
	}
	collectors := map[string]struct{}{}
	previous := ""
	for _, peer := range value.Peers {
		key := peer.CollectorID + "\x00" + peer.PeerAddress
		if !controlID.MatchString(peer.CollectorID) || peer.PeerASN == 0 || !validDigest(peer.ASPathSHA256) || !fresh(peer.ObservedAt, now) || previous != "" && key <= previous {
			return "", false
		}
		address, parseErr := netip.ParseAddr(peer.PeerAddress)
		if parseErr != nil || address.String() != peer.PeerAddress {
			return "", false
		}
		collectors[peer.CollectorID] = struct{}{}
		previous = key
	}
	if len(collectors) < 2 {
		return "", false
	}
	return peerSetDigest(value.Peers), true
}
func validRPKI(value RPKIObservation, route RouteObservation, config Config, now time.Time) bool {
	return value.RoutedPrefix == route.RoutedPrefix && value.OriginASN == route.OriginASN && value.Validity == "valid" && value.InstanceID == config.RoutinatorInstanceID && value.BuildSHA256 == config.RoutinatorBuildSHA256 && value.TALSetSHA256 == config.RoutinatorTALSetSHA256 && validDigest(value.SyncEvidenceSHA256) && validDigest(value.EvidenceSHA256) && fresh(value.SynchronizedAt, now) && fresh(value.ObservedAt, now)
}
func validRDAP(value RDAPObservation, host netip.Prefix, owner string, config Config, now time.Time) bool {
	if value.HostPrefix != host.String() || value.NetworkOwnerID != owner || !controlID.MatchString(value.ServiceHost) || !controlID.MatchString(value.Handle) || !controlID.MatchString(value.NetworkOwnerID) || !validDigest(value.EvidenceSHA256) || !fresh(value.ObservedAt, now) {
		return false
	}
	if value.NetworkOwnerID != "rir:"+value.ServiceHost+":"+value.Handle {
		return false
	}
	expected := config.IANAIPv6BootstrapSHA256
	if host.Addr().Is4() {
		expected = config.IANAIPv4BootstrapSHA256
	}
	if value.BootstrapSHA256 != expected {
		return false
	}
	start, e1 := netip.ParseAddr(value.StartAddress)
	end, e2 := netip.ParseAddr(value.EndAddress)
	return e1 == nil && e2 == nil && start.String() == value.StartAddress && end.String() == value.EndAddress && start.Compare(host.Addr()) <= 0 && end.Compare(host.Addr()) >= 0
}
func sourceCollides(left, right SourceReceiptV1) bool {
	return left.HostPrefix == right.HostPrefix || left.RoutedPrefix == right.RoutedPrefix || left.OriginASN == right.OriginASN || left.NetworkOwnerID == right.NetworkOwnerID
}
func windowActiveAtV1(now, from, until time.Time) bool {
	return !now.Before(from) && until.After(now.Add(minimumReceiptValidityV1))
}
func observationValidUntilV1(value sourceObservations, now time.Time) (time.Time, error) {
	type candidate struct {
		observedAt time.Time
		class      FailureClass
	}
	candidates := []candidate{
		{value.ripe.ObservedAt, FailureRIPEStat},
		{value.views.ObservedAt, FailureRouteViews},
		{value.rpki.SynchronizedAt, FailureRPKI},
		{value.rpki.ObservedAt, FailureRPKI},
		{value.rdap.ObservedAt, FailureRDAP},
	}
	for _, peer := range value.views.Peers {
		candidates = append(candidates, candidate{peer.ObservedAt, FailureRouteViews})
	}
	var validUntil time.Time
	for _, item := range candidates {
		observedAt := item.observedAt.UTC().Truncate(time.Microsecond)
		candidateUntil := observedAt.Add(5 * time.Minute)
		if observedAt.IsZero() || observedAt.After(now) || !candidateUntil.After(now.Add(minimumReceiptValidityV1)) {
			return time.Time{}, fail(item.class, ReasonTime)
		}
		if validUntil.IsZero() || candidateUntil.Before(validUntil) {
			validUntil = candidateUntil
		}
	}
	return validUntil, nil
}
func fresh(value, now time.Time) bool {
	value = value.UTC().Truncate(time.Microsecond)
	return !value.IsZero() && !value.After(now) && value.Add(5*time.Minute).After(now.Add(minimumReceiptValidityV1))
}
func latestTime(values ...time.Time) time.Time {
	latest := values[0]
	for _, value := range values[1:] {
		if value.After(latest) {
			latest = value
		}
	}
	return latest
}
func peerSetDigest(peers []PeerObservation) string {
	copyPeers := append([]PeerObservation(nil), peers...)
	sort.Slice(copyPeers, func(i, j int) bool {
		if copyPeers[i].CollectorID != copyPeers[j].CollectorID {
			return copyPeers[i].CollectorID < copyPeers[j].CollectorID
		}
		return copyPeers[i].PeerAddress < copyPeers[j].PeerAddress
	})
	hasher := sha256.New()
	_, _ = hasher.Write([]byte("W2CPAY_FINALITY_EGRESS_ROUTEVIEWS_PEER_SET_V1"))
	_, _ = hasher.Write([]byte{0})
	for _, peer := range copyPeers {
		_, _ = hasher.Write([]byte(peer.CollectorID + "\x00" + peer.PeerAddress + "\x00" + peer.ASPathSHA256 + "\n"))
	}
	return hex.EncodeToString(hasher.Sum(nil))
}
func parseTime(value string) (time.Time, bool) {
	parsed, err := time.Parse(timestampLayout, value)
	return parsed, err == nil && formatTime(parsed) == value
}
func formatTime(value time.Time) string {
	return value.UTC().Truncate(time.Microsecond).Format(timestampLayout)
}
func validDigest(value string) bool {
	if !digestPattern.MatchString(value) {
		return false
	}
	decoded, _ := hex.DecodeString(value)
	var nonzero byte
	for _, item := range decoded {
		nonzero |= item
	}
	return nonzero != 0
}
func shaHex(raw []byte) string { digest := sha256.Sum256(raw); return hex.EncodeToString(digest[:]) }
