package finalitylive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
)

const operationTimeout = 4 * time.Second

// Verifier is an isolated live DNS/TLS candidate. It has no production
// admission, database, payment, queue, deployment or secret-write capability.
type Verifier struct {
	stage1    Stage1Verifier
	resolvers [2]DNSResolver
	tlsProber TLSProber
	buildSHA  string
}

// NewVerifier constructs the fixed-policy Stage 2a candidate with the two
// compiled DoT resolver operators and direct-IP TLS probing.
func NewVerifier(stage1 *finalityadmission.Verifier, config Config) (*Verifier, error) {
	if stage1 == nil {
		return nil, fail(FailureUnavailable, ReasonContextInvalid)
	}
	return newVerifier(
		stage1,
		newDoTResolver(cloudflareProfileV1),
		newDoTResolver(googleProfileV1),
		newDirectTLSProber(),
		config,
	)
}

func newVerifier(
	stage1 Stage1Verifier,
	resolverCloudflare DNSResolver,
	resolverGoogle DNSResolver,
	tlsProber TLSProber,
	config Config,
) (*Verifier, error) {
	if stage1 == nil || resolverCloudflare == nil || resolverGoogle == nil ||
		tlsProber == nil || !validDigest(config.VerifierBuildSHA256) ||
		resolverCloudflare.OperatorID() != ResolverCloudflareV1 ||
		resolverGoogle.OperatorID() != ResolverGoogleV1 {
		return nil, fail(FailureUnavailable, ReasonContextInvalid)
	}
	return &Verifier{
		stage1: stage1,
		resolvers: [2]DNSResolver{
			resolverCloudflare,
			resolverGoogle,
		},
		tlsProber: tlsProber,
		buildSHA:  config.VerifierBuildSHA256,
	}, nil
}

func (verifier *Verifier) Verify(
	ctx context.Context,
	now time.Time,
	canonicalBundleJSON []byte,
	canonicalSignatureAJSON []byte,
	canonicalSignatureBJSON []byte,
) (receipt ReceiptV1, err error) {
	defer func() {
		if recover() != nil {
			receipt = ReceiptV1{}
			err = fail(FailureUnavailable, ReasonDependencyPanic)
		}
	}()
	if verifier == nil || verifier.stage1 == nil || verifier.tlsProber == nil ||
		ctx == nil || now.IsZero() {
		return ReceiptV1{}, fail(FailureUnavailable, ReasonContextInvalid)
	}
	if err := ctx.Err(); err != nil {
		return ReceiptV1{}, fail(FailureUnavailable, ReasonContextInvalid)
	}
	now = now.UTC().Truncate(time.Microsecond)
	stage1Receipt, stage1Err := verifier.stage1.Verify(
		ctx,
		now,
		canonicalBundleJSON,
		canonicalSignatureAJSON,
		canonicalSignatureBJSON,
	)
	if stage1Err != nil {
		return ReceiptV1{}, fail(FailureStage1, ReasonStage1Invalid)
	}
	bundle, parseErr := finalityadmission.ParseCanonicalBundleV1(canonicalBundleJSON)
	if parseErr != nil {
		return ReceiptV1{}, fail(FailureStage1, ReasonStage1Invalid)
	}
	bundleDigest := sha256.Sum256(canonicalBundleJSON)
	bundleSHA := hex.EncodeToString(bundleDigest[:])
	if !constantEqual(bundleSHA, stage1Receipt.BundleSHA256) ||
		!validDigest(stage1Receipt.ReceiptSHA256) ||
		!validDigest(stage1Receipt.SourceSetSHA256) ||
		stage1Receipt.Nonce != bundle.Nonce {
		return ReceiptV1{}, fail(FailureStage1, ReasonStage1Invalid)
	}

	var sources [2]SourceReceiptV1
	for index := range bundle.Sources {
		source, sourceErr := verifier.verifySource(
			ctx,
			now,
			bundle.Sources[index],
		)
		if sourceErr != nil {
			return ReceiptV1{}, sourceErr
		}
		sources[index] = source
	}
	if sourcesOverlap(sources[0], sources[1]) {
		return ReceiptV1{}, fail(FailureCollision, ReasonControlOverlap)
	}
	validFrom := now
	validUntil := now.Add(receiptLifetime)
	receipt = ReceiptV1{
		Schema:                    ReceiptSchemaV1,
		VerificationPolicyVersion: PolicyVersionV1,
		Stage1BundleSHA256:        bundleSHA,
		Stage1ReceiptSHA256:       stage1Receipt.ReceiptSHA256,
		Stage1SourceSetSHA256:     stage1Receipt.SourceSetSHA256,
		Stage1Nonce:               stage1Receipt.Nonce,
		ResolverOperators: [2]string{
			ResolverCloudflareV1,
			ResolverGoogleV1,
		},
		Sources:             sources,
		VerifierBuildSHA256: verifier.buildSHA,
		ObservedAt:          formatTime(now),
		ValidFrom:           formatTime(validFrom),
		ValidUntil:          formatTime(validUntil),
	}
	receiptSHA, digestErr := receiptDigestV1(receipt)
	if digestErr != nil {
		return ReceiptV1{}, fail(FailureUnavailable, ReasonContextInvalid)
	}
	receipt.ReceiptSHA256 = receiptSHA
	if validateErr := validateReceiptV1(receipt); validateErr != nil {
		return ReceiptV1{}, validateErr
	}
	return receipt, nil
}

func (verifier *Verifier) verifySource(
	ctx context.Context,
	now time.Time,
	signed finalityadmission.SourceV1,
) (SourceReceiptV1, error) {
	if !signedResolverOperatorsV1(signed) {
		return SourceReceiptV1{}, fail(FailureDNSMismatch, ReasonDNSMismatch)
	}
	var observations [2]DNSObservation
	for index, resolver := range verifier.resolvers {
		operationContext, cancel := context.WithTimeout(ctx, operationTimeout)
		observation, resolveErr := resolver.Resolve(
			operationContext,
			signed.DNS.Hostname,
		)
		cancel()
		if resolveErr != nil ||
			validateDNSObservation(observation, resolver.OperatorID(), now) != nil {
			return SourceReceiptV1{}, fail(FailureDNSInvalid, ReasonDNSInvalid)
		}
		observations[index] = observation
	}
	if !equalStrings(observations[0].CNAMEChain, observations[1].CNAMEChain) ||
		!equalStrings(observations[0].PublicPrefixes, observations[1].PublicPrefixes) ||
		!equalStrings(observations[0].CNAMEChain, signed.DNS.CNAMEChain) ||
		!equalStrings(observations[0].PublicPrefixes, signed.Network.PublicIPPrefixes) {
		return SourceReceiptV1{}, fail(FailureDNSMismatch, ReasonDNSMismatch)
	}

	probes := make([]TLSProbeReceiptV1, 0, len(observations[0].PublicPrefixes))
	for _, prefix := range observations[0].PublicPrefixes {
		operationContext, cancel := context.WithTimeout(ctx, operationTimeout)
		observation, probeErr := verifier.tlsProber.Probe(
			operationContext,
			signed.DNS.Hostname,
			prefix,
		)
		cancel()
		if probeErr != nil {
			return SourceReceiptV1{}, fail(FailureTLSInvalid, ReasonTLSInvalid)
		}
		probe := projectTLSObservation(observation)
		if probe.IPPrefix != prefix || validateTLSProbe(probe, now) != nil {
			return SourceReceiptV1{}, fail(FailureTLSInvalid, ReasonTLSInvalid)
		}
		probes = append(probes, probe)
	}
	sort.Slice(probes, func(left, right int) bool {
		return probes[left].IPPrefix < probes[right].IPPrefix
	})
	source := SourceReceiptV1{
		Slot:           signed.Slot,
		EndpointID:     signed.EndpointID,
		EndpointOrigin: signed.EndpointOrigin,
		Hostname:       signed.DNS.Hostname,
		CNAMEChain:     append([]string(nil), observations[0].CNAMEChain...),
		PublicPrefixes: append([]string(nil), observations[0].PublicPrefixes...),
		Resolvers: [2]ResolverReceiptV1{
			projectResolverObservation(observations[0]),
			projectResolverObservation(observations[1]),
		},
		TLSProbes: probes,
	}
	sourceSHA, digestErr := sourceDigestV1(source)
	if digestErr != nil {
		return SourceReceiptV1{}, fail(FailureUnavailable, ReasonContextInvalid)
	}
	source.SourceSHA256 = sourceSHA
	return source, nil
}

func validateDNSObservation(
	observation DNSObservation,
	operatorID string,
	now time.Time,
) error {
	if observation.OperatorID != operatorID ||
		(operatorID != ResolverCloudflareV1 && operatorID != ResolverGoogleV1) ||
		!finalityadmission.ValidDNSNameV1(observation.Hostname) ||
		len(observation.CNAMEChain) < 1 || len(observation.CNAMEChain) > 8 ||
		observation.CNAMEChain[0] != observation.Hostname ||
		len(observation.PublicPrefixes) < 1 ||
		len(observation.PublicPrefixes) > 32 ||
		!sort.StringsAreSorted(observation.PublicPrefixes) ||
		!validDigest(observation.EvidenceSHA256) ||
		observation.ObservedAt.IsZero() ||
		observation.ObservedAt.After(now.Add(maximumClockSkew)) ||
		observation.ObservedAt.Before(now.Add(-maximumLiveAge)) {
		return fail(FailureDNSInvalid, ReasonDNSInvalid)
	}
	seenNames := make(map[string]struct{}, len(observation.CNAMEChain))
	for _, name := range observation.CNAMEChain {
		if !finalityadmission.ValidDNSNameV1(name) {
			return fail(FailureDNSInvalid, ReasonDNSInvalid)
		}
		if _, exists := seenNames[name]; exists {
			return fail(FailureDNSInvalid, ReasonDNSInvalid)
		}
		seenNames[name] = struct{}{}
	}
	for index, prefix := range observation.PublicPrefixes {
		if index > 0 && observation.PublicPrefixes[index-1] >= prefix {
			return fail(FailureDNSInvalid, ReasonDNSInvalid)
		}
		if _, err := finalityadmission.ParsePublicHostPrefixV1(prefix); err != nil {
			return fail(FailureDNSInvalid, ReasonDNSInvalid)
		}
	}
	return nil
}

func signedResolverOperatorsV1(source finalityadmission.SourceV1) bool {
	operators := make(map[string]struct{}, 2)
	for _, observation := range source.DNS.ResolverObservations {
		operators[observation.ResolverOperatorID] = struct{}{}
	}
	_, cloudflare := operators[ResolverCloudflareV1]
	_, google := operators[ResolverGoogleV1]
	return len(operators) == 2 && cloudflare && google
}

func projectResolverObservation(observation DNSObservation) ResolverReceiptV1 {
	return ResolverReceiptV1{
		OperatorID:     observation.OperatorID,
		EvidenceSHA256: observation.EvidenceSHA256,
		ObservedAt:     formatTime(observation.ObservedAt),
	}
}

func projectTLSObservation(observation TLSObservation) TLSProbeReceiptV1 {
	return TLSProbeReceiptV1{
		IPPrefix:              observation.IPPrefix,
		RemoteIPPrefix:        observation.RemoteIPPrefix,
		TLSVersion:            observation.TLSVersion,
		NegotiatedProtocol:    observation.NegotiatedProtocol,
		LeafCertificateSHA256: observation.LeafCertificateSHA256,
		LeafSPKISHA256:        observation.LeafSPKISHA256,
		IssuerSHA256:          observation.IssuerSHA256,
		NotBefore:             formatTime(observation.NotBefore),
		NotAfter:              formatTime(observation.NotAfter),
		ObservedAt:            formatTime(observation.ObservedAt),
	}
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
