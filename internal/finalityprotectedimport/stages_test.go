package finalityprotectedimport

import (
	"errors"
	"testing"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitycontrol"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityegress"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityegressnetwork"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitylive"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitynetwork"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityruntime"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitysecondobserver"
)

type projectedStageParser struct {
	b    finalityadmission.BundleV1
	s    finalityadmission.ReceiptV1
	l    finalitylive.ReceiptV1
	n    finalitynetwork.ReceiptV1
	r    finalitysecondobserver.ReceiptV1
	c    finalitycontrol.ReceiptV1
	rt   finalityruntime.ReceiptV1
	e    finalityegress.ReceiptV1
	en   finalityegressnetwork.ReceiptV1
	fail string
}

func (p projectedStageParser) bundle([]byte) (finalityadmission.BundleV1, error) {
	if p.fail == "bundle" {
		return finalityadmission.BundleV1{}, errors.New("fail")
	}
	return p.b, nil
}
func (p projectedStageParser) stage1([]byte) (finalityadmission.ReceiptV1, error) {
	if p.fail == "stage1" {
		return finalityadmission.ReceiptV1{}, errors.New("fail")
	}
	return p.s, nil
}
func (p projectedStageParser) live([]byte) (finalitylive.ReceiptV1, error) {
	if p.fail == "live" {
		return finalitylive.ReceiptV1{}, errors.New("fail")
	}
	return p.l, nil
}
func (p projectedStageParser) network([]byte) (finalitynetwork.ReceiptV1, error) {
	if p.fail == "network" {
		return finalitynetwork.ReceiptV1{}, errors.New("fail")
	}
	return p.n, nil
}
func (p projectedStageParser) second([]byte) (finalitysecondobserver.ReceiptV1, error) {
	if p.fail == "second" {
		return finalitysecondobserver.ReceiptV1{}, errors.New("fail")
	}
	return p.r, nil
}
func (p projectedStageParser) control([]byte) (finalitycontrol.ReceiptV1, error) {
	if p.fail == "control" {
		return finalitycontrol.ReceiptV1{}, errors.New("fail")
	}
	return p.c, nil
}
func (p projectedStageParser) runtime([]byte) (finalityruntime.ReceiptV1, error) {
	if p.fail == "runtime" {
		return finalityruntime.ReceiptV1{}, errors.New("fail")
	}
	return p.rt, nil
}
func (p projectedStageParser) egress([]byte) (finalityegress.ReceiptV1, error) {
	if p.fail == "egress" {
		return finalityegress.ReceiptV1{}, errors.New("fail")
	}
	return p.e, nil
}
func (p projectedStageParser) egressNetwork([]byte) (finalityegressnetwork.ReceiptV1, error) {
	if p.fail == "egress-network" {
		return finalityegressnetwork.ReceiptV1{}, errors.New("fail")
	}
	return p.en, nil
}

func TestStageLinkProjectionSuccess(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	value := fixture(now)
	parser := stageProjection(value, now)
	got, err := verifyAdmissionStagesV1(value, now, parser)
	if err != nil {
		t.Fatal(err)
	}
	if got.Nonce != parser.b.Nonce || got.EgressNetworkReceipt != parser.en.ReceiptSHA256 || !got.ValidUntil.Equal(now.Add(time.Minute)) {
		t.Fatal("projection mismatch")
	}
}

func TestStageLinkProjectionRejectsEveryEdge(t *testing.T) {
	now := time.Date(2026, 8, 9, 4, 0, 0, 0, time.UTC)
	value := fixture(now)
	tests := map[string]func(*projectedStageParser){
		"bundle parser": func(p *projectedStageParser) { p.fail = "bundle" }, "stage1 parser": func(p *projectedStageParser) { p.fail = "stage1" },
		"live parser": func(p *projectedStageParser) { p.fail = "live" }, "network parser": func(p *projectedStageParser) { p.fail = "network" },
		"second parser": func(p *projectedStageParser) { p.fail = "second" }, "control parser": func(p *projectedStageParser) { p.fail = "control" },
		"runtime parser": func(p *projectedStageParser) { p.fail = "runtime" }, "egress parser": func(p *projectedStageParser) { p.fail = "egress" },
		"egress network parser": func(p *projectedStageParser) { p.fail = "egress-network" },
		"stage1 bundle":         func(p *projectedStageParser) { p.s.BundleSHA256 = digest([]byte("wrong")) },
		"stage1 nonce":          func(p *projectedStageParser) { p.s.Nonce = "wrong" },
		"live receipt":          func(p *projectedStageParser) { p.l.Stage1ReceiptSHA256 = digest([]byte("wrong")) },
		"live source set":       func(p *projectedStageParser) { p.l.Stage1SourceSetSHA256 = digest([]byte("wrong")) },
		"network live":          func(p *projectedStageParser) { p.n.Stage2AReceiptSHA256 = digest([]byte("wrong")) },
		"network live prefixes": func(p *projectedStageParser) {
			p.n.Sources[0].Prefixes[0].IPPrefix = "8.8.4.4/32"
		},
		"second network":          func(p *projectedStageParser) { p.r.Stage2B1ReceiptSHA256 = digest([]byte("wrong")) },
		"control network":         func(p *projectedStageParser) { p.c.Stage2B1ReceiptSHA256 = digest([]byte("wrong")) },
		"runtime network":         func(p *projectedStageParser) { p.rt.Stage2B1ReceiptSHA256 = digest([]byte("wrong")) },
		"runtime second":          func(p *projectedStageParser) { p.rt.Stage2B1BReceiptSHA256 = digest([]byte("wrong")) },
		"runtime control":         func(p *projectedStageParser) { p.rt.Stage2B2AReceiptSHA256 = digest([]byte("wrong")) },
		"egress runtime":          func(p *projectedStageParser) { p.e.Stage2CReceiptSHA256 = digest([]byte("wrong")) },
		"egress trust":            func(p *projectedStageParser) { p.e.Stage2CTrustStoreSHA256 = digest([]byte("wrong")) },
		"egress build":            func(p *projectedStageParser) { p.e.Stage2CVerifierBuildSHA256 = digest([]byte("wrong")) },
		"egress network runtime":  func(p *projectedStageParser) { p.en.Stage2CReceiptSHA256 = digest([]byte("wrong")) },
		"egress network egress":   func(p *projectedStageParser) { p.en.Stage2D1ReceiptSHA256 = digest([]byte("wrong")) },
		"endpoint continuity":     func(p *projectedStageParser) { p.r.Sources[0].EndpointID = "wrong" },
		"control slot continuity": func(p *projectedStageParser) { p.c.Sources[0].Slot = "B" },
		"control claims continuity": func(p *projectedStageParser) {
			p.c.Sources[0].Evidence[0].LegalClaims.EntityID = "wrong"
		},
		"runtime nonce continuity": func(p *projectedStageParser) {
			p.rt.Sources[0].ChallengeNonce = "wrong"
		},
		"runtime collector continuity": func(p *projectedStageParser) {
			p.rt.Sources[0].CollectorHostID = "wrong"
		},
		"runtime release continuity": func(p *projectedStageParser) {
			p.rt.Sources[0].ReleaseImageSHA256 = digest([]byte("wrong"))
		},
		"runtime egress identity continuity": func(p *projectedStageParser) {
			p.rt.Sources[0].OutboundEgressID = "wrong"
		},
		"runtime egress source": func(p *projectedStageParser) { p.e.Sources[0].Stage2CSourceSHA256 = digest([]byte("wrong")) },
		"egress network runtime source": func(p *projectedStageParser) {
			p.en.Sources[0].Stage2CSourceSHA256 = digest([]byte("wrong"))
		},
		"egress network egress source": func(p *projectedStageParser) {
			p.en.Sources[0].Stage2D1SourceSHA256 = digest([]byte("wrong"))
		},
		"egress host continuity": func(p *projectedStageParser) { p.en.Sources[0].HostPrefix = "8.8.4.4/32" },
		"egress ASN continuity":  func(p *projectedStageParser) { p.en.Sources[0].OriginASN++ },
		"egress owner continuity": func(p *projectedStageParser) {
			p.en.Sources[0].NetworkOwnerID = "wrong-owner"
		},
		"policy":                  func(p *projectedStageParser) { p.en.VerificationPolicyVersion = 2 },
		"expired top level":       func(p *projectedStageParser) { p.en.ValidUntil = stamp(now.Add(minimumValidity)) },
		"expired bundle":          func(p *projectedStageParser) { p.b.ExpiresAt = stamp(now.Add(minimumValidity)) },
		"expired activation":      func(p *projectedStageParser) { p.b.Activation.ValidUntil = stamp(now.Add(minimumValidity)) },
		"expired source evidence": func(p *projectedStageParser) { p.b.Sources[0].EvidenceExpiresAt = stamp(now.Add(minimumValidity)) },
		"expired TLS certificate": func(p *projectedStageParser) { p.l.Sources[0].TLSProbes[0].NotAfter = stamp(now.Add(minimumValidity)) },
		"expired control evidence": func(p *projectedStageParser) {
			p.c.Sources[0].Evidence[0].ValidUntil = stamp(now.Add(minimumValidity))
		},
		"expired runtime evidence": func(p *projectedStageParser) { p.rt.Sources[0].ValidUntil = stamp(now.Add(minimumValidity)) },
		"expired egress evidence": func(p *projectedStageParser) {
			p.e.Sources[0].Observations[0].ValidUntil = stamp(now.Add(minimumValidity))
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			p := stageProjection(value, now)
			mutate(&p)
			if _, err := verifyAdmissionStagesV1(value, now, p); err == nil {
				t.Fatal("invalid edge accepted")
			}
		})
	}
}

func stageProjection(value PackageV1, now time.Time) projectedStageParser {
	nonce := "stage-nonce"
	until := stamp(now.Add(time.Minute))
	bundle := value.IndependenceBundleSHA256
	s1 := digest([]byte("stage1-domain"))
	live := digest([]byte("live-domain"))
	network := digest([]byte("network-domain"))
	second := digest([]byte("second-domain"))
	control := digest([]byte("control-domain"))
	runtime := digest([]byte("runtime-domain"))
	egress := digest([]byte("egress-domain"))
	source := digest([]byte("source-set"))
	trust := digest([]byte("runtime-trust"))
	build := digest([]byte("runtime-build"))
	p := projectedStageParser{
		b: finalityadmission.BundleV1{VerificationPolicyVersion: 1, Nonce: nonce, ExpiresAt: until,
			Activation: finalityadmission.ActivationV1{ValidUntil: until}},
		s:  finalityadmission.ReceiptV1{VerificationPolicyVersion: 1, BundleSHA256: bundle, Nonce: nonce, SourceSetSHA256: source, ReceiptSHA256: s1, ValidUntil: until},
		l:  finalitylive.ReceiptV1{VerificationPolicyVersion: 1, Stage1BundleSHA256: bundle, Stage1ReceiptSHA256: s1, Stage1SourceSetSHA256: source, Stage1Nonce: nonce, ReceiptSHA256: live, ValidUntil: until},
		n:  finalitynetwork.ReceiptV1{VerificationPolicyVersion: 1, Stage1BundleSHA256: bundle, Stage2AReceiptSHA256: live, Stage1Nonce: nonce, ReceiptSHA256: network, ValidUntil: until},
		r:  finalitysecondobserver.ReceiptV1{VerificationPolicyVersion: 1, Stage1BundleSHA256: bundle, Stage2B1ReceiptSHA256: network, Stage1Nonce: nonce, ReceiptSHA256: second, ValidUntil: until},
		c:  finalitycontrol.ReceiptV1{VerificationPolicyVersion: 1, Stage1BundleSHA256: bundle, Stage2B1ReceiptSHA256: network, Stage1Nonce: nonce, ReceiptSHA256: control, ValidUntil: until},
		rt: finalityruntime.ReceiptV1{VerificationPolicyVersion: 1, Stage1BundleSHA256: bundle, Stage2B1ReceiptSHA256: network, Stage2B1BReceiptSHA256: second, Stage2B2AReceiptSHA256: control, Stage1Nonce: nonce, TrustStoreSHA256: trust, VerifierBuildSHA256: build, ReceiptSHA256: runtime, ValidUntil: until},
		e:  finalityegress.ReceiptV1{VerificationPolicyVersion: 1, Stage2CReceiptSHA256: runtime, Stage2CTrustStoreSHA256: trust, Stage2CVerifierBuildSHA256: build, ReceiptSHA256: egress, ValidUntil: until},
		en: finalityegressnetwork.ReceiptV1{VerificationPolicyVersion: 1, Stage2CReceiptSHA256: runtime, Stage2D1ReceiptSHA256: egress, ReceiptSHA256: digest([]byte("egress-network-domain")), ValidUntil: until},
	}
	prefixes := []string{"8.8.8.8/32", "1.1.1.1/32"}
	for index, slot := range []string{"A", "B"} {
		endpoint := "endpoint-" + slot
		hostname := "node-" + slot + ".example.com"
		prefix := prefixes[index]
		p.b.Sources[index].Slot = slot
		p.b.Sources[index].EndpointID = endpoint
		p.b.Sources[index].EvidenceExpiresAt = until
		p.l.Sources[index].Slot = slot
		p.l.Sources[index].EndpointID = endpoint
		p.l.Sources[index].Hostname = hostname
		p.l.Sources[index].PublicPrefixes = []string{prefix}
		p.l.Sources[index].TLSProbes = []finalitylive.TLSProbeReceiptV1{{NotAfter: until}}
		p.n.Sources[index].Slot = slot
		p.n.Sources[index].EndpointID = endpoint
		p.n.Sources[index].Hostname = hostname
		p.n.Sources[index].Prefixes = []finalitynetwork.PrefixReceiptV1{{IPPrefix: prefix}}
		p.r.Sources[index].Slot = slot
		p.r.Sources[index].EndpointID = endpoint
		p.c.Sources[index].Slot = slot
		legal := finalityadmission.LegalEntityV1{EntityID: "entity-" + slot, Jurisdiction: "jurisdiction-" + slot, ControllingEntityID: "legal-controller-" + slot, EvidenceIssuerID: "legal-issuer-" + slot}
		cloud := finalityadmission.CloudControlV1{ProviderName: "cloud-" + slot, AccountOrTenantControlID: "tenant-" + slot, ControllingAdminID: "cloud-admin-" + slot}
		subscription := finalityadmission.SubscriptionControlV1{APISubscriptionID: "subscription-" + slot, CredentialAdministratorID: "credential-admin-" + slot, BillingControlID: "billing-" + slot}
		backend := finalityadmission.BackendV1{ImplementationID: "implementation-" + slot, DeploymentID: "deployment-" + slot, ClusterOrControlPlaneID: "cluster-" + slot}
		p.b.Sources[index].LegalEntity = legal
		p.b.Sources[index].CloudControl = cloud
		p.b.Sources[index].SubscriptionControl = subscription
		p.b.Sources[index].Backend = backend
		p.c.Sources[index].Evidence[0].LegalClaims = &finalitycontrol.LegalClaimsV1{EntityID: legal.EntityID, Jurisdiction: legal.Jurisdiction, ControllingEntityID: legal.ControllingEntityID, EvidenceIssuerID: legal.EvidenceIssuerID}
		p.c.Sources[index].Evidence[1].CloudClaims = &finalitycontrol.CloudClaimsV1{ProviderName: cloud.ProviderName, AccountOrTenantControlID: cloud.AccountOrTenantControlID, ControllingAdminID: cloud.ControllingAdminID}
		p.c.Sources[index].Evidence[2].SubscriptionClaims = &finalitycontrol.SubscriptionClaimsV1{APISubscriptionID: subscription.APISubscriptionID, CredentialAdministratorID: subscription.CredentialAdministratorID, BillingControlID: subscription.BillingControlID}
		p.c.Sources[index].Evidence[3].BackendClaims = &finalitycontrol.BackendClaimsV1{ImplementationID: backend.ImplementationID, DeploymentID: backend.DeploymentID, ClusterOrControlPlaneID: backend.ClusterOrControlPlaneID}
		for evidenceIndex := range p.c.Sources[index].Evidence {
			p.c.Sources[index].Evidence[evidenceIndex].ValidUntil = until
		}
		collectorHost := "collector-host-" + slot
		deploymentController := "deployment-controller-" + slot
		releaseDeployment := "release-deployment-" + slot
		releaseImage := digest([]byte("release-image-" + slot))
		infrastructureControl := "infrastructure-control-" + slot
		outboundEgress := "outbound-egress-" + slot
		p.b.Sources[index].CollectorControl.CollectorHostID = collectorHost
		p.b.Sources[index].CollectorControl.DeploymentControllerID = deploymentController
		p.b.Sources[index].CollectorControl.ReleaseDeploymentID = releaseDeployment
		p.b.Sources[index].CollectorControl.ReleaseImageSHA256 = releaseImage
		p.b.Sources[index].CollectorControl.InfrastructureControlID = infrastructureControl
		p.b.Sources[index].Network.OutboundEgressID = outboundEgress
		sourceNonce := "source-nonce-" + slot
		p.b.Sources[index].EvidenceNonce = sourceNonce
		runtimeSource := digest([]byte("runtime-source-" + slot))
		egressSource := digest([]byte("egress-source-" + slot))
		p.rt.Sources[index].SourceSlot = slot
		p.rt.Sources[index].ChallengeNonce = sourceNonce
		p.rt.Sources[index].CollectorHostID = collectorHost
		p.rt.Sources[index].DeploymentControllerID = deploymentController
		p.rt.Sources[index].ReleaseDeploymentID = releaseDeployment
		p.rt.Sources[index].ReleaseImageSHA256 = releaseImage
		p.rt.Sources[index].InfrastructureControlID = infrastructureControl
		p.rt.Sources[index].OutboundEgressID = outboundEgress
		p.rt.Sources[index].SourceSHA256 = runtimeSource
		p.rt.Sources[index].ObservedEgressHostPrefix = prefix
		p.rt.Sources[index].EgressOriginASN = []uint32{15169, 13335}[index]
		p.rt.Sources[index].EgressNetworkOwnerID = "network-owner-" + slot
		p.rt.Sources[index].ValidUntil = until
		p.e.Sources[index].SourceSlot = slot
		p.e.Sources[index].Stage2CSourceSHA256 = runtimeSource
		p.e.Sources[index].SourceSHA256 = egressSource
		p.e.Sources[index].ObservedPeerHostPrefix = prefix
		for observationIndex := range p.e.Sources[index].Observations {
			p.e.Sources[index].Observations[observationIndex].ValidUntil = until
		}
		p.en.Sources[index].SourceSlot = slot
		p.en.Sources[index].Stage2CSourceSHA256 = runtimeSource
		p.en.Sources[index].Stage2D1SourceSHA256 = egressSource
		p.en.Sources[index].HostPrefix = prefix
		p.en.Sources[index].OriginASN = p.rt.Sources[index].EgressOriginASN
		p.en.Sources[index].NetworkOwnerID = p.rt.Sources[index].EgressNetworkOwnerID
	}
	return p
}
