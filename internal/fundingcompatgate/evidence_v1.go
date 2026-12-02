// Package fundingcompatgate implements an intentionally unwired, deny-only
// evidence ABI for the incompatible Schema54 V3-discovery/V1-money boundary.
// It cannot authorize a production capability.
package fundingcompatgate

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
)

const (
	EvidenceABIV1     = "schema54_v2_v3_money_compatibility_evidence_v1"
	DecisionBlockV1   = "BLOCK"
	BlockCodeV1       = "DISCOVERY_V3_MATCHER_V2_INCOMPATIBLE"
	GoToolchainV1     = "go1.26.5"
	factsDomainV1     = "w2cpay:fundingcompatgate:facts:v1"
	evidenceDomainV1  = "w2cpay:fundingcompatgate:evidence:v1"
	memberCountV1     = 18
	digestCountV1     = 12
	migrationCountV1  = 54
	maxBuildFilesV1   = 100_000
	maxRuntimeFilesV1 = 1_024
)

var ErrInvalidEvidence = errors.New("funding compatibility evidence invalid")

var requiredMembersV1 = []string{
	"FUNCTION|chain.approve_revoked_activation_impact_v1(uuid,text,text,bytea,bytea)",
	"FUNCTION|chain.assert_activation_pair_for_money_path_v1(uuid,uuid,uuid,uuid)",
	"FUNCTION|chain.bind_live_activation_provenance_v1()",
	"FUNCTION|chain.bind_live_promotion_activation_v1()",
	"FUNCTION|chain.commit_tron_discovery_promotion_v1(uuid,uuid,bigint)",
	"FUNCTION|chain.create_revoked_activation_impact_assessment_v1(uuid,bigint,bigint,text,bytea,bytea)",
	"FUNCTION|chain.preview_revoked_activation_impact_v1(uuid,bigint,bigint)",
	"FUNCTION|chain.process_pending_finality_for_matcher_v1(integer)",
	"FUNCTION|fulfillment.acknowledge_v1(uuid,uuid,uuid,bigint,bigint,bigint,bytea,bytea,varchar,varchar,varchar,bigint,varchar,varchar,inet)",
	"FUNCTION|fulfillment.bind_paid_delivery_v1()",
	"FUNCTION|fulfillment.create_paid_hold_v1()",
	"FUNCTION|fulfillment.sync_invoice_manual_review_v1()",
	"FUNCTION|payments.assert_v28_invoice_funding_v1()",
	"FUNCTION|payments.classify_cumulative_candidate_internal_v1(uuid)",
	"FUNCTION|payments.invoice_has_competing_finalized_exact_transfer_v1(uuid,uuid)",
	"FUNCTION|payments.process_finalized_tron_cumulative_matches_v2(integer)",
	"FUNCTION|payments.process_finalized_tron_exact_matches_v1(integer)",
	"FUNCTION|payments.process_paid_reconciliation_v1(integer)",
}

var digestKeysV1 = []string{
	"M28_FINALITY_V1.catalog_sha256",
	"M28_MATCHER_V1.catalog_sha256",
	"M29_RECONCILER_V1.catalog_sha256",
	"M34_FULFILLMENT_V1.catalog_sha256",
	"M38_PROMOTER_V3.catalog_sha256",
	"M44_ACTIVATION_PROVENANCE_V1.catalog_sha256",
	"M45_CONTAINMENT_V1.catalog_sha256",
	"M52_STUB.catalog_sha256",
	"M53_CLASSIFIER_V2.catalog_sha256",
	"M54_TOPOLOGY.catalog_sha256",
	"MONEY_PATH.acl_sha256",
	"MONEY_PATH.behavior_sha256",
}

var expectedDigestValuesV1 = []string{
	"e090d6a8c7469990405fc9189a0a4cb3bb19cbe0342120fb3bcedd08f0fe580b",
	"52984e39aa16cbef0c2832a737c1c6ec871e4481b8b8c48c641afe051c06efd1",
	"f1755101e00ed2df5e51ae093ce6f95d6607bcbdd1cf5d174f2097a8e9a51157",
	"a4e365b41aebb27f46be643f3400dbbb72e74d16763d828de0942bd26657dc66",
	"fcc50fb9e5d1e47622cd3cf58ac80f124cf6b23b58eedae24f94441fcac715b4",
	"0537080573d271c9dec019a30792066f301e0e89888ecd1f2994de1a6c1bb3d2",
	"ef3c9fae1e7395db75e00ceb4894e3f3e72b9f7437966a0519c6fc7b20759845",
	"762c3100ae9679de77bc5db3084955f1b43db4a0bbede627dffcc9a132c4f894",
	"94dbfc97a243ba0d3fd3dc930ebd0624d5367b54c79cc57d8343c238120ae3c2",
	"c39f9a851e6a2c541efa2466d38049f126a097c0f1d25be4a89d1ebb0a532298",
	"ece57484d47405fabcb20867843c1d1bde740036c9ebc3088a56a8a9abd56b0b",
	"af50ffd111cc1fe00949a583334cd50695c8846d5cfcfd836c803f2d84b94d4c",
}

var asciiTokenV1 = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/|(), =-]*$`)

type ImageIdentityV1 struct {
	OCIIndexDigest, PlatformManifestDigest string
	OS, Architecture, Variant              string
}

type VersionsV1 struct {
	PromotedDiscoveryContract                 uint64 `json:"promoted_discovery_contract"`
	PendingFinalityDiscoveryContract          uint64 `json:"pending_finality_discovery_contract"`
	ExactMatcherDiscoveryContract             uint64 `json:"exact_matcher_discovery_contract"`
	ExactMatcherAllocationContract            uint64 `json:"exact_matcher_allocation_contract"`
	PaidReconcilerAllocationContract          uint64 `json:"paid_reconciler_allocation_contract"`
	PaidReconcilerAdditionalDiscoveryContract uint64 `json:"paid_reconciler_additional_discovery_contract"`
}

type CapabilitiesV1 struct {
	CumulativeMatcher   string `json:"cumulative_matcher"`
	M29V2               string `json:"m29_v2"`
	V3FundingWriter     string `json:"v3_funding_writer"`
	SingleWriterCutover string `json:"single_writer_cutover"`
}

type ScenariosV1 struct {
	PureV3Exact             string `json:"pure_v3_exact"`
	MixedV2ExactV3Positive  string `json:"mixed_v2_exact_v3_positive"`
	MixedV2V3Reconciliation string `json:"mixed_v2_v3_reconciliation"`
	MixedV2V3ReceivedAmount string `json:"mixed_v2_v3_received_amount"`
}

type FactsV1 struct {
	Versions     VersionsV1
	Capabilities CapabilitiesV1
	Scenarios    ScenariosV1
	Members      []string
}

// CandidateEvidenceV1 binds only a blocked candidate. It has no compatibility
// or approval field because neither decision is caller supplied in this ABI.
type CandidateEvidenceV1 struct {
	CompatibilitySQLSHA256, SQL086SHA256, MigrationsSHA256   string
	RunnerSHA256, BuildManifestSHA256, RuntimeManifestSHA256 string
	MigrationFiles, BuildFiles, RuntimeFiles                 uint64
	ServerVersionNum, SchemaVersion                          uint64
	SchemaDirty                                              bool
	PostgresImage, BuilderImage                              ImageIdentityV1
	ToolsImageID, GoToolchainVersion                         string
	Facts                                                    FactsV1
	Digests                                                  map[string]string
}

func RequiredMembersV1() []string { return append([]string(nil), requiredMembersV1...) }
func RequiredDigestKeysV1() []string {
	return append([]string(nil), digestKeysV1...)
}

func fixedVersionsV1() VersionsV1 {
	return VersionsV1{
		PromotedDiscoveryContract:                 3,
		PendingFinalityDiscoveryContract:          2,
		ExactMatcherDiscoveryContract:             2,
		ExactMatcherAllocationContract:            1,
		PaidReconcilerAllocationContract:          1,
		PaidReconcilerAdditionalDiscoveryContract: 2,
	}
}

func fixedCapabilitiesV1() CapabilitiesV1 {
	return CapabilitiesV1{
		CumulativeMatcher:   "DISABLED_SQLSTATE_55000",
		M29V2:               "ABSENT",
		V3FundingWriter:     "ABSENT",
		SingleWriterCutover: "UNPROVEN",
	}
}

func fixedScenariosV1() ScenariosV1 {
	return ScenariosV1{
		PureV3Exact:             "UNALLOCATED_INVOICE_NOT_PAID",
		MixedV2ExactV3Positive:  "V1_PAID_V3_UNALLOCATED",
		MixedV2V3Reconciliation: "NO_FINDING_NO_MANUAL_REVIEW",
		MixedV2V3ReceivedAmount: "V2_ONLY",
	}
}

func encodeLengthPrefixedV1(fields ...[]byte) []byte {
	// Every caller first enforces fixed, bounded ABI fields (18 exact members,
	// hashes and short image tokens), so this int accumulation cannot approach
	// the platform limit.
	size := 0
	for _, field := range fields {
		size += 8 + len(field)
	}
	out := make([]byte, 0, size)
	var length [8]byte
	for _, field := range fields {
		binary.BigEndian.PutUint64(length[:], uint64(len(field)))
		out = append(out, length[:]...)
		out = append(out, field...)
	}
	return out
}

func MemberIdentitySHA256V1(members []string) (string, error) {
	if len(members) != memberCountV1 || !slices.Equal(members, requiredMembersV1) {
		return "", invalidEvidence("members are not the exact Schema54 money-path identities")
	}
	fields := make([][]byte, 0, len(members))
	for _, member := range members {
		if len(member) > 4096 || !asciiTokenV1.MatchString(member) {
			return "", invalidEvidence("member grammar changed")
		}
		fields = append(fields, []byte(member))
	}
	sum := sha256.Sum256(encodeLengthPrefixedV1(fields...))
	return hex.EncodeToString(sum[:]), nil
}

func SerializeFactsV1(facts FactsV1) ([]byte, error) {
	if facts.Versions != fixedVersionsV1() || facts.Capabilities != fixedCapabilitiesV1() || facts.Scenarios != fixedScenariosV1() {
		return nil, invalidEvidence("Schema54 blocked semantic vector changed")
	}
	if _, err := MemberIdentitySHA256V1(facts.Members); err != nil {
		return nil, err
	}
	fields := [][]byte{
		[]byte(factsDomainV1), []byte(EvidenceABIV1), []byte(DecisionBlockV1), []byte(BlockCodeV1),
		decimal(facts.Versions.PromotedDiscoveryContract),
		decimal(facts.Versions.PendingFinalityDiscoveryContract),
		decimal(facts.Versions.ExactMatcherDiscoveryContract),
		decimal(facts.Versions.ExactMatcherAllocationContract),
		decimal(facts.Versions.PaidReconcilerAllocationContract),
		decimal(facts.Versions.PaidReconcilerAdditionalDiscoveryContract),
		[]byte(facts.Capabilities.CumulativeMatcher),
		[]byte(facts.Capabilities.M29V2),
		[]byte(facts.Capabilities.V3FundingWriter),
		[]byte(facts.Capabilities.SingleWriterCutover),
		[]byte(facts.Scenarios.PureV3Exact),
		[]byte(facts.Scenarios.MixedV2ExactV3Positive),
		[]byte(facts.Scenarios.MixedV2V3Reconciliation),
		[]byte(facts.Scenarios.MixedV2V3ReceivedAmount),
		decimal(uint64(len(facts.Members))),
	}
	for _, member := range facts.Members {
		fields = append(fields, []byte(member))
	}
	return encodeLengthPrefixedV1(fields...), nil
}

func FactsSHA256V1(facts FactsV1) (string, error) {
	encoded, err := SerializeFactsV1(facts)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

func SerializeCandidateEvidenceV1(e CandidateEvidenceV1) ([]byte, error) {
	for _, digest := range []string{
		e.CompatibilitySQLSHA256, e.SQL086SHA256, e.MigrationsSHA256,
		e.RunnerSHA256, e.BuildManifestSHA256, e.RuntimeManifestSHA256,
	} {
		if !lowerHex64(digest) {
			return nil, invalidEvidence("input SHA-256 is not canonical")
		}
	}
	if e.MigrationFiles != migrationCountV1 || e.BuildFiles == 0 || e.BuildFiles > maxBuildFilesV1 || e.RuntimeFiles == 0 || e.RuntimeFiles > maxRuntimeFilesV1 {
		return nil, invalidEvidence("manifest cardinality changed")
	}
	if e.ServerVersionNum != 160014 || e.SchemaVersion != 54 || e.SchemaDirty {
		return nil, invalidEvidence("Schema54 PostgreSQL boundary changed")
	}
	if !validImageIdentity(e.PostgresImage) || !validImageIdentity(e.BuilderImage) || !imageDigest(e.ToolsImageID) || e.GoToolchainVersion != GoToolchainV1 {
		return nil, invalidEvidence("immutable image or toolchain identity changed")
	}
	factsBytes, err := SerializeFactsV1(e.Facts)
	if err != nil {
		return nil, err
	}
	if len(e.Digests) != digestCountV1 {
		return nil, invalidEvidence("digest cardinality changed")
	}
	fields := [][]byte{
		[]byte(evidenceDomainV1), []byte(EvidenceABIV1), []byte(DecisionBlockV1), []byte(BlockCodeV1),
		[]byte(e.CompatibilitySQLSHA256), []byte(e.SQL086SHA256), []byte(e.MigrationsSHA256),
		[]byte(e.RunnerSHA256), []byte(e.BuildManifestSHA256), []byte(e.RuntimeManifestSHA256),
		decimal(e.MigrationFiles), decimal(e.BuildFiles), decimal(e.RuntimeFiles),
		decimal(e.ServerVersionNum), decimal(e.SchemaVersion), []byte("false"),
		[]byte(e.PostgresImage.OCIIndexDigest), []byte(e.PostgresImage.PlatformManifestDigest),
		[]byte(e.PostgresImage.OS), []byte(e.PostgresImage.Architecture), []byte(e.PostgresImage.Variant),
		[]byte(e.BuilderImage.OCIIndexDigest), []byte(e.BuilderImage.PlatformManifestDigest),
		[]byte(e.BuilderImage.OS), []byte(e.BuilderImage.Architecture), []byte(e.BuilderImage.Variant),
		[]byte(e.ToolsImageID), []byte(e.GoToolchainVersion), factsBytes,
	}
	for index, key := range digestKeysV1 {
		value, ok := e.Digests[key]
		if !ok || !lowerHex64(value) || value != expectedDigestValuesV1[index] {
			return nil, invalidEvidence("missing, invalid or drifted exact digest")
		}
		fields = append(fields, []byte(key), []byte(value))
	}
	return encodeLengthPrefixedV1(fields...), nil
}

func CandidateEvidenceSHA256V1(e CandidateEvidenceV1) (string, error) {
	encoded, err := SerializeCandidateEvidenceV1(e)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

func validImageIdentity(image ImageIdentityV1) bool {
	return imageDigest(image.OCIIndexDigest) && imageDigest(image.PlatformManifestDigest) &&
		image.OCIIndexDigest != image.PlatformManifestDigest && image.OS == "linux" &&
		image.Architecture == "amd64" && image.Variant == ""
}

func lowerHex64(value string) bool {
	if len(value) != 64 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && hex.EncodeToString(decoded) == value
}

func imageDigest(value string) bool {
	return len(value) == 71 && value[:7] == "sha256:" && lowerHex64(value[7:])
}

func decimal(value uint64) []byte { return []byte(strconv.FormatUint(value, 10)) }

func invalidEvidence(reason string) error {
	return fmt.Errorf("%w: %s", ErrInvalidEvidence, reason)
}
