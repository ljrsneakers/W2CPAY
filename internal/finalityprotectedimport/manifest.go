package finalityprotectedimport

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

const AdmissionManifestSchemaV1 = "w2cpay.finality-admission-manifest.v1"
const admissionManifestDomainV1 = "W2CPAY_FINALITY_ADMISSION_MANIFEST_V1"

type AdmissionManifestV1 struct {
	Schema                         string `json:"schema"`
	VerificationPolicyVersion      uint64 `json:"verification_policy_version"`
	IndependenceBundleSHA256       string `json:"independence_bundle_sha256"`
	Stage1ReceiptSHA256            string `json:"stage1_receipt_sha256"`
	LiveBindingReceiptSHA256       string `json:"live_binding_receipt_sha256"`
	NetworkProvenanceReceiptSHA256 string `json:"network_provenance_receipt_sha256"`
	SecondRoutingReceiptSHA256     string `json:"second_routing_receipt_sha256"`
	SignedControlReceiptSHA256     string `json:"signed_control_receipt_sha256"`
	RuntimeBindingReceiptSHA256    string `json:"runtime_binding_receipt_sha256"`
	EgressReceiptSHA256            string `json:"egress_receipt_sha256"`
	EgressNetworkReceiptSHA256     string `json:"egress_network_receipt_sha256"`
	Stage1Nonce                    string `json:"stage1_nonce"`
	ValidUntil                     string `json:"valid_until"`
	ManifestSHA256                 string `json:"manifest_sha256"`
}

func BuildAdmissionManifestV1(value AdmissionManifestV1) (AdmissionManifestV1, []byte, error) {
	value.ManifestSHA256 = ""
	if !validManifest(value, false) {
		return AdmissionManifestV1{}, nil, fail(FailureBinding)
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return AdmissionManifestV1{}, nil, fail(FailureCanonical)
	}
	value.ManifestSHA256 = manifestDigest(payload)
	raw, err := json.Marshal(value)
	if err != nil {
		return AdmissionManifestV1{}, nil, fail(FailureCanonical)
	}
	return value, raw, nil
}

func ParseAdmissionManifestV1(raw []byte, now time.Time) (AdmissionManifestV1, error) {
	value, err := parseExact[AdmissionManifestV1](raw)
	if err != nil || !validManifest(value, true) {
		return AdmissionManifestV1{}, fail(FailureBinding)
	}
	copy := value
	copy.ManifestSHA256 = ""
	payload, _ := json.Marshal(copy)
	if value.ManifestSHA256 != manifestDigest(payload) {
		return AdmissionManifestV1{}, fail(FailureDigest)
	}
	until, ok := parseTime(value.ValidUntil)
	if !ok || !until.After(now.UTC().Add(minimumValidity)) {
		return AdmissionManifestV1{}, fail(FailureTime)
	}
	return value, nil
}

func parseExact[T any](raw []byte) (T, error) {
	var zero T
	if len(raw) == 0 || len(raw) > maximumArtifactBytes || scanShape(raw) != nil {
		return zero, fail(FailureCanonical)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var value T
	if decoder.Decode(&value) != nil {
		return zero, fail(FailureCanonical)
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return zero, fail(FailureCanonical)
	}
	return value, nil
}

func validManifest(v AdmissionManifestV1, self bool) bool {
	values := []string{v.IndependenceBundleSHA256, v.Stage1ReceiptSHA256, v.LiveBindingReceiptSHA256,
		v.NetworkProvenanceReceiptSHA256, v.SecondRoutingReceiptSHA256, v.SignedControlReceiptSHA256,
		v.RuntimeBindingReceiptSHA256, v.EgressReceiptSHA256, v.EgressNetworkReceiptSHA256}
	for _, value := range values {
		if !validDigest(value) {
			return false
		}
	}
	return v.Schema == AdmissionManifestSchemaV1 && v.VerificationPolicyVersion > 0 && v.Stage1Nonce != "" && (!self || validDigest(v.ManifestSHA256))
}

func manifestDigest(payload []byte) string {
	h := sha256.New()
	h.Write([]byte(admissionManifestDomainV1))
	h.Write([]byte{0})
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil))
}
