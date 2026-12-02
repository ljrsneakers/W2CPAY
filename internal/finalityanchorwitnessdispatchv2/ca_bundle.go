package finalityanchorwitnessdispatchv2

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"sort"
)

var strictBase64URLV2 = base64.RawURLEncoding.Strict()

type serverCABundleDocumentV2 struct {
	Schema                string   `json:"schema"`
	CertificatesDERBase64 []string `json:"certificates_der_base64"`
}

type caCertificateV2 struct {
	digest string
	der    []byte
	cert   *x509.Certificate
}

// CanonicalServerCABundleV2 creates the sole accepted CA-bundle encoding:
// canonical JSON containing strict unpadded base64url DER certificates sorted
// by their DER SHA-256 digest, with no duplicate DER certificate.
func CanonicalServerCABundleV2(certificatesDER [][]byte) ([]byte, error) {
	if len(certificatesDER) == 0 || len(certificatesDER) > MaximumServerCACertificatesV2 {
		return nil, ErrEndpointInvariantV2
	}
	items := make([]caCertificateV2, 0, len(certificatesDER))
	total := 0
	for _, input := range certificatesDER {
		total += len(input)
		if total > MaximumServerCABundleV2 {
			return nil, ErrEndpointInvariantV2
		}
		item, err := parseCACertificateV2(input)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	sort.Slice(items, func(left, right int) bool { return items[left].digest < items[right].digest })
	encoded := make([]string, len(items))
	for index, item := range items {
		if index != 0 && items[index-1].digest == item.digest {
			return nil, ErrEndpointInvariantV2
		}
		encoded[index] = strictBase64URLV2.EncodeToString(item.der)
	}
	raw, err := json.Marshal(serverCABundleDocumentV2{
		Schema: ServerCABundleSchemaV2, CertificatesDERBase64: encoded,
	})
	if err != nil || len(raw) == 0 || len(raw) > MaximumServerCABundleV2 {
		return nil, ErrEndpointInvariantV2
	}
	return raw, nil
}

func parseCanonicalServerCABundleV2(raw []byte) (*x509.CertPool, error) {
	if len(raw) == 0 || len(raw) > MaximumServerCABundleV2 {
		return nil, ErrEndpointInvariantV2
	}
	snapshot := append([]byte(nil), raw...)
	decoder := json.NewDecoder(bytes.NewReader(snapshot))
	decoder.DisallowUnknownFields()
	var document serverCABundleDocumentV2
	if err := decoder.Decode(&document); err != nil {
		return nil, ErrEndpointInvariantV2
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, ErrEndpointInvariantV2
	}
	canonical, err := json.Marshal(document)
	if err != nil || !bytes.Equal(canonical, snapshot) || document.Schema != ServerCABundleSchemaV2 ||
		len(document.CertificatesDERBase64) == 0 || len(document.CertificatesDERBase64) > MaximumServerCACertificatesV2 {
		return nil, ErrEndpointInvariantV2
	}
	pool := x509.NewCertPool()
	previousDigest := ""
	for _, encoded := range document.CertificatesDERBase64 {
		der, decodeErr := strictBase64URLV2.DecodeString(encoded)
		if decodeErr != nil || strictBase64URLV2.EncodeToString(der) != encoded {
			return nil, ErrEndpointInvariantV2
		}
		item, parseErr := parseCACertificateV2(der)
		if parseErr != nil || (previousDigest != "" && previousDigest >= item.digest) {
			return nil, ErrEndpointInvariantV2
		}
		previousDigest = item.digest
		pool.AddCert(item.cert)
	}
	return pool, nil
}

// ValidateCanonicalServerCABundleV2 defensively validates the exact canonical
// public CA-bundle bytes without returning authority-bearing material. It is
// intended for protected Store adapters that must reject public-material drift
// before touching a private-key provider.
func ValidateCanonicalServerCABundleV2(raw []byte) error {
	_, err := parseCanonicalServerCABundleV2(raw)
	return err
}

func parseCACertificateV2(input []byte) (caCertificateV2, error) {
	if len(input) == 0 || len(input) > MaximumServerCABundleV2 {
		return caCertificateV2{}, ErrEndpointInvariantV2
	}
	der := append([]byte(nil), input...)
	certificate, err := x509.ParseCertificate(der)
	if err != nil || !bytes.Equal(certificate.Raw, der) || !certificate.BasicConstraintsValid || !certificate.IsCA ||
		certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
		return caCertificateV2{}, ErrEndpointInvariantV2
	}
	digest := sha256.Sum256(der)
	return caCertificateV2{digest: hex.EncodeToString(digest[:]), der: der, cert: certificate}, nil
}
