package finalityanchorwitnesshsmbrokerhttpv3

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
)

const (
	MaximumClientRootsV3     = 16
	MaximumClientRootBytesV3 = 256 << 10
	MaximumPeerBindingsV3    = 256
	BrokerHTTPProtocolV3     = "http/1.1"
)

// PeerBindingV3 binds one client leaf SPKI to the only broker peer and
// protected principal identity it may submit. The mapping is immutable for the
// lifetime of an MTLSPeerAuthorityV3; rotation creates and installs a new one.
type PeerBindingV3 struct {
	ClientSPKISHA256   string
	PeerID             string
	AllowedPrincipalID string
}

type MTLSConfigV3 struct {
	ClientRootCertificatesDER [][]byte
	PeerBindings              []PeerBindingV3
}

// MTLSPeerAuthorityV3 independently verifies the presented client chain and
// maps the verified leaf SPKI. It never accepts identity from HTTP headers.
type MTLSPeerAuthorityV3 struct {
	roots    *x509.CertPool
	bindings map[string]PeerV3
}

func NewMTLSPeerAuthorityV3(config MTLSConfigV3) (*MTLSPeerAuthorityV3, error) {
	if len(config.ClientRootCertificatesDER) == 0 || len(config.ClientRootCertificatesDER) > MaximumClientRootsV3 ||
		len(config.PeerBindings) == 0 || len(config.PeerBindings) > MaximumPeerBindingsV3 {
		return nil, ErrHTTPInvariantV3
	}
	roots := x509.NewCertPool()
	previousDigest := ""
	total := 0
	for _, rawInput := range config.ClientRootCertificatesDER {
		total += len(rawInput)
		if len(rawInput) == 0 || total > MaximumClientRootBytesV3 {
			return nil, ErrHTTPInvariantV3
		}
		raw := append([]byte(nil), rawInput...)
		certificate, err := x509.ParseCertificate(raw)
		digest := sha256.Sum256(raw)
		digestText := hex.EncodeToString(digest[:])
		if err != nil || !bytes.Equal(certificate.Raw, raw) || !certificate.BasicConstraintsValid ||
			!certificate.IsCA || certificate.KeyUsage&x509.KeyUsageCertSign == 0 ||
			(previousDigest != "" && previousDigest >= digestText) {
			return nil, ErrHTTPInvariantV3
		}
		previousDigest = digestText
		roots.AddCert(certificate)
	}
	bindings := make(map[string]PeerV3, len(config.PeerBindings))
	for _, binding := range config.PeerBindings {
		if !validSHA256V3(binding.ClientSPKISHA256) ||
			!validIdentityV3(binding.PeerID, MaximumPeerIDV3) ||
			!validIdentityV3(binding.AllowedPrincipalID, MaximumPrincipalV3) {
			return nil, ErrHTTPInvariantV3
		}
		if _, exists := bindings[binding.ClientSPKISHA256]; exists {
			return nil, ErrHTTPInvariantV3
		}
		bindings[binding.ClientSPKISHA256] = PeerV3{
			PeerID: binding.PeerID, AllowedPrincipalID: binding.AllowedPrincipalID,
		}
	}
	return &MTLSPeerAuthorityV3{roots: roots, bindings: bindings}, nil
}

// ServerTLSConfigV3 returns a fresh strict TLS configuration. Callers must use
// it unchanged on the broker-only listener.
func (authority *MTLSPeerAuthorityV3) ServerTLSConfigV3() (*tls.Config, error) {
	if authority == nil || authority.roots == nil || len(authority.bindings) == 0 {
		return nil, ErrHTTPInvariantV3
	}
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		NextProtos:             []string{BrokerHTTPProtocolV3},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              authority.roots.Clone(),
		SessionTicketsDisabled: true,
		Renegotiation:          tls.RenegotiateNever,
	}, nil
}

func (authority *MTLSPeerAuthorityV3) CurrentPeerV3(request *http.Request) (PeerV3, error) {
	if authority == nil || authority.roots == nil || request == nil || request.TLS == nil ||
		!request.TLS.HandshakeComplete || request.TLS.Version != tls.VersionTLS13 || request.TLS.DidResume ||
		request.TLS.NegotiatedProtocol != BrokerHTTPProtocolV3 || !request.TLS.NegotiatedProtocolIsMutual ||
		len(request.TLS.PeerCertificates) == 0 || len(request.TLS.VerifiedChains) == 0 ||
		len(request.TLS.VerifiedChains[0]) == 0 {
		return PeerV3{}, ErrHTTPInvariantV3
	}
	leaf := request.TLS.PeerCertificates[0]
	if leaf == nil || leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return PeerV3{}, ErrHTTPInvariantV3
	}
	verifiedLeaf := request.TLS.VerifiedChains[0][0]
	if verifiedLeaf == nil || !bytes.Equal(verifiedLeaf.Raw, leaf.Raw) {
		return PeerV3{}, ErrHTTPInvariantV3
	}
	intermediates := x509.NewCertPool()
	for _, certificate := range request.TLS.PeerCertificates[1:] {
		if certificate == nil {
			return PeerV3{}, ErrHTTPInvariantV3
		}
		intermediates.AddCert(certificate)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots: authority.roots, Intermediates: intermediates,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return PeerV3{}, ErrHTTPInvariantV3
	}
	digest := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	peer, exists := authority.bindings[hex.EncodeToString(digest[:])]
	if !exists || !validIdentityV3(peer.PeerID, MaximumPeerIDV3) ||
		!validIdentityV3(peer.AllowedPrincipalID, MaximumPrincipalV3) {
		return PeerV3{}, ErrHTTPInvariantV3
	}
	return peer, nil
}

func validSHA256V3(value string) bool {
	if len(value) != sha256.Size*2 {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && hex.EncodeToString(decoded) == value
}
