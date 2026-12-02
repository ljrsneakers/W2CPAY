package finalityanchorwitnesshttpv2

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
)

type PeerBindingV2 struct {
	ClientLeafSPKISHA256 string
	Permissions          PermissionV2
	Service              *PrincipalServiceV2
}

type peerEntryV2 struct {
	permissions PermissionV2
	service     *PrincipalServiceV2
}

// PeerRegistryV2 is a startup-immutable leaf-SPKI allowlist. It deliberately
// does not infer principal identity from a certificate name or request value.
type PeerRegistryV2 struct{ bySPKI map[string]peerEntryV2 }

func NewPeerRegistryV2(bindings []PeerBindingV2) (*PeerRegistryV2, error) {
	if len(bindings) == 0 {
		return nil, ErrConfigurationV2
	}
	values := make(map[string]peerEntryV2, len(bindings))
	for _, binding := range bindings {
		if !validDigestV2(binding.ClientLeafSPKISHA256) || binding.Service == nil ||
			binding.Service.backend == nil || binding.Service.principalID == "" ||
			binding.Permissions == 0 || binding.Permissions&^allPermissionsV2 != 0 ||
			binding.Permissions&PermitAdvanceGenerationV3 != 0 && binding.Permissions != PermitAdvanceGenerationV3 {
			return nil, ErrConfigurationV2
		}
		if _, exists := values[binding.ClientLeafSPKISHA256]; exists {
			return nil, ErrConfigurationV2
		}
		values[binding.ClientLeafSPKISHA256] = peerEntryV2{
			permissions: binding.Permissions, service: binding.Service,
		}
	}
	return &PeerRegistryV2{bySPKI: values}, nil
}

func (registry *PeerRegistryV2) lookupConnectionV2(state tls.ConnectionState) (peerEntryV2, error) {
	if registry == nil || state.Version != tls.VersionTLS13 ||
		state.NegotiatedProtocol != "http/1.1" || len(state.VerifiedChains) == 0 ||
		len(state.VerifiedChains[0]) == 0 || state.VerifiedChains[0][0] == nil {
		return peerEntryV2{}, ErrPeerV2
	}
	sum := sha256.Sum256(state.VerifiedChains[0][0].RawSubjectPublicKeyInfo)
	entry, ok := registry.bySPKI[hex.EncodeToString(sum[:])]
	if !ok || entry.service == nil || entry.service.backend == nil {
		return peerEntryV2{}, ErrPeerV2
	}
	return entry, nil
}

func (entry peerEntryV2) permitsV2(permission PermissionV2) bool {
	return permission != 0 && entry.permissions&permission == permission
}

// NewTLSConfigV2 returns a TLS-1.3-only, direct mTLS configuration. The
// immutable SPKI registry is checked during the handshake, before HTTP.
func NewTLSConfigV2(
	serverName string,
	serverCertificate tls.Certificate,
	clientCAs *x509.CertPool,
	registry *PeerRegistryV2,
) (*tls.Config, error) {
	if !validServerNameV2(serverName) || len(serverCertificate.Certificate) == 0 ||
		serverCertificate.PrivateKey == nil || clientCAs == nil || registry == nil {
		return nil, ErrConfigurationV2
	}
	certificate := cloneCertificateV2(serverCertificate)
	config := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: clientCAs.Clone(),
		NextProtos: []string{"http/1.1"}, SessionTicketsDisabled: true,
		Renegotiation: tls.RenegotiateNever,
	}
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if state.ServerName != serverName {
			return ErrPeerV2
		}
		_, err := registry.lookupConnectionV2(state)
		return err
	}
	return config, nil
}

func cloneCertificateV2(value tls.Certificate) tls.Certificate {
	cloned := value
	cloned.Certificate = make([][]byte, len(value.Certificate))
	for index := range value.Certificate {
		cloned.Certificate[index] = append([]byte(nil), value.Certificate[index]...)
	}
	cloned.OCSPStaple = append([]byte(nil), value.OCSPStaple...)
	cloned.SignedCertificateTimestamps = make([][]byte, len(value.SignedCertificateTimestamps))
	for index := range value.SignedCertificateTimestamps {
		cloned.SignedCertificateTimestamps[index] = append([]byte(nil), value.SignedCertificateTimestamps[index]...)
	}
	return cloned
}

func validEndpointIdentityV2(authority, serverName string) bool {
	if !validServerNameV2(serverName) || authority == "" || authority != strings.ToLower(authority) ||
		strings.ContainsAny(authority, " /\\@?#") {
		return false
	}
	host := authority
	if strings.Contains(authority, ":") {
		var port string
		var err error
		host, port, err = net.SplitHostPort(authority)
		if err != nil || port == "" {
			return false
		}
		value, parseErr := strconv.ParseUint(port, 10, 16)
		if parseErr != nil || value == 0 || strconv.FormatUint(value, 10) != port {
			return false
		}
	}
	return host == serverName
}

func validServerNameV2(value string) bool {
	if len(value) < 4 || len(value) > 253 || value != strings.ToLower(value) ||
		net.ParseIP(value) != nil || strings.HasPrefix(value, ".") || strings.HasSuffix(value, ".") {
		return false
	}
	labels := strings.Split(value, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-') {
				return false
			}
		}
	}
	return true
}

func validDigestV2(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
