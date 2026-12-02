package finalitylive

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityadmission"
)

type directTLSProber struct {
	dial  contextDialer
	now   func() time.Time
	roots *x509.CertPool
}

func newDirectTLSProber() TLSProber {
	dialer := &net.Dialer{Timeout: operationTimeout, KeepAlive: -1}
	return &directTLSProber{dial: dialer.DialContext, now: time.Now}
}

func (prober *directTLSProber) Probe(ctx context.Context, hostname, prefixText string) (TLSObservation, error) {
	if prober == nil || ctx == nil || prober.dial == nil || prober.now == nil ||
		!finalityadmission.ValidDNSNameV1(hostname) {
		return TLSObservation{}, errors.New("invalid tls probe input")
	}
	prefix, err := finalityadmission.ParsePublicHostPrefixV1(prefixText)
	if err != nil {
		return TLSObservation{}, errors.New("invalid tls probe address")
	}
	address := prefix.Addr()
	raw, err := prober.dial(ctx, "tcp", net.JoinHostPort(address.String(), "443"))
	if err != nil {
		return TLSObservation{}, err
	}
	defer raw.Close()
	if deadline, ok := ctx.Deadline(); ok {
		if err := raw.SetDeadline(deadline); err != nil {
			return TLSObservation{}, err
		}
	}
	connection := tls.Client(raw, &tls.Config{
		ServerName:         hostname,
		MinVersion:         tls.VersionTLS12,
		Renegotiation:      tls.RenegotiateNever,
		InsecureSkipVerify: false,
		RootCAs:            prober.roots,
		Time:               prober.now,
	})
	if err := connection.HandshakeContext(ctx); err != nil {
		return TLSObservation{}, err
	}
	state := connection.ConnectionState()
	if !state.HandshakeComplete || len(state.PeerCertificates) < 1 || len(state.VerifiedChains) < 1 {
		return TLSObservation{}, errors.New("unverified tls peer")
	}
	leaf := state.PeerCertificates[0]
	now := prober.now().UTC().Truncate(time.Microsecond)
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) || leaf.VerifyHostname(hostname) != nil {
		return TLSObservation{}, errors.New("invalid tls certificate")
	}
	remote, err := remoteTCPAddress(raw.RemoteAddr())
	if err != nil || remote.Addr() != address || remote.Port() != 443 {
		return TLSObservation{}, errors.New("unexpected tls remote")
	}
	if len(state.NegotiatedProtocol) > 32 || !boundedASCII(state.NegotiatedProtocol) {
		return TLSObservation{}, errors.New("invalid tls alpn")
	}
	certificateDigest := sha256.Sum256(leaf.Raw)
	spkiDigest := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	issuerDigest := sha256.Sum256(leaf.RawIssuer)
	return TLSObservation{
		IPPrefix:              prefixText,
		RemoteIPPrefix:        prefixText,
		TLSVersion:            tlsVersionName(state.Version),
		NegotiatedProtocol:    state.NegotiatedProtocol,
		LeafCertificateSHA256: hex.EncodeToString(certificateDigest[:]),
		LeafSPKISHA256:        hex.EncodeToString(spkiDigest[:]),
		IssuerSHA256:          hex.EncodeToString(issuerDigest[:]),
		NotBefore:             leaf.NotBefore.UTC().Truncate(time.Microsecond),
		NotAfter:              leaf.NotAfter.UTC().Truncate(time.Microsecond),
		ObservedAt:            now,
	}, nil
}

func remoteTCPAddress(value net.Addr) (netip.AddrPort, error) {
	if tcpAddress, ok := value.(*net.TCPAddr); ok && tcpAddress != nil {
		address, valid := netip.AddrFromSlice(tcpAddress.IP)
		if !valid || tcpAddress.Port < 1 || tcpAddress.Port > 65535 {
			return netip.AddrPort{}, errors.New("invalid tcp remote")
		}
		return netip.AddrPortFrom(address.Unmap(), uint16(tcpAddress.Port)), nil
	}
	host, portText, err := net.SplitHostPort(value.String())
	if err != nil {
		return netip.AddrPort{}, err
	}
	address, err := netip.ParseAddr(host)
	if err != nil || address.Is4In6() {
		return netip.AddrPort{}, errors.New("invalid remote address")
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return netip.AddrPort{}, errors.New("invalid remote port")
	}
	return netip.AddrPortFrom(address, uint16(port)), nil
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return ""
	}
}

func boundedASCII(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] < 0x21 || value[index] > 0x7e {
			return false
		}
	}
	return true
}
