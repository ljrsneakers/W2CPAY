package finalityanchorwitnessclientv2

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"strings"
)

func newTLSConfigV2(config ConfigV2) (*tls.Config, error) {
	certificate := cloneCertificateV2(config.ClientCertificate)
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		ServerName: config.ServerName, RootCAs: config.RootCAs.Clone(),
		Certificates: []tls.Certificate{certificate}, NextProtos: []string{"http/1.1"},
		ClientSessionCache: nil, SessionTicketsDisabled: true, Renegotiation: tls.RenegotiateNever,
	}
	pin := config.ServerLeafSPKISHA256
	serverName := config.ServerName
	tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
		if state.Version != tls.VersionTLS13 || state.ServerName != serverName ||
			state.NegotiatedProtocol != "http/1.1" || len(state.VerifiedChains) == 0 ||
			len(state.VerifiedChains[0]) == 0 || state.VerifiedChains[0][0] == nil {
			return failV2(FailureTLSV2, PhaseNoneV2, 0, nil)
		}
		sum := sha256.Sum256(state.VerifiedChains[0][0].RawSubjectPublicKeyInfo)
		got := hex.EncodeToString(sum[:])
		if len(got) != len(pin) || subtle.ConstantTimeCompare([]byte(got), []byte(pin)) != 1 {
			return failV2(FailureTLSV2, PhaseNoneV2, 0, nil)
		}
		return nil
	}
	return tlsConfig, nil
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

func validDigestV2(value string) bool {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func (client *ClientV2) dialTLSV2(ctx context.Context) (*tls.Conn, error) {
	if client == nil || ctx == nil || client.tlsConfig == nil {
		return nil, failV2(FailureConfigV2, PhaseNoneV2, 0, nil)
	}
	if client.config.dialer == nil {
		return nil, failV2(FailureConfigV2, PhaseNoneV2, 0, nil)
	}
	dialCtx, cancelDial := context.WithTimeout(ctx, client.config.dialTimeout)
	raw, err := client.config.dialer.DialContext(dialCtx, "tcp", client.config.address)
	cancelDial()
	if err != nil {
		return nil, err
	}
	connection := tls.Client(raw, client.tlsConfig.Clone())
	handshakeCtx, cancel := context.WithTimeout(ctx, client.config.handshakeTimeout)
	defer cancel()
	if err = connection.HandshakeContext(handshakeCtx); err != nil {
		_ = connection.Close()
		return nil, err
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = connection.SetDeadline(deadline)
	}
	return connection, nil
}
