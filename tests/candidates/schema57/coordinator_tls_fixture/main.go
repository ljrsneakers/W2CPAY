package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

const postgresAlpineUID = 70

func main() {
	host := flag.String("host", "", "DNS name presented by the disposable PostgreSQL fixture")
	out := flag.String("out", "", "owned certificate volume mount")
	flag.Parse()
	if *host == "" || *out == "" {
		fatalf("both -host and -out are required")
	}
	if err := generate(*host, *out); err != nil {
		fatalf("generate disposable TLS identity: %v", err)
	}
}

func generate(host, out string) error {
	now := time.Now().UTC()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	ca := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "W2CPay Schema57 coordinator test CA"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return err
	}

	serverKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	server := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, server, ca, &serverKey.PublicKey, caKey)
	if err != nil {
		return err
	}

	if err := writePEM(filepath.Join(out, "ca.crt"), 0o644, "CERTIFICATE", caDER); err != nil {
		return err
	}
	if err := writePEM(filepath.Join(out, "server.crt"), 0o644, "CERTIFICATE", serverDER); err != nil {
		return err
	}
	if err := writePEM(filepath.Join(out, "server.key"), 0o600, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(serverKey)); err != nil {
		return err
	}
	for _, name := range []string{"ca.crt", "server.crt", "server.key"} {
		if err := os.Chown(filepath.Join(out, name), postgresAlpineUID, postgresAlpineUID); err != nil {
			return fmt.Errorf("chown %s: %w", name, err)
		}
	}
	return nil
}

func writePEM(path string, mode os.FileMode, typ string, der []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: typ, Bytes: der}); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
