//go:build linux

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

func main() {
	if len(os.Args) != 3 || os.Args[1] != "/controller-db-tls" || os.Args[2] == "" {
		panic("usage: tls_fixture /controller-db-tls server-name")
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		panic(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: os.Args[2], Organization: []string{"W2CPAY disposable tests"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{os.Args[2]},
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	certificatePath := filepath.Join(os.Args[1], "server.crt")
	keyPath := filepath.Join(os.Args[1], "server.key")
	if err := os.WriteFile(certificatePath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: certificate,
	}), 0o644); err != nil {
		panic(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{
		Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key),
	}), 0o640); err != nil {
		panic(err)
	}
	// The pinned Alpine PostgreSQL 16 image runs postgres as uid/gid 70.
	// PostgreSQL accepts a root-owned private key only when it is 0640 and its
	// group is the server process group.
	if err := os.Chown(keyPath, 0, 70); err != nil {
		panic(err)
	}
	if err := os.Chmod(keyPath, 0o640); err != nil {
		panic(err)
	}
	if err := os.Chmod(certificatePath, 0o644); err != nil {
		panic(err)
	}
	fmt.Println("SCHEMA56_CONTROLLER_TLS_FIXTURE_OK|1")
}
