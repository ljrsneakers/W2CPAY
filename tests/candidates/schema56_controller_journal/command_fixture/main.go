//go:build linux

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	controllerServerName = "schema56-controller.test"
	remoteServerName     = "schema56-host-coordinator.test"
	controllerPort       = "9443"
	remotePort           = "9444"
	sharedPKIDirectory   = "/shared-pki"
)

type processManifest struct {
	Schema        string `json:"schema"`
	ListenAddress string `json:"listen_address"`
	Authority     string `json:"authority"`
	ServerName    string `json:"server_name"`
}

type remoteManifest struct {
	Schema     string `json:"schema"`
	Endpoint   string `json:"endpoint"`
	ServerName string `json:"server_name"`
}

type certificateAuthority struct {
	certificateDER []byte
	certificate    *x509.Certificate
	privateKey     *ecdsa.PrivateKey
}

type leafCertificate struct {
	certificatePEM []byte
	privateKeyPEM  []byte
	spkiSHA256     [sha256.Size]byte
}

type sharedPKI struct {
	ca                certificateAuthority
	caPEM             []byte
	controllerServer  leafCertificate
	coordinatorServer leafCertificate
	client            leafCertificate
}

func main() {
	if len(os.Args) < 2 {
		panic("schema56 controller command fixture mode required")
	}
	switch os.Args[1] {
	case "init-pki":
		if len(os.Args) != 3 {
			panic("init-pki requires the fixed output directory")
		}
		if err := initialiseSharedPKI(os.Args[2]); err != nil {
			panic(err)
		}
		fmt.Println("SCHEMA56_CONTROLLER_COORDINATOR_SHARED_PKI_READY|1")
	case "init":
		if len(os.Args) != 8 {
			panic("init requires output, listen IP, PostgreSQL host, database, password and UID")
		}
		uid, err := strconv.ParseUint(os.Args[7], 10, 32)
		if err != nil || uid == 0 {
			panic("invalid controller UID")
		}
		if err := initialise(
			os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6], int(uid),
			controllerServerName, controllerPort, "schema56-controller-client",
		); err != nil {
			panic(err)
		}
		fmt.Println("SCHEMA56_CONTROLLER_COMMAND_SECRETS_READY|1")
	case "init-coordinator":
		if len(os.Args) != 8 {
			panic("init-coordinator requires output, listen IP, PostgreSQL host, database, password and UID")
		}
		uid, err := strconv.ParseUint(os.Args[7], 10, 32)
		if err != nil || uid == 0 {
			panic("invalid coordinator UID")
		}
		if err := initialise(
			os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6], int(uid),
			remoteServerName, remotePort, "schema56-host-coordinator-client",
		); err != nil {
			panic(err)
		}
		fmt.Println("SCHEMA56_HOST_COORDINATOR_COMMAND_SECRETS_READY|1")
	case "probe":
		if len(os.Args) != 4 {
			panic("probe requires secrets directory and endpoint")
		}
		if err := probe(os.Args[2], os.Args[3], controllerServerName, controllerPort); err != nil {
			panic(err)
		}
		fmt.Println("SCHEMA56_CONTROLLER_COMMAND_MTLS_READY|1")
	case "probe-coordinator":
		if len(os.Args) != 4 {
			panic("probe-coordinator requires secrets directory and endpoint")
		}
		if err := probe(os.Args[2], os.Args[3], remoteServerName, remotePort); err != nil {
			panic(err)
		}
		fmt.Println("SCHEMA56_HOST_COORDINATOR_COMMAND_MTLS_READY|1")
	case "verify-pair":
		if len(os.Args) != 4 {
			panic("verify-pair requires controller and coordinator secret directories")
		}
		if err := verifySharedPair(os.Args[2], os.Args[3]); err != nil {
			panic(err)
		}
		fmt.Println("SCHEMA56_CONTROLLER_COORDINATOR_SHARED_PKI_BINDINGS_OK|1")
	case "init-controller-probe":
		if len(os.Args) != 5 {
			panic("init-controller-probe requires source, output and UID")
		}
		uid, err := strconv.ParseUint(os.Args[4], 10, 32)
		if err != nil || uid == 0 {
			panic("invalid controller probe UID")
		}
		if err := initialiseControllerProbe(os.Args[2], os.Args[3], int(uid)); err != nil {
			panic(err)
		}
		fmt.Println("SCHEMA56_CONTROLLER_FAIL_STOP_PROBE_SECRETS_READY|1")
	case "init-migrator-runtime-probe":
		if len(os.Args) != 6 {
			panic("init-migrator-runtime-probe requires migrator source, controller source, output and UID")
		}
		uid, err := strconv.ParseUint(os.Args[5], 10, 32)
		if err != nil || uid == 0 {
			panic("invalid migrator runtime probe UID")
		}
		if err := initialiseMigratorRuntimeProbe(
			os.Args[2], os.Args[3], os.Args[4], int(uid),
		); err != nil {
			panic(err)
		}
		fmt.Println("SCHEMA56_MIGRATION_RUNTIME_FAIL_STOP_PROBE_SECRETS_READY|1")
	case "init-process-death-issuer-input":
		if len(os.Args) != 5 {
			panic("init-process-death-issuer-input requires runtime source, output and UID")
		}
		uid, err := strconv.ParseUint(os.Args[4], 10, 32)
		if err != nil || uid == 0 {
			panic("invalid process-death issuer input UID")
		}
		if err := initialiseProcessDeathIssuerInput(
			os.Args[2], os.Args[3], int(uid),
		); err != nil {
			panic(err)
		}
		fmt.Println("SCHEMA56_PROCESS_DEATH_AUTHORIZATION_ISSUER_INPUT_READY|1")
	case "socket-exec":
		if len(os.Args) != 3 {
			panic("socket-exec requires the host-agent executable")
		}
		if err := socketExec(os.Args[2]); err != nil {
			panic(err)
		}
	case "control-session-socket-exec":
		if len(os.Args) != 3 {
			panic("control-session-socket-exec requires the migration test executable")
		}
		if err := controlSessionSocketExec(os.Args[2], false); err != nil {
			panic(err)
		}
	case "control-session-live-socket-exec":
		if len(os.Args) != 3 {
			panic("control-session-live-socket-exec requires the migration test executable")
		}
		if err := controlSessionSocketExec(os.Args[2], true); err != nil {
			panic(err)
		}
	default:
		panic("unknown schema56 controller command fixture mode")
	}
}

func initialise(
	directory string,
	listenIP string,
	postgresHost string,
	database string,
	password string,
	uid int,
	serverName string,
	port string,
	clientName string,
) error {
	if os.Geteuid() != 0 || directory != "/run/secrets" || net.ParseIP(listenIP) == nil ||
		postgresHost == "" || database == "" || len(password) < 32 || len(password) > 128 ||
		strings.ContainsAny(password, "\x00\r\n") ||
		(serverName != controllerServerName && serverName != remoteServerName) ||
		(port != controllerPort && port != remotePort) || clientName == "" {
		return fmt.Errorf("invalid fixture input")
	}
	pki, err := loadSharedPKI(sharedPKIDirectory)
	if err != nil {
		return err
	}
	server := pki.controllerServer
	if serverName == remoteServerName {
		server = pki.coordinatorServer
	}
	client := pki.client
	remoteServer := pki.coordinatorServer
	processRaw, err := json.Marshal(processManifest{
		Schema:        "w2cpay.schema56-controller-process-config.v1",
		ListenAddress: net.JoinHostPort(listenIP, port),
		Authority:     net.JoinHostPort(serverName, port),
		ServerName:    serverName,
	})
	if err != nil {
		return err
	}
	remoteRaw, err := json.Marshal(remoteManifest{
		Schema:     "w2cpay.schema56-controller-remote-coordinator.v1",
		Endpoint:   "https://" + net.JoinHostPort(remoteServerName, remotePort),
		ServerName: remoteServerName,
	})
	if err != nil {
		return err
	}
	probeRaw, err := json.Marshal(remoteManifest{
		Schema:     "w2cpay.schema56-controller-remote-coordinator.v1",
		Endpoint:   "https://" + net.JoinHostPort(serverName, port),
		ServerName: serverName,
	})
	if err != nil {
		return err
	}
	databaseCA, err := os.ReadFile("/controller-db-tls/server.crt")
	if err != nil {
		return err
	}
	databaseURL := fmt.Sprintf(
		"postgres://w2cpay_schema56_controller_runtime_login:%s@%s:5432/%s?connect_timeout=5&sslmode=verify-full&sslrootcert=/run/secrets/schema56_controller_database_ca&target_session_attrs=read-write",
		password, postgresHost, database,
	)
	authority := sha256.Sum256([]byte("w2cpay-schema56-disposable-command-authority"))
	files := map[string][]byte{
		"schema56_controller_manifest":                       processRaw,
		"schema56_controller_database_url":                   []byte(databaseURL),
		"schema56_controller_database_ca":                    databaseCA,
		"schema56_controller_server_certificate":             server.certificatePEM,
		"schema56_controller_server_private_key":             server.privateKeyPEM,
		"schema56_controller_client_ca":                      pki.caPEM,
		"schema56_controller_client_leaf_spki_sha256":        []byte(hex.EncodeToString(client.spkiSHA256[:])),
		"schema56_controller_external_authority_sha256":      []byte(hex.EncodeToString(authority[:])),
		"schema56_controller_remote_manifest":                remoteRaw,
		"schema56_controller_remote_server_ca":               pki.caPEM,
		"schema56_controller_remote_client_certificate":      client.certificatePEM,
		"schema56_controller_remote_client_private_key":      client.privateKeyPEM,
		"schema56_controller_remote_server_leaf_spki_sha256": []byte(hex.EncodeToString(remoteServer.spkiSHA256[:])),
		"schema56_controller_probe_manifest":                 probeRaw,
		"schema56_controller_probe_server_leaf_spki_sha256":  []byte(hex.EncodeToString(server.spkiSHA256[:])),
	}
	for name, raw := range files {
		if err := writeProtected(filepath.Join(directory, name), raw, uid); err != nil {
			return err
		}
	}
	return writeProtected(filepath.Join(directory, ".ready"), []byte("ready"), uid)
}

func initialiseControllerProbe(sourceDirectory string, outputDirectory string, uid int) error {
	if os.Geteuid() != uid || sourceDirectory != "/controller-secrets" ||
		outputDirectory != "/run/secrets" || uid == 0 {
		return fmt.Errorf("invalid controller probe fixture input")
	}
	files := map[string]string{
		"schema56_controller_probe_manifest":                "schema56_controller_remote_manifest",
		"schema56_controller_remote_server_ca":              "schema56_controller_remote_server_ca",
		"schema56_controller_remote_client_certificate":     "schema56_controller_remote_client_certificate",
		"schema56_controller_remote_client_private_key":     "schema56_controller_remote_client_private_key",
		"schema56_controller_probe_server_leaf_spki_sha256": "schema56_controller_remote_server_leaf_spki_sha256",
		"schema56_controller_external_authority_sha256":     "schema56_controller_external_authority_sha256",
	}
	for sourceName, outputName := range files {
		raw, err := os.ReadFile(filepath.Join(sourceDirectory, sourceName))
		if err != nil {
			return err
		}
		if err := writeProtected(filepath.Join(outputDirectory, outputName), raw, uid); err != nil {
			return err
		}
	}
	return writeProtected(filepath.Join(outputDirectory, ".ready"), []byte("ready"), uid)
}

func initialiseMigratorRuntimeProbe(
	migratorSourceDirectory string,
	controllerSourceDirectory string,
	outputDirectory string,
	uid int,
) error {
	if os.Geteuid() != uid || migratorSourceDirectory != "/migrator-secrets" ||
		controllerSourceDirectory != "/controller-secrets" ||
		outputDirectory != "/run/secrets" || uid == 0 {
		return fmt.Errorf("invalid migrator runtime probe fixture input")
	}
	migratorFiles := []string{
		"schema56_target_database_url",
		"schema56_migration_approval",
		"schema56_migration_manifest",
		"schema56_external_authorization_database_url",
		"schema56_external_authorization_consumer_principal_sha256",
		"schema56_external_authorization_database_ca",
		"schema56_target_database_ca",
	}
	controllerFiles := []string{
		"schema56_controller_remote_manifest",
		"schema56_controller_remote_server_ca",
		"schema56_controller_remote_client_certificate",
		"schema56_controller_remote_client_private_key",
		"schema56_controller_remote_server_leaf_spki_sha256",
	}
	for _, name := range migratorFiles {
		if err := copyProtected(
			filepath.Join(migratorSourceDirectory, name),
			filepath.Join(outputDirectory, name),
			uid,
		); err != nil {
			return err
		}
	}
	for _, name := range controllerFiles {
		if err := copyProtected(
			filepath.Join(controllerSourceDirectory, name),
			filepath.Join(outputDirectory, name),
			uid,
		); err != nil {
			return err
		}
	}
	return copyProtected(
		filepath.Join(controllerSourceDirectory, "schema56_controller_external_authority_sha256"),
		filepath.Join(outputDirectory, "schema56_external_authority_sha256"),
		uid,
	)
}

func initialiseProcessDeathIssuerInput(
	runtimeSourceDirectory string,
	outputDirectory string,
	uid int,
) error {
	if os.Geteuid() != uid || runtimeSourceDirectory != "/runtime-secrets" ||
		outputDirectory != "/run/schema56-process-death-issuer" || uid == 0 {
		return fmt.Errorf("invalid process-death issuer input fixture")
	}
	for _, name := range []string{
		"schema56_migration_manifest",
		"schema56_external_authorization_consumer_principal_sha256",
		"schema56_external_authority_sha256",
	} {
		if err := copyProtected(
			filepath.Join(runtimeSourceDirectory, name),
			filepath.Join(outputDirectory, name),
			uid,
		); err != nil {
			return err
		}
	}
	return nil
}

func copyProtected(source string, destination string, uid int) error {
	raw, err := os.ReadFile(source)
	if err != nil {
		return err
	}
	defer func() {
		for index := range raw {
			raw[index] = 0
		}
	}()
	return writeProtected(destination, raw, uid)
}

func initialiseSharedPKI(directory string) error {
	if os.Geteuid() != 0 || directory != sharedPKIDirectory {
		return fmt.Errorf("invalid shared PKI fixture input")
	}
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		return fmt.Errorf("shared PKI directory is not empty")
	}
	ca, err := newCertificateAuthority("W2CPAY Schema56 disposable shared process CA")
	if err != nil {
		return err
	}
	controllerServer, err := newLeafCertificate(ca, controllerServerName, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return err
	}
	coordinatorServer, err := newLeafCertificate(ca, remoteServerName, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return err
	}
	client, err := newLeafCertificate(ca, "schema56-controller-client", x509.ExtKeyUsageClientAuth)
	if err != nil {
		return err
	}
	caPrivateDER, err := x509.MarshalPKCS8PrivateKey(ca.privateKey)
	if err != nil {
		return err
	}
	files := map[string][]byte{
		"ca.crt":                 pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.certificateDER}),
		"ca.key":                 pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: caPrivateDER}),
		"controller-server.crt":  controllerServer.certificatePEM,
		"controller-server.key":  controllerServer.privateKeyPEM,
		"coordinator-server.crt": coordinatorServer.certificatePEM,
		"coordinator-server.key": coordinatorServer.privateKeyPEM,
		"client.crt":             client.certificatePEM,
		"client.key":             client.privateKeyPEM,
	}
	for name, raw := range files {
		if err := writeProtected(filepath.Join(directory, name), raw, 0); err != nil {
			return err
		}
	}
	return writeProtected(filepath.Join(directory, ".ready"), []byte("ready"), 0)
}

func loadSharedPKI(directory string) (sharedPKI, error) {
	var result sharedPKI
	if os.Geteuid() != 0 || directory != sharedPKIDirectory {
		return result, fmt.Errorf("invalid shared PKI load input")
	}
	caPEM, err := os.ReadFile(filepath.Join(directory, "ca.crt"))
	if err != nil {
		return result, err
	}
	caKeyPEM, err := os.ReadFile(filepath.Join(directory, "ca.key"))
	if err != nil {
		return result, err
	}
	caBlock, caRest := pem.Decode(caPEM)
	keyBlock, keyRest := pem.Decode(caKeyPEM)
	if caBlock == nil || caBlock.Type != "CERTIFICATE" || len(caRest) != 0 ||
		keyBlock == nil || keyBlock.Type != "PRIVATE KEY" || len(keyRest) != 0 {
		return result, fmt.Errorf("invalid shared PKI authority encoding")
	}
	caCertificate, err := x509.ParseCertificate(caBlock.Bytes)
	if err != nil || !caCertificate.IsCA {
		return result, fmt.Errorf("invalid shared PKI authority certificate")
	}
	privateKey, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return result, fmt.Errorf("invalid shared PKI authority private key")
	}
	caPrivateKey, ok := privateKey.(*ecdsa.PrivateKey)
	if !ok || !caPrivateKey.PublicKey.Equal(caCertificate.PublicKey) {
		return result, fmt.Errorf("shared PKI authority key mismatch")
	}
	result.ca = certificateAuthority{
		certificateDER: caBlock.Bytes,
		certificate:    caCertificate,
		privateKey:     caPrivateKey,
	}
	result.caPEM = caPEM
	if result.controllerServer, err = loadSharedLeaf(directory, "controller-server", x509.ExtKeyUsageServerAuth); err != nil {
		return sharedPKI{}, err
	}
	if result.coordinatorServer, err = loadSharedLeaf(directory, "coordinator-server", x509.ExtKeyUsageServerAuth); err != nil {
		return sharedPKI{}, err
	}
	if result.client, err = loadSharedLeaf(directory, "client", x509.ExtKeyUsageClientAuth); err != nil {
		return sharedPKI{}, err
	}
	return result, nil
}

func loadSharedLeaf(directory string, name string, usage x509.ExtKeyUsage) (leafCertificate, error) {
	var result leafCertificate
	certificatePEM, err := os.ReadFile(filepath.Join(directory, name+".crt"))
	if err != nil {
		return result, err
	}
	privateKeyPEM, err := os.ReadFile(filepath.Join(directory, name+".key"))
	if err != nil {
		return result, err
	}
	pair, err := tls.X509KeyPair(certificatePEM, privateKeyPEM)
	if err != nil || len(pair.Certificate) != 2 {
		return result, fmt.Errorf("invalid shared PKI leaf")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != usage {
		return result, fmt.Errorf("invalid shared PKI leaf usage")
	}
	return leafCertificate{
		certificatePEM: certificatePEM,
		privateKeyPEM:  privateKeyPEM,
		spkiSHA256:     sha256.Sum256(leaf.RawSubjectPublicKeyInfo),
	}, nil
}

func verifySharedPair(controllerDirectory string, coordinatorDirectory string) error {
	if os.Geteuid() != 65532 || controllerDirectory != "/controller-secrets" ||
		coordinatorDirectory != "/coordinator-secrets" {
		return fmt.Errorf("invalid shared pair verification input")
	}
	read := func(directory string, name string) ([]byte, error) {
		return os.ReadFile(filepath.Join(directory, name))
	}
	controllerCA, err := read(controllerDirectory, "schema56_controller_remote_server_ca")
	if err != nil {
		return err
	}
	coordinatorCA, err := read(coordinatorDirectory, "schema56_controller_client_ca")
	if err != nil || string(controllerCA) != string(coordinatorCA) {
		return fmt.Errorf("shared pair CA mismatch")
	}
	clientCertificate, err := read(controllerDirectory, "schema56_controller_remote_client_certificate")
	if err != nil {
		return err
	}
	clientBlock, _ := pem.Decode(clientCertificate)
	if clientBlock == nil {
		return fmt.Errorf("shared pair client certificate refused")
	}
	clientLeaf, err := x509.ParseCertificate(clientBlock.Bytes)
	if err != nil {
		return err
	}
	clientPin, err := read(coordinatorDirectory, "schema56_controller_client_leaf_spki_sha256")
	clientSPKI := sha256.Sum256(clientLeaf.RawSubjectPublicKeyInfo)
	if err != nil || string(clientPin) != hex.EncodeToString(clientSPKI[:]) {
		return fmt.Errorf("shared pair client pin mismatch")
	}
	coordinatorCertificate, err := read(coordinatorDirectory, "schema56_controller_server_certificate")
	if err != nil {
		return err
	}
	coordinatorBlock, _ := pem.Decode(coordinatorCertificate)
	if coordinatorBlock == nil {
		return fmt.Errorf("shared pair coordinator certificate refused")
	}
	coordinatorLeaf, err := x509.ParseCertificate(coordinatorBlock.Bytes)
	if err != nil {
		return err
	}
	serverPin, err := read(controllerDirectory, "schema56_controller_remote_server_leaf_spki_sha256")
	coordinatorSPKI := sha256.Sum256(coordinatorLeaf.RawSubjectPublicKeyInfo)
	if err != nil || string(serverPin) != hex.EncodeToString(coordinatorSPKI[:]) {
		return fmt.Errorf("shared pair server pin mismatch")
	}
	controllerAuthority, err := read(controllerDirectory, "schema56_controller_external_authority_sha256")
	if err != nil {
		return err
	}
	coordinatorAuthority, err := read(coordinatorDirectory, "schema56_controller_external_authority_sha256")
	if err != nil || string(controllerAuthority) != string(coordinatorAuthority) {
		return fmt.Errorf("shared pair external authority mismatch")
	}
	return nil
}

func newCertificateAuthority(commonName string) (certificateAuthority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return certificateAuthority{}, err
	}
	serial, err := randomSerial()
	if err != nil {
		return certificateAuthority{}, err
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"W2CPAY disposable tests"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(2 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return certificateAuthority{}, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return certificateAuthority{}, err
	}
	return certificateAuthority{certificateDER: der, certificate: certificate, privateKey: key}, nil
}

func newLeafCertificate(
	ca certificateAuthority,
	name string,
	usage x509.ExtKeyUsage,
) (leafCertificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return leafCertificate{}, err
	}
	serial, err := randomSerial()
	if err != nil {
		return leafCertificate{}, err
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   name,
			Organization: []string{"W2CPAY disposable tests"},
		},
		NotBefore:   now.Add(-5 * time.Minute),
		NotAfter:    now.Add(2 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{usage},
		DNSNames:    []string{name},
	}
	der, err := x509.CreateCertificate(
		rand.Reader, template, ca.certificate, &key.PublicKey, ca.privateKey,
	)
	if err != nil {
		return leafCertificate{}, err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return leafCertificate{}, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return leafCertificate{}, err
	}
	chain := append(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.certificateDER})...,
	)
	return leafCertificate{
		certificatePEM: chain,
		privateKeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}),
		spkiSHA256:     sha256.Sum256(certificate.RawSubjectPublicKeyInfo),
	}, nil
}

func randomSerial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

func writeProtected(path string, raw []byte, uid int) error {
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	if os.Geteuid() == uid {
		return nil
	}
	return os.Chown(path, uid, uid)
}

func probe(directory string, endpoint string, serverName string, port string) error {
	if directory != "/run/secrets" ||
		(serverName != controllerServerName && serverName != remoteServerName) ||
		(port != controllerPort && port != remotePort) || endpoint != net.JoinHostPort(serverName, port) {
		return fmt.Errorf("invalid probe input")
	}
	caRaw, err := os.ReadFile(filepath.Join(directory, "schema56_controller_remote_server_ca"))
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caRaw) {
		return fmt.Errorf("invalid controller CA")
	}
	certificate, err := tls.LoadX509KeyPair(
		filepath.Join(directory, "schema56_controller_remote_client_certificate"),
		filepath.Join(directory, "schema56_controller_remote_client_private_key"),
	)
	if err != nil {
		return err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	connection, err := tls.DialWithDialer(dialer, "tcp", endpoint, &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		ServerName:             serverName,
		RootCAs:                roots,
		Certificates:           []tls.Certificate{certificate},
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
	})
	if err != nil {
		return err
	}
	defer connection.Close()
	state := connection.ConnectionState()
	if state.Version != tls.VersionTLS13 || state.NegotiatedProtocol != "http/1.1" ||
		!state.NegotiatedProtocolIsMutual || state.DidResume || len(state.VerifiedChains) == 0 {
		return fmt.Errorf("controller TLS state refused")
	}
	return nil
}

func socketExec(executable string) error {
	const (
		socketPath     = "/run/w2cpay/schema56-controller-host-agent.sock"
		descriptorName = "schema56-host-agent"
	)
	if os.Geteuid() != 0 || executable != "/go-test/schema56-host-agent-candidate" {
		return fmt.Errorf("invalid socket-exec input")
	}
	if _, err := os.Lstat(socketPath); !os.IsNotExist(err) {
		return fmt.Errorf("host-agent socket path is not initially absent")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	listener.SetUnlinkOnClose(false)
	if err := os.Chmod(socketPath, 0o660); err != nil {
		return err
	}
	if err := os.Chown(socketPath, 0, 65532); err != nil {
		return err
	}
	file, err := listener.File()
	if err != nil {
		return err
	}
	defer file.Close()
	if int(file.Fd()) != 3 {
		if err := syscall.Dup2(int(file.Fd()), 3); err != nil {
			return err
		}
	}
	_, _, errno := syscall.RawSyscall(syscall.SYS_FCNTL, 3, syscall.F_SETFD, 0)
	if errno != 0 {
		return errno
	}
	environment := append(os.Environ(),
		"LISTEN_PID="+strconv.Itoa(os.Getpid()),
		"LISTEN_FDS=1",
		"LISTEN_FDNAMES="+descriptorName,
	)
	fmt.Println("SCHEMA56_HOST_AGENT_COMMAND_SOCKET_ACTIVATION_READY|1")
	return syscall.Exec(executable, []string{executable}, environment)
}

func controlSessionSocketExec(executable string, live bool) error {
	const (
		socketPath     = "/run/w2cpay/schema56-control-session-attestor.sock"
		descriptorName = "schema56-control-session-attestor"
	)
	if os.Geteuid() != 65532 || executable != "/go-test/migration.test" {
		return fmt.Errorf("invalid control-session-socket-exec input")
	}
	if _, err := os.Lstat(socketPath); !os.IsNotExist(err) {
		return fmt.Errorf("control-session socket path is not initially absent")
	}
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return err
	}
	defer listener.Close()
	listener.SetUnlinkOnClose(false)
	if err := os.Chmod(socketPath, 0o600); err != nil {
		return err
	}
	file, err := listener.File()
	if err != nil {
		return err
	}
	defer file.Close()
	if int(file.Fd()) != 3 {
		if err := syscall.Dup2(int(file.Fd()), 3); err != nil {
			return err
		}
	}
	_, _, errno := syscall.RawSyscall(syscall.SYS_FCNTL, 3, syscall.F_SETFD, 0)
	if errno != 0 {
		return errno
	}
	environment := append(os.Environ(),
		"LISTEN_PID="+strconv.Itoa(os.Getpid()),
		"LISTEN_FDS=1",
		"LISTEN_FDNAMES="+descriptorName,
	)
	testPattern := "^TestSchema56MigrationCommandControlSessionFD3Probe$"
	if live {
		environment = append(
			environment,
			"W2CPAY_SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_SERVER=I_UNDERSTAND_THIS_SERVES_ONE_DISPOSABLE_LIVE_FIVE_SESSION_ATTESTATION",
		)
		testPattern = "^TestSchema56MigrationControlSessionAttestorLiveServerProbe$"
		fmt.Println("SCHEMA56_MIGRATION_CONTROL_SESSION_LIVE_SOCKET_READY|1")
	} else {
		environment = append(
			environment,
			"W2CPAY_SCHEMA56_PROBE_MIGRATOR_CONTROL_SESSION_FD3=I_UNDERSTAND_THIS_CLAIMS_ONE_DISPOSABLE_CONTROL_SESSION_ATTESTOR_SOCKET",
		)
		fmt.Println("SCHEMA56_MIGRATION_COMMAND_CONTROL_SESSION_SOCKET_READY|1")
	}
	return syscall.Exec(
		executable,
		[]string{
			executable,
			"-test.count=1",
			"-test.v",
			"-test.run",
			testPattern,
		},
		environment,
	)
}
