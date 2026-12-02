//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorartifact"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorclient"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorjournal"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorworkflow"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityflooranchor"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityhandoff"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalitytrustfloor"
	"github.com/w2cpay/w2c-crypto-pay/tests/finalityv5fixture"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type resolverFixture func(context.Context, string, string) ([]net.IP, error)

func (f resolverFixture) LookupNetIP(c context.Context, n, h string) ([]net.IP, error) {
	return f(c, n, h)
}

type dialerFixture func(context.Context, string, string) (net.Conn, error)

func (f dialerFixture) DialContext(c context.Context, n, a string) (net.Conn, error) {
	return f(c, n, a)
}

type commandPKI struct {
	caPEM, clientPEM, keyPEM []byte
	roots                    *x509.CertPool
	server                   tls.Certificate
	pin                      string
}

func makeCommandPKI(t *testing.T) commandPKI {
	t.Helper()
	now := time.Now()
	rootPub, rootKey, _ := ed25519.GenerateKey(rand.Reader)
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Candidate Root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootPub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	rootCert, _ := x509.ParseCertificate(rootDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	issue := func(serial int64, name string, dns []string, usage x509.ExtKeyUsage) (tls.Certificate, []byte, []byte) {
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: dns, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
		der, e := x509.CreateCertificate(rand.Reader, template, rootCert, pub, rootKey)
		if e != nil {
			t.Fatal(e)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		pair, e := tls.X509KeyPair(certPEM, keyPEM)
		if e != nil {
			t.Fatal(e)
		}
		return pair, certPEM, keyPEM
	}
	server, _, _ := issue(2, "witness.example", []string{"witness.example"}, x509.ExtKeyUsageServerAuth)
	client, clientPEM, keyPEM := issue(3, "candidate.client", nil, x509.ExtKeyUsageClientAuth)
	leaf, _ := x509.ParseCertificate(server.Certificate[0])
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	_ = client
	return commandPKI{caPEM: caPEM, clientPEM: clientPEM, keyPEM: keyPEM, roots: roots, server: server, pin: hex.EncodeToString(sum[:])}
}
func writeProtected(t *testing.T, path string, raw []byte) string {
	t.Helper()
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
func commandAnchorFixture(t *testing.T) (expected, current, prepare, pending, next, final, handoff []byte) {
	t.Helper()
	z := strings.Repeat("0", 64)
	state := finalitytrustfloor.StateV5{Schema: finalitytrustfloor.SchemaV5, RootSHA256: hashText("root"), EmergencyRootSHA256: hashText("emergency"), MinimumBundleSequence: 1, CurrentBundleSHA256: hashText("bundle"), CurrentRotationSHA256: z, CurrentRevocationSHA256: z, RevokedTargets: []finalitytrustfloor.RevokedTargetV3{}, ConsumedHandoffs: []finalitytrustfloor.ConsumedHandoffV4{}, AnchorEpoch: 1, AnchorCheckpointSHA256: hashText("checkpoint-placeholder"), PendingPrepareSHA256: z}
	currentFloor, err := finalitytrustfloor.AnchorFloorSHA256V5(state)
	if err != nil {
		t.Fatal(err)
	}
	signatures := []finalityflooranchor.SignatureV1{{KeyID: "key.command", Signature: "fixture"}}
	currentDocument := finalityflooranchor.CheckpointV1{Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.command", Epoch: 1, FloorSHA256: currentFloor, PreviousCheckpointSHA256: z, PrepareSHA256: z, IssuedAt: "2030-01-01T00:00:00.000000Z", ExpiresAt: "2030-01-01T01:00:00.000000Z", Signatures: signatures}
	current, err = finalityflooranchor.CanonicalCheckpointV1(currentDocument)
	if err != nil {
		t.Fatal(err)
	}
	state.AnchorCheckpointSHA256 = hashText(string(current))
	expected, err = finalitytrustfloor.CanonicalStateV5(state)
	if err != nil {
		t.Fatal(err)
	}
	handoff = commandReceipt(t, hashText(string(expected)))
	pendingState := state
	pendingState.CurrentBundleSHA256 = hashText("bundle-next")
	pendingState.AnchorEpoch = 2
	nextFloor, err := finalitytrustfloor.AnchorFloorSHA256V5(pendingState)
	if err != nil {
		t.Fatal(err)
	}
	prepareDocument := finalityflooranchor.PrepareV1{Schema: finalityflooranchor.PrepareSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.command", CurrentCheckpointSHA256: hashText(string(current)), CurrentEpoch: 1, CurrentFloorSHA256: currentFloor, NextEpoch: 2, NextFloorSHA256: nextFloor, HandoffReceiptSHA256: hashText(string(handoff)), Operation: "commit-bundle", Nonce: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{'n'}, 32)), IssuedAt: "2030-01-01T00:01:00.000000Z", ExpiresAt: "2030-01-01T00:04:00.000000Z", Signatures: signatures}
	prepare, err = finalityflooranchor.CanonicalPrepareV1(prepareDocument)
	if err != nil {
		t.Fatal(err)
	}
	pendingState.PendingPrepareSHA256 = hashText(string(prepare))
	pending, err = finalitytrustfloor.CanonicalStateV5(pendingState)
	if err != nil {
		t.Fatal(err)
	}
	nextDocument := finalityflooranchor.CheckpointV1{Schema: finalityflooranchor.CheckpointSchemaV1, VerificationPolicyVersion: 1, WitnessSetID: "witness.command", Epoch: 2, FloorSHA256: nextFloor, PreviousCheckpointSHA256: hashText(string(current)), PrepareSHA256: hashText(string(prepare)), IssuedAt: "2030-01-01T00:02:00.000000Z", ExpiresAt: "2030-01-01T01:02:00.000000Z", Signatures: signatures}
	next, err = finalityflooranchor.CanonicalCheckpointV1(nextDocument)
	if err != nil {
		t.Fatal(err)
	}
	finalState := pendingState
	finalState.AnchorCheckpointSHA256 = hashText(string(next))
	finalState.PendingPrepareSHA256 = z
	final, err = finalitytrustfloor.CanonicalStateV5(finalState)
	if err != nil {
		t.Fatal(err)
	}
	return expected, current, prepare, pending, next, final, handoff
}
func hashText(v string) string { sum := sha256.Sum256([]byte(v)); return hex.EncodeToString(sum[:]) }
func commandReceipt(t *testing.T, expected string) []byte {
	t.Helper()
	now := time.Now().UTC()
	timestamp := func(v time.Time) string { return v.Format("2006-01-02T15:04:05.000000Z") }
	seed := sha256.Sum256([]byte("candidate handoff key"))
	private := ed25519.NewKeyFromSeed(seed[:])
	build := hashText("build")
	trust := finalityhandoff.TrustStoreV1{Schema: finalityhandoff.TrustStoreSchemaV1, VerificationPolicyVersion: 1, Sequence: 1, IssuedAt: timestamp(now.Add(-time.Hour)), NotBefore: timestamp(now.Add(-time.Hour)), ExpiresAt: timestamp(now.Add(time.Hour)), Keys: []finalityhandoff.VerifierKeyV1{{KeyID: "key.command", VerifierID: "verifier.command", TrustRootID: "root.command", Algorithm: finalityhandoff.AlgorithmV1, PublicKey: base64.RawURLEncoding.EncodeToString(private.Public().(ed25519.PublicKey)), AllowedBuildSHA256: []string{build}, AllowedOperations: []string{"commit-bundle"}, NotBefore: timestamp(now.Add(-time.Hour)), ExpiresAt: timestamp(now.Add(time.Hour))}}}
	trustRaw, _ := json.Marshal(trust)
	challenge := finalityhandoff.ChallengeV1{Schema: finalityhandoff.ChallengeSchemaV1, VerificationPolicyVersion: 1, ChallengeID: "challenge.command", Nonce: base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("n", 32))), Operation: "commit-bundle", ExpectedFloorSHA256: expected, IssuedAt: timestamp(now.Add(-time.Minute)), ExpiresAt: timestamp(now.Add(time.Minute))}
	challengeRaw, _ := json.Marshal(challenge)
	receiptFile := []byte(`{"receipt":"command"}`)
	attestation := finalityhandoff.AttestationV1{Schema: finalityhandoff.AttestationSchemaV1, VerificationPolicyVersion: 1, ChallengeSHA256: hashText(string(challengeRaw)), ReceiptFileSHA256: hashText(string(receiptFile)), Operation: "commit-bundle", ExpectedFloorSHA256: expected, VerifierBuildSHA256: build, VerifierID: "verifier.command", TrustRootID: "root.command", KeyID: "key.command", Algorithm: finalityhandoff.AlgorithmV1, SignedAt: timestamp(now), ExpiresAt: timestamp(now.Add(time.Minute))}
	unsigned, _ := json.Marshal(attestation)
	preimage := append(append([]byte(finalityhandoff.SignatureDomainV1), 0), unsigned...)
	attestation.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(private, preimage))
	attestationRaw, _ := json.Marshal(attestation)
	receipt, err := finalityhandoff.Verify(trustRaw, hashText(string(trustRaw)), challengeRaw, attestationRaw, receiptFile, "commit-bundle", build, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := finalityhandoff.CanonicalReceiptV1(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func candidatePhaseRank(phase finalityanchorjournal.Phase) int {
	switch phase {
	case finalityanchorjournal.PhaseCreated:
		return 0
	case finalityanchorjournal.PhaseRemotePrepared:
		return 1
	case finalityanchorjournal.PhaseLocalCommitted:
		return 2
	case finalityanchorjournal.PhaseRemoteFinalized:
		return 3
	}
	return -1
}
func runCandidateFromPhase(t *testing.T, start, killTarget finalityanchorjournal.Phase) {
	pki := makeCommandPKI(t)
	expected, currentCheckpoint, prepare, pending, nextCheckpoint, finalState, handoff := commandAnchorFixture(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "mtls", 401)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		request, err := finalityanchorclient.ParseCanonicalRequestV1(raw)
		if err != nil {
			http.Error(w, "request", 400)
			return
		}
		evidence := nextCheckpoint
		if r.URL.Path == "/v1/prepare" {
			evidence = prepare
		}
		envelope, _ := finalityanchorworkflow.CanonicalRemoteArtifactV1(evidence)
		response := finalityanchorclient.ResponseV1{Schema: finalityanchorclient.ResponseSchemaV1, RequestID: request.RequestID, Status: "OK", EvidenceSHA256: hashText(string(envelope)), Evidence: envelope}
		encoded, _ := json.Marshal(response)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(encoded)
	})
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pki.server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pki.roots})
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	defer func() { _ = server.Close(); <-done }()
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	artifactDir := filepath.Join(dir, "artifacts")
	workDir := filepath.Join(dir, "work")
	_ = os.Mkdir(artifactDir, 0o700)
	_ = os.Mkdir(workDir, 0o700)
	artifacts, err := finalityanchorartifact.Open(artifactDir, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	currentSHA, _ := artifacts.Put(context.Background(), currentCheckpoint)
	expectedSHA, _ := artifacts.Put(context.Background(), expected)
	if expectedSHA != hashText(string(expected)) {
		t.Fatal("artifact digest mismatch")
	}
	handoffSHA, _ := artifacts.Put(context.Background(), handoff)
	prepareRequestEvidence := json.RawMessage(`{"operation":"prepare"}`)
	prepareRequest, _ := finalityanchorclient.CanonicalRequestV1(finalityanchorclient.RequestV1{Schema: finalityanchorclient.RequestSchemaV1, RequestID: "operation.command.prepare", IdempotencyKey: "idem.command.prepare", ExpectedCheckpointSHA256: currentSHA, EvidenceSHA256: hashText(string(prepareRequestEvidence)), Evidence: prepareRequestEvidence})
	prepareRequestSHA, _ := artifacts.Put(context.Background(), prepareRequest)
	var prepareSHA, pendingSHA, nextSHA string
	if candidatePhaseRank(start) >= 1 {
		prepareSHA, _ = artifacts.Put(context.Background(), prepare)
	}
	if candidatePhaseRank(start) >= 2 {
		pendingSHA, _ = artifacts.Put(context.Background(), pending)
	}
	if candidatePhaseRank(start) >= 3 {
		nextSHA, _ = artifacts.Put(context.Background(), nextCheckpoint)
	}
	_ = artifacts.Close()
	now := time.Now().UTC().Truncate(time.Microsecond)
	record, err := finalityanchorjournal.NewRecordV1("operation.command", "idem.command", "commit-bundle", expectedSHA, currentSHA, handoffSHA, now)
	if err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(dir, "journal.json")
	journal, err := finalityanchorjournal.Create(journalPath, uint32(os.Getuid()), record)
	if err != nil {
		t.Fatal(err)
	}
	if candidatePhaseRank(start) >= 1 {
		next, _ := finalityanchorjournal.Next(record, finalityanchorjournal.PhaseRemotePrepared, prepareSHA, "", now)
		record, err = journal.Advance(context.Background(), record, next)
		if err != nil {
			t.Fatal(err)
		}
	}
	if candidatePhaseRank(start) >= 2 {
		next, _ := finalityanchorjournal.Next(record, finalityanchorjournal.PhaseLocalCommitted, pendingSHA, "", now)
		record, err = journal.Advance(context.Background(), record, next)
		if err != nil {
			t.Fatal(err)
		}
	}
	if candidatePhaseRank(start) >= 3 {
		next, _ := finalityanchorjournal.Next(record, finalityanchorjournal.PhaseRemoteFinalized, nextSHA, "", now)
		record, err = journal.Advance(context.Background(), record, next)
		if err != nil {
			t.Fatal(err)
		}
	}
	_ = journal.Close()
	finalPath := filepath.Join(dir, "final-state.json")
	_ = os.WriteFile(finalPath, finalState, 0o600)
	commitOutput, _ := json.Marshal(struct {
		Schema  string          `json:"schema"`
		State   json.RawMessage `json:"state"`
		Handoff json.RawMessage `json:"handoff_receipt"`
	}{"w2cpay.finality-floor-operator-anchored-output.v1", pending, handoff})
	commitPath := filepath.Join(dir, "commit-output.json")
	_ = os.WriteFile(commitPath, commitOutput, 0o600)
	floorPath := filepath.Join(dir, "floor")
	initialFloor := expected
	if candidatePhaseRank(start) >= 2 {
		initialFloor = pending
	}
	if err = os.WriteFile(floorPath, initialFloor, 0o600); err != nil {
		t.Fatal(err)
	}
	script := []byte("#!/bin/sh\nmode=\"$1\"\nshift\nfloor=\"\"\nwhile [ \"$#\" -gt 0 ]; do\n  case \"$1\" in\n    --floor) floor=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\ncase \"$mode\" in\n  commit-v5-*) cp '" + filepath.Join(dir, "pending-state.json") + "' \"$floor\" && cat '" + commitPath + "' ;;\n  finalize-v5|finalize-v5-or-recover) cp '" + finalPath + "' \"$floor\" && cat '" + finalPath + "' ;;\n  *) exit 9 ;;\nesac\n")
	if err = os.WriteFile(filepath.Join(dir, "pending-state.json"), pending, 0o600); err != nil {
		t.Fatal(err)
	}
	operatorPath := filepath.Join(dir, "operator")
	if err = os.WriteFile(operatorPath, script, 0o500); err != nil {
		t.Fatal(err)
	}
	operatorSum := sha256.Sum256(script)
	caPath := filepath.Join(dir, "ca.pem")
	certPath := filepath.Join(dir, "client.pem")
	keyPath := filepath.Join(dir, "client-key.pem")
	caPin := writeProtected(t, caPath, pki.caPEM)
	certPin := writeProtected(t, certPath, pki.clientPEM)
	keyPin := writeProtected(t, keyPath, pki.keyPEM)
	config := candidateConfigV1{Schema: configSchemaV1, Endpoint: "https://witness.example:" + strings.Split(listener.Addr().String(), ":")[1], ServerName: "witness.example", ServerSPKISHA256: pki.pin, RootCAPath: caPath, RootCASHA256: caPin, ClientCertPath: certPath, ClientCertSHA256: certPin, ClientKeyPath: keyPath, ClientKeySHA256: keyPin, RequestTimeoutSeconds: 5, OperatorPath: operatorPath, OperatorSHA256: hex.EncodeToString(operatorSum[:]), OperatorTimeoutSeconds: 5, JournalPath: journalPath, ArtifactDirectory: artifactDir, WorkDirectory: workDir, FloorPath: floorPath, PolicyPath: filepath.Join(dir, "policy"), ReceiptPath: filepath.Join(dir, "receipt"), ChallengePath: filepath.Join(dir, "challenge"), AttestationPath: filepath.Join(dir, "attestation"), PrepareRequestSHA256: prepareRequestSHA}
	if killTarget != "" {
		configRaw, _ := json.Marshal(config)
		configPath := filepath.Join(dir, "candidate-config.json")
		_ = os.WriteFile(configPath, configRaw, 0o600)
		command := exec.Command(os.Args[0], "-test.run=^TestCandidateBoundaryKillHelper$")
		command.Env = append(os.Environ(), "W2CPAY_CANDIDATE_KILL_HELPER=1", "W2CPAY_CANDIDATE_CONFIG="+configPath, "W2CPAY_CANDIDATE_LISTENER="+listener.Addr().String(), "W2CPAY_CANDIDATE_TARGET="+string(killTarget))
		childErr := command.Run()
		var exit *exec.ExitError
		if !errors.As(childErr, &exit) || exit.ExitCode() != 77 {
			t.Fatalf("kill child=%v", childErr)
		}
		check, openErr := finalityanchorjournal.Open(journalPath, uint32(os.Getuid()))
		if openErr != nil {
			t.Fatal(openErr)
		}
		afterKill, loadErr := check.Load(context.Background())
		_ = check.Close()
		if loadErr != nil || afterKill.Phase != start {
			t.Fatalf("crossed boundary phase=%s want=%s err=%v", afterKill.Phase, start, loadErr)
		}
	}
	resolver := resolverFixture(func(context.Context, string, string) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil })
	dialer := dialerFixture(func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", listener.Addr().String())
	})
	var boundaries []finalityanchorjournal.Phase
	final, err := runWithDependencies(context.Background(), config, uint32(os.Getuid()), candidateDependencies{resolver: resolver, dialer: dialer, clock: time.Now, beforeJournalAdvance: func(phase finalityanchorjournal.Phase) { boundaries = append(boundaries, phase) }})
	if err != nil {
		t.Fatal(err)
	}
	if final.Phase != finalityanchorjournal.PhaseLocalFinalized {
		t.Fatalf("phase=%s", final.Phase)
	}
	want := 4 - candidatePhaseRank(start)
	if len(boundaries) != want {
		t.Fatalf("boundaries=%v want=%d", boundaries, want)
	}
}
func TestCandidateCommandRestartFromEveryDurablePhase(t *testing.T) {
	for _, phase := range []finalityanchorjournal.Phase{finalityanchorjournal.PhaseCreated, finalityanchorjournal.PhaseRemotePrepared, finalityanchorjournal.PhaseLocalCommitted, finalityanchorjournal.PhaseRemoteFinalized} {
		t.Run(string(phase), func(t *testing.T) { runCandidateFromPhase(t, phase, "") })
	}
}
func TestCandidateBoundaryKillHelper(t *testing.T) {
	if os.Getenv("W2CPAY_CANDIDATE_KILL_HELPER") != "1" {
		return
	}
	raw, err := os.ReadFile(os.Getenv("W2CPAY_CANDIDATE_CONFIG"))
	if err != nil {
		os.Exit(70)
	}
	var config candidateConfigV1
	if json.Unmarshal(raw, &config) != nil {
		os.Exit(71)
	}
	address := os.Getenv("W2CPAY_CANDIDATE_LISTENER")
	resolver := resolverFixture(func(context.Context, string, string) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil })
	dialer := dialerFixture(func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	})
	target := finalityanchorjournal.Phase(os.Getenv("W2CPAY_CANDIDATE_TARGET"))
	_, err = runWithDependencies(context.Background(), config, uint32(os.Getuid()), candidateDependencies{resolver: resolver, dialer: dialer, clock: time.Now, beforeJournalAdvance: func(phase finalityanchorjournal.Phase) {
		if phase == target {
			os.Exit(77)
		}
	}})
	if err != nil {
		os.Exit(72)
	}
	os.Exit(73)
}
func TestCandidateCommandProcessKillAtEveryJournalBoundary(t *testing.T) {
	cases := []struct{ start, target finalityanchorjournal.Phase }{{finalityanchorjournal.PhaseCreated, finalityanchorjournal.PhaseRemotePrepared}, {finalityanchorjournal.PhaseRemotePrepared, finalityanchorjournal.PhaseLocalCommitted}, {finalityanchorjournal.PhaseLocalCommitted, finalityanchorjournal.PhaseRemoteFinalized}, {finalityanchorjournal.PhaseRemoteFinalized, finalityanchorjournal.PhaseLocalFinalized}}
	for _, test := range cases {
		t.Run(string(test.target), func(t *testing.T) { runCandidateFromPhase(t, test.start, test.target) })
	}
}

func TestCandidateCommandWithReleaseBuiltFloorOperator(t *testing.T) {
	operatorPath := os.Getenv("W2CPAY_RELEASE_FLOOR_OPERATOR")
	if operatorPath == "" {
		t.Skip("release operator missing")
	}
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o700)
	fixture, err := finalityv5fixture.Build(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pki := makeCommandPKI(t)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		request, parseErr := finalityanchorclient.ParseCanonicalRequestV1(raw)
		if parseErr != nil {
			http.Error(w, "request", 400)
			return
		}
		evidence := fixture.NextCheckpointRaw
		if r.URL.Path == "/v1/prepare" {
			evidence = fixture.PrepareRaw
		}
		envelope, _ := finalityanchorworkflow.CanonicalRemoteArtifactV1(evidence)
		response := finalityanchorclient.ResponseV1{Schema: finalityanchorclient.ResponseSchemaV1, RequestID: request.RequestID, Status: "OK", EvidenceSHA256: hashText(string(envelope)), Evidence: envelope}
		encoded, _ := json.Marshal(response)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(encoded)
	})
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pki.server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pki.roots})
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: time.Second}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	defer func() { _ = server.Close(); <-done }()
	artifactDir := filepath.Join(dir, "artifacts")
	workDir := filepath.Join(dir, "work")
	_ = os.Mkdir(artifactDir, 0o700)
	_ = os.Mkdir(workDir, 0o700)
	artifacts, err := finalityanchorartifact.Open(artifactDir, uint32(os.Getuid()))
	if err != nil {
		t.Fatal(err)
	}
	currentSHA, _ := artifacts.Put(context.Background(), fixture.CurrentCheckpointRaw)
	expectedSHA, _ := artifacts.Put(context.Background(), fixture.FloorRaw)
	handoffSHA, _ := artifacts.Put(context.Background(), fixture.HandoffReceiptRaw)
	prepareEvidence := json.RawMessage(`{"operation":"prepare"}`)
	prepareRequest, _ := finalityanchorclient.CanonicalRequestV1(finalityanchorclient.RequestV1{Schema: finalityanchorclient.RequestSchemaV1, RequestID: "operation.release.prepare", IdempotencyKey: "idem.release.prepare", ExpectedCheckpointSHA256: currentSHA, EvidenceSHA256: hashText(string(prepareEvidence)), Evidence: prepareEvidence})
	prepareSHA, _ := artifacts.Put(context.Background(), prepareRequest)
	_ = artifacts.Close()
	now := time.Now().UTC().Truncate(time.Microsecond)
	record, err := finalityanchorjournal.NewRecordV1("operation.release", "idem.release", "commit-bundle", expectedSHA, currentSHA, handoffSHA, now)
	if err != nil {
		t.Fatal(err)
	}
	journalPath := filepath.Join(dir, "journal.json")
	journal, err := finalityanchorjournal.Create(journalPath, uint32(os.Getuid()), record)
	if err != nil {
		t.Fatal(err)
	}
	_ = journal.Close()
	operatorRaw, err := os.ReadFile(operatorPath)
	if err != nil {
		t.Fatal(err)
	}
	operatorSum := sha256.Sum256(operatorRaw)
	caPath := filepath.Join(dir, "ca.pem")
	certPath := filepath.Join(dir, "client.pem")
	keyPath := filepath.Join(dir, "client-key.pem")
	caPin := writeProtected(t, caPath, pki.caPEM)
	certPin := writeProtected(t, certPath, pki.clientPEM)
	keyPin := writeProtected(t, keyPath, pki.keyPEM)
	config := candidateConfigV1{Schema: configSchemaV1, Endpoint: "https://witness.example:" + strings.Split(listener.Addr().String(), ":")[1], ServerName: "witness.example", ServerSPKISHA256: pki.pin, RootCAPath: caPath, RootCASHA256: caPin, ClientCertPath: certPath, ClientCertSHA256: certPin, ClientKeyPath: keyPath, ClientKeySHA256: keyPin, RequestTimeoutSeconds: 5, OperatorPath: operatorPath, OperatorSHA256: hex.EncodeToString(operatorSum[:]), OperatorTimeoutSeconds: 10, JournalPath: journalPath, ArtifactDirectory: artifactDir, WorkDirectory: workDir, FloorPath: fixture.FloorPath, PolicyPath: fixture.PolicyPath, ReceiptPath: fixture.ReceiptPath, ChallengePath: fixture.ChallengePath, AttestationPath: fixture.AttestationPath, PrepareRequestSHA256: prepareSHA}
	resolver := resolverFixture(func(context.Context, string, string) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil })
	dialer := dialerFixture(func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, listener.Addr().String())
	})
	pendingState, err := finalitytrustfloor.ParseCanonicalStateV5(fixture.NextFloorRaw)
	if err != nil {
		t.Fatal(err)
	}
	pendingState.AnchorCheckpointSHA256 = hashText(string(fixture.CurrentCheckpointRaw))
	pendingState.PendingPrepareSHA256 = hashText(string(fixture.PrepareRaw))
	pendingRaw, err := finalitytrustfloor.CanonicalStateV5(pendingState)
	if err != nil {
		t.Fatal(err)
	}
	var writeBeforeJournalErr error
	assertPersisted := func(want []byte) {
		if writeBeforeJournalErr != nil {
			return
		}
		store, openErr := finalitytrustfloor.Open(fixture.FloorPath, uint32(os.Getuid()))
		if openErr != nil {
			writeBeforeJournalErr = openErr
			return
		}
		state, loadErr := store.LoadV5(context.Background())
		_ = store.Close()
		if loadErr != nil {
			writeBeforeJournalErr = loadErr
			return
		}
		raw, canonicalErr := finalitytrustfloor.CanonicalStateV5(state)
		if canonicalErr != nil {
			writeBeforeJournalErr = canonicalErr
			return
		}
		if !bytes.Equal(raw, want) {
			writeBeforeJournalErr = errors.New("operator stdout preceded protected Floor write")
		}
	}
	final, err := runWithDependencies(context.Background(), config, uint32(os.Getuid()), candidateDependencies{resolver: resolver, dialer: dialer, clock: time.Now, beforeJournalAdvance: func(phase finalityanchorjournal.Phase) {
		switch phase {
		case finalityanchorjournal.PhaseLocalCommitted:
			assertPersisted(pendingRaw)
		case finalityanchorjournal.PhaseLocalFinalized:
			assertPersisted(fixture.NextFloorRaw)
		}
	}})
	if err != nil {
		t.Fatal(err)
	}
	if writeBeforeJournalErr != nil {
		t.Fatal(writeBeforeJournalErr)
	}
	if final.Phase != finalityanchorjournal.PhaseLocalFinalized {
		t.Fatalf("phase=%s", final.Phase)
	}
}
