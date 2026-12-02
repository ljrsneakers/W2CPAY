//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorartifact"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorclient"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorjournal"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorlocaloperator"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchoroperatorclient"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorrecovery"
	"github.com/w2cpay/w2c-crypto-pay/internal/finalityanchorworkflow"
)

const configSchemaV1 = "w2cpay.finality-anchor-recovery-candidate-config.v1"
const maximumConfig = 32 << 10

type candidateConfigV1 struct {
	Schema                 string `json:"schema"`
	Endpoint               string `json:"endpoint"`
	ServerName             string `json:"server_name"`
	ServerSPKISHA256       string `json:"server_spki_sha256"`
	RootCAPath             string `json:"root_ca_path"`
	RootCASHA256           string `json:"root_ca_sha256"`
	ClientCertPath         string `json:"client_cert_path"`
	ClientCertSHA256       string `json:"client_cert_sha256"`
	ClientKeyPath          string `json:"client_key_path"`
	ClientKeySHA256        string `json:"client_key_sha256"`
	RequestTimeoutSeconds  uint64 `json:"request_timeout_seconds"`
	OperatorPath           string `json:"operator_path"`
	OperatorSHA256         string `json:"operator_sha256"`
	OperatorTimeoutSeconds uint64 `json:"operator_timeout_seconds"`
	JournalPath            string `json:"journal_path"`
	ArtifactDirectory      string `json:"artifact_directory"`
	WorkDirectory          string `json:"work_directory"`
	FloorPath              string `json:"floor_path"`
	PolicyPath             string `json:"policy_path"`
	ReceiptPath            string `json:"receipt_path"`
	ChallengePath          string `json:"challenge_path"`
	AttestationPath        string `json:"attestation_path"`
	PrepareRequestSHA256   string `json:"prepare_request_sha256"`
}
type cliFailure struct {
	class string
	exit  int
}
type systemResolver struct{ resolver *net.Resolver }

func (r systemResolver) LookupNetIP(ctx context.Context, network, host string) ([]net.IP, error) {
	values, err := r.resolver.LookupNetIP(ctx, network, host)
	if err != nil {
		return nil, err
	}
	result := make([]net.IP, 0, len(values))
	for _, value := range values {
		result = append(result, net.IP(append([]byte(nil), value.AsSlice()...)))
	}
	return result, nil
}

type candidateDependencies struct {
	resolver             finalityanchorclient.Resolver
	dialer               finalityanchorclient.Dialer
	clock                func() time.Time
	beforeJournalAdvance func(finalityanchorjournal.Phase)
}
type boundaryJournal struct {
	base   *finalityanchorjournal.Store
	before func(finalityanchorjournal.Phase)
}

func (j boundaryJournal) Load(ctx context.Context) (finalityanchorjournal.RecordV1, error) {
	return j.base.Load(ctx)
}
func (j boundaryJournal) Advance(ctx context.Context, current, next finalityanchorjournal.RecordV1) (finalityanchorjournal.RecordV1, error) {
	if j.before != nil {
		j.before(next.Phase)
	}
	return j.base.Advance(ctx, current, next)
}

func (e *cliFailure) Error() string { return e.class }
func main()                         { os.Exit(realMain(os.Args[1:], os.Stdout, os.Stderr)) }
func realMain(args []string, stdout, stderr io.Writer) (exit int) {
	defer func() {
		if recover() != nil {
			exit = emit(stderr, "ANCHOR_CANDIDATE_INTERNAL", 187)
		}
	}()
	fs := flag.NewFlagSet("finality-anchor-recovery-candidate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "", "")
	uidText := fs.String("uid", "", "")
	if !exactFlags(args) || fs.Parse(args) != nil || fs.NArg() != 0 {
		return emit(stderr, "ANCHOR_CANDIDATE_USAGE_INVALID", 183)
	}
	uid64, err := strconv.ParseUint(*uidText, 10, 32)
	if err != nil {
		return emit(stderr, "ANCHOR_CANDIDATE_USAGE_INVALID", 183)
	}
	uid := uint32(uid64)
	configRaw, err := readProtected(*configPath, uid, maximumConfig, "")
	if err != nil {
		return emitError(stderr, err)
	}
	config, err := parseConfig(configRaw)
	if err != nil {
		return emitError(stderr, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(config.RequestTimeoutSeconds+config.OperatorTimeoutSeconds+30)*time.Second)
	defer cancel()
	record, err := run(ctx, config, uid)
	if err != nil {
		return emitError(stderr, err)
	}
	raw, err := finalityanchorjournal.CanonicalRecordV1(record)
	if err != nil {
		return emitError(stderr, err)
	}
	if n, werr := stdout.Write(append(raw, '\n')); werr != nil || n != len(raw)+1 {
		return emit(stderr, "ANCHOR_CANDIDATE_OUTPUT_FAILED", 186)
	}
	return 0
}
func run(ctx context.Context, c candidateConfigV1, uid uint32) (finalityanchorjournal.RecordV1, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: -1}
	return runWithDependencies(ctx, c, uid, candidateDependencies{resolver: systemResolver{resolver: net.DefaultResolver}, dialer: dialer, clock: time.Now})
}
func runWithDependencies(ctx context.Context, c candidateConfigV1, uid uint32, dependencies candidateDependencies) (finalityanchorjournal.RecordV1, error) {
	if dependencies.resolver == nil || dependencies.dialer == nil || dependencies.clock == nil {
		return finalityanchorjournal.RecordV1{}, &cliFailure{"ANCHOR_CANDIDATE_CONFIG_INVALID", 183}
	}
	caRaw, err := readProtected(c.RootCAPath, uid, 256<<10, c.RootCASHA256)
	if err != nil {
		return finalityanchorjournal.RecordV1{}, err
	}
	certRaw, err := readProtected(c.ClientCertPath, uid, 256<<10, c.ClientCertSHA256)
	if err != nil {
		return finalityanchorjournal.RecordV1{}, err
	}
	keyRaw, err := readProtected(c.ClientKeyPath, uid, 256<<10, c.ClientKeySHA256)
	if err != nil {
		return finalityanchorjournal.RecordV1{}, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caRaw) {
		return finalityanchorjournal.RecordV1{}, &cliFailure{"ANCHOR_CANDIDATE_CREDENTIAL_INVALID", 184}
	}
	certificate, err := tls.X509KeyPair(certRaw, keyRaw)
	if err != nil {
		return finalityanchorjournal.RecordV1{}, &cliFailure{"ANCHOR_CANDIDATE_CREDENTIAL_INVALID", 184}
	}
	client, err := finalityanchorclient.New(finalityanchorclient.Config{Endpoint: c.Endpoint, ServerName: c.ServerName, ServerSPKISHA256: c.ServerSPKISHA256, RootCAs: pool, ClientCertificate: certificate, Resolver: dependencies.resolver, Dialer: dependencies.dialer, Timeout: time.Duration(c.RequestTimeoutSeconds) * time.Second})
	if err != nil {
		return finalityanchorjournal.RecordV1{}, err
	}
	coordinator, err := finalityanchorrecovery.New(client)
	if err != nil {
		return finalityanchorjournal.RecordV1{}, err
	}
	remote, err := finalityanchorworkflow.NewRecoveryRemote(coordinator)
	if err != nil {
		return finalityanchorjournal.RecordV1{}, err
	}
	journal, err := finalityanchorjournal.Open(c.JournalPath, uid)
	if err != nil {
		return finalityanchorjournal.RecordV1{}, err
	}
	defer journal.Close()
	artifacts, err := finalityanchorartifact.Open(c.ArtifactDirectory, uid)
	if err != nil {
		return finalityanchorjournal.RecordV1{}, err
	}
	defer artifacts.Close()
	operator, err := finalityanchoroperatorclient.New(finalityanchoroperatorclient.Config{Executable: c.OperatorPath, SHA256: c.OperatorSHA256, UID: uid, Timeout: time.Duration(c.OperatorTimeoutSeconds) * time.Second})
	if err != nil {
		return finalityanchorjournal.RecordV1{}, err
	}
	local, err := finalityanchorlocaloperator.New(operator, journal, artifacts, finalityanchorlocaloperator.Config{Floor: c.FloorPath, Policy: c.PolicyPath, Receipt: c.ReceiptPath, Challenge: c.ChallengePath, Attestation: c.AttestationPath, WorkDirectory: c.WorkDirectory, UID: uid})
	if err != nil {
		return finalityanchorjournal.RecordV1{}, err
	}
	defer local.Close()
	var workflowJournal finalityanchorworkflow.Journal = journal
	if dependencies.beforeJournalAdvance != nil {
		workflowJournal = boundaryJournal{base: journal, before: dependencies.beforeJournalAdvance}
	}
	workflow, err := finalityanchorworkflow.New(workflowJournal, artifacts, remote, local, finalityanchorworkflow.CanonicalFinalizeBuilder{}, finalityanchorworkflow.Config{PrepareRequestSHA256: c.PrepareRequestSHA256, Clock: func() time.Time { return dependencies.clock().UTC().Truncate(time.Microsecond) }})
	if err != nil {
		return finalityanchorjournal.RecordV1{}, err
	}
	return workflow.Run(ctx)
}
func parseConfig(raw []byte) (candidateConfigV1, error) {
	var value candidateConfigV1
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if len(raw) == 0 || len(raw) > maximumConfig || decoder.Decode(&value) != nil {
		return value, &cliFailure{"ANCHOR_CANDIDATE_CONFIG_INVALID", 183}
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return value, &cliFailure{"ANCHOR_CANDIDATE_CONFIG_INVALID", 183}
	}
	canonical, err := json.Marshal(value)
	paths := []string{value.RootCAPath, value.ClientCertPath, value.ClientKeyPath, value.OperatorPath, value.JournalPath, value.ArtifactDirectory, value.WorkDirectory, value.FloorPath, value.PolicyPath, value.ReceiptPath, value.ChallengePath, value.AttestationPath}
	if err != nil || !bytes.Equal(raw, canonical) || value.Schema != configSchemaV1 || !allPaths(paths...) || !allDigests(value.ServerSPKISHA256, value.RootCASHA256, value.ClientCertSHA256, value.ClientKeySHA256, value.OperatorSHA256, value.PrepareRequestSHA256) || value.RequestTimeoutSeconds < 1 || value.RequestTimeoutSeconds > 30 || value.OperatorTimeoutSeconds < 1 || value.OperatorTimeoutSeconds > 120 {
		return value, &cliFailure{"ANCHOR_CANDIDATE_CONFIG_INVALID", 183}
	}
	return value, nil
}
func readProtected(path string, uid uint32, limit int, pin string) ([]byte, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, &cliFailure{"ANCHOR_CANDIDATE_PROTECTED_INPUT_INVALID", 185}
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, &cliFailure{"ANCHOR_CANDIDATE_PROTECTED_INPUT_INVALID", 185}
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || stat.Uid != uid || info.Mode().Perm() != 0o600 {
		return nil, &cliFailure{"ANCHOR_CANDIDATE_PROTECTED_INPUT_INVALID", 185}
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, &cliFailure{"ANCHOR_CANDIDATE_PROTECTED_INPUT_INVALID", 185}
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, int64(limit+1)))
	if err != nil || len(raw) == 0 || len(raw) > limit {
		return nil, &cliFailure{"ANCHOR_CANDIDATE_PROTECTED_INPUT_INVALID", 185}
	}
	after, err := file.Stat()
	if err != nil || !os.SameFile(info, after) {
		return nil, &cliFailure{"ANCHOR_CANDIDATE_PROTECTED_INPUT_INVALID", 185}
	}
	if pin != "" {
		sum := sha256.Sum256(raw)
		actual := hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(actual), []byte(pin)) != 1 {
			return nil, &cliFailure{"ANCHOR_CANDIDATE_PROTECTED_INPUT_INVALID", 185}
		}
	}
	return raw, nil
}
func exactFlags(args []string) bool {
	if len(args) != 4 {
		return false
	}
	seen := map[string]bool{}
	for i := 0; i < len(args); i += 2 {
		if args[i] != "--config" && args[i] != "--uid" || seen[args[i]] {
			return false
		}
		seen[args[i]] = true
	}
	return seen["--config"] && seen["--uid"]
}
func allPaths(v ...string) bool {
	for _, p := range v {
		if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return false
		}
	}
	return true
}
func allDigests(v ...string) bool {
	for _, d := range v {
		if len(d) != 64 {
			return false
		}
		for _, r := range d {
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
				return false
			}
		}
	}
	return true
}
func emit(w io.Writer, class string, code int) int { _, _ = fmt.Fprintln(w, class); return code }
func emitError(w io.Writer, err error) int {
	var cli *cliFailure
	if errors.As(err, &cli) {
		return emit(w, cli.class, cli.exit)
	}
	var artifact *finalityanchorartifact.Failure
	if errors.As(err, &artifact) {
		return emit(w, err.Error(), artifact.Class.ExitCode())
	}
	var journal *finalityanchorjournal.Failure
	if errors.As(err, &journal) {
		return emit(w, err.Error(), journal.Class.ExitCode())
	}
	var recovery *finalityanchorrecovery.Failure
	if errors.As(err, &recovery) {
		return emit(w, err.Error(), recovery.Class.ExitCode())
	}
	var workflow *finalityanchorworkflow.Failure
	if errors.As(err, &workflow) {
		return emit(w, err.Error(), workflow.Class.ExitCode())
	}
	var operator *finalityanchoroperatorclient.Failure
	if errors.As(err, &operator) {
		return emit(w, err.Error(), operator.Class.ExitCode())
	}
	var local *finalityanchorlocaloperator.Failure
	if errors.As(err, &local) {
		return emit(w, err.Error(), local.Class.ExitCode())
	}
	var client *finalityanchorclient.Failure
	if errors.As(err, &client) {
		return emit(w, err.Error(), 184)
	}
	return emit(w, "ANCHOR_CANDIDATE_INTERNAL", 187)
}
