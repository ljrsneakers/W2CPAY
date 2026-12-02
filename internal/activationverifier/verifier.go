package activationverifier

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const DefaultDSNFile = "/run/w2cpay-secrets/activation_verifier_dsn"

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type Input struct {
	AttestationID                   string
	RequestDigest, TestReportDigest [sha256.Size]byte
}
type Result struct {
	Status                      string `json:"status"`
	AttestationID               string `json:"attestation_id"`
	RequestID                   string `json:"request_id"`
	RequestFingerprintSHA256    string `json:"request_fingerprint_sha256"`
	SecurityApprovalID          string `json:"security_approval_id"`
	OperationsApprovalID        string `json:"operations_approval_id"`
	ValidUntil                  string `json:"valid_until"`
	ProviderGroupAID            string `json:"provider_group_a_id"`
	ProviderManifestAID         string `json:"provider_manifest_a_id"`
	ProviderGroupAConfigVersion int32  `json:"provider_group_a_config_version"`
	ProviderGroupBID            string `json:"provider_group_b_id"`
	ProviderManifestBID         string `json:"provider_manifest_b_id"`
	ProviderGroupBConfigVersion int32  `json:"provider_group_b_config_version"`
}

func ParseInput(attestation, requestDigest, testDigest string) (Input, error) {
	if !uuidPattern.MatchString(attestation) {
		return Input{}, errors.New("invalid attestation id")
	}
	var in Input
	in.AttestationID = attestation
	for value, target := range map[string]*[32]byte{requestDigest: &in.RequestDigest, testDigest: &in.TestReportDigest} {
		if len(value) != 64 || strings.ToLower(value) != value {
			return Input{}, errors.New("invalid digest")
		}
		decoded, err := hex.DecodeString(value)
		if err != nil || len(decoded) != 32 {
			return Input{}, errors.New("invalid digest")
		}
		copy(target[:], decoded)
	}
	return in, nil
}

func ReadPrivateDSN(path string) ([]byte, error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("DSN file path must be absolute and clean")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("inspect DSN file")
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("DSN file must be private and regular")
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return nil, errors.New("DSN file must not traverse symbolic links")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("read DSN file")
	}
	if len(data) < 16 || len(data) > 4096 || strings.TrimSpace(string(data)) != string(data) || strings.ContainsAny(string(data), "\r\n\x00") {
		wipe(data)
		return nil, errors.New("invalid DSN file")
	}
	return data, nil
}

func Verify(ctx context.Context, dsn []byte, input Input) (Result, error) {
	if ctx == nil || len(dsn) == 0 || !uuidPattern.MatchString(input.AttestationID) {
		return Result{}, errors.New("invalid verifier input")
	}
	config, err := pgxpool.ParseConfig(string(dsn))
	if err != nil {
		return Result{}, errors.New("invalid verifier database configuration")
	}
	config.MaxConns = 1
	config.MinConns = 0
	config.ConnConfig.ConnectTimeout = 5 * time.Second
	config.ConnConfig.RuntimeParams["application_name"] = "w2cpay/activation-verifier"
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return Result{}, errors.New("activation verifier database unavailable")
	}
	defer pool.Close()
	var prepared int
	var session, current string
	var member bool
	if err = pool.QueryRow(ctx, `SELECT current_setting('max_prepared_transactions')::integer,session_user::text,current_user::text,pg_has_role(session_user,'w2cpay_activation_verifier','MEMBER')`).Scan(&prepared, &session, &current, &member); err != nil || prepared != 0 || session == "" || session != current || !member {
		return Result{}, errors.New("activation verifier database boundary rejected")
	}
	rows, err := pool.Query(ctx, `SELECT result_attestation_id::text,result_request_id::text,result_request_fingerprint_sha256,result_security_approval_id::text,result_operations_approval_id::text,result_valid_until,result_provider_group_a_id::text,result_provider_manifest_a_id::text,result_provider_group_a_config_version,result_provider_group_b_id::text,result_provider_manifest_b_id::text,result_provider_group_b_config_version FROM chain.verify_production_activation_v1($1::uuid,$2::bytea,$3::bytea)`, input.AttestationID, input.RequestDigest[:], input.TestReportDigest[:])
	if err != nil {
		return Result{}, errors.New("production activation verification rejected")
	}
	defer rows.Close()
	if !rows.Next() {
		return Result{}, errors.New("production activation verification returned no row")
	}
	var out Result
	var returnedDigest []byte
	var validUntil time.Time
	if err = rows.Scan(&out.AttestationID, &out.RequestID, &returnedDigest, &out.SecurityApprovalID, &out.OperationsApprovalID, &validUntil, &out.ProviderGroupAID, &out.ProviderManifestAID, &out.ProviderGroupAConfigVersion, &out.ProviderGroupBID, &out.ProviderManifestBID, &out.ProviderGroupBConfigVersion); err != nil {
		return Result{}, errors.New("invalid production activation response")
	}
	if rows.Next() {
		return Result{}, errors.New("production activation verification returned multiple rows")
	}
	if err = rows.Err(); err != nil {
		return Result{}, errors.New("production activation verification stream failed")
	}
	if out.AttestationID != input.AttestationID || len(returnedDigest) != 32 || !equal(returnedDigest, input.RequestDigest[:]) || !allUUID(out.AttestationID, out.RequestID, out.SecurityApprovalID, out.OperationsApprovalID, out.ProviderGroupAID, out.ProviderManifestAID, out.ProviderGroupBID, out.ProviderManifestBID) || out.ProviderGroupAConfigVersion < 1 || out.ProviderGroupBConfigVersion < 1 || !validUntil.After(time.Now()) {
		return Result{}, errors.New("invalid production activation contract")
	}
	out.Status = "VERIFIED"
	out.RequestFingerprintSHA256 = hex.EncodeToString(returnedDigest)
	out.ValidUntil = validUntil.UTC().Format(time.RFC3339Nano)
	return out, nil
}
func MarshalCanonical(result Result) ([]byte, error) {
	if result.Status != "VERIFIED" {
		return nil, errors.New("unverified activation result")
	}
	return json.Marshal(result)
}
func allUUID(values ...string) bool {
	for _, v := range values {
		if !uuidPattern.MatchString(v) {
			return false
		}
	}
	return true
}
func equal(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var x byte
	for i := range a {
		x |= a[i] ^ b[i]
	}
	return x == 0
}
func wipe(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
func RedactedError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("activation verification failed")
}
