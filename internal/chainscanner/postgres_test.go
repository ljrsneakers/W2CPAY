package chainscanner

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

type scannerPGQueryer struct {
	rows postgresRows
	row  postgresRow

	querySQL  string
	queryArgs []any
	rowSQL    string
	rowArgs   []any
}

func (queryer *scannerPGQueryer) Query(
	_ context.Context,
	query string,
	arguments ...any,
) (postgresRows, error) {
	queryer.querySQL = query
	queryer.queryArgs = append([]any(nil), arguments...)
	return queryer.rows, nil
}

func (queryer *scannerPGQueryer) QueryRow(
	_ context.Context,
	query string,
	arguments ...any,
) postgresRow {
	queryer.rowSQL = query
	queryer.rowArgs = append([]any(nil), arguments...)
	return queryer.row
}

type scannerPGRows struct {
	values [][]any
	index  int
	err    error
	closed bool
}

func (rows *scannerPGRows) Next() bool {
	if rows.index >= len(rows.values) {
		return false
	}
	rows.index++
	return true
}

func (rows *scannerPGRows) Scan(destinations ...any) error {
	if rows.index < 1 || rows.index > len(rows.values) {
		return errors.New("scan without current row")
	}
	return scannerAssign(rows.values[rows.index-1], destinations)
}

func (rows *scannerPGRows) Err() error {
	return rows.err
}

func (rows *scannerPGRows) Close() {
	rows.closed = true
}

type scannerPGRow struct {
	values []any
	err    error
}

func (row scannerPGRow) Scan(destinations ...any) error {
	if row.err != nil {
		return row.err
	}
	return scannerAssign(row.values, destinations)
}

func scannerAssign(values []any, destinations []any) error {
	if len(values) != len(destinations) {
		return errors.New("scan arity mismatch")
	}
	for index, value := range values {
		destination := reflect.ValueOf(destinations[index])
		if destination.Kind() != reflect.Pointer ||
			destination.IsNil() {
			return errors.New("invalid scan destination")
		}
		target := destination.Elem()
		if value == nil {
			target.SetZero()
			continue
		}
		source := reflect.ValueOf(value)
		if target.Kind() == reflect.Pointer {
			element := reflect.New(target.Type().Elem())
			if !source.Type().AssignableTo(element.Elem().Type()) {
				return errors.New("incompatible nullable scan value")
			}
			element.Elem().Set(source)
			target.Set(element)
			continue
		}
		if !source.Type().AssignableTo(target.Type()) {
			return errors.New("incompatible scan value")
		}
		target.Set(source)
	}
	return nil
}

func TestPostgresRepositoryUsesOnlyNarrowCapabilityFunctions(
	t *testing.T,
) {
	directDML := regexp.MustCompile(
		`(?i)\b(INSERT|UPDATE|DELETE|MERGE|TRUNCATE)\b`,
	)
	protectedTables := regexp.MustCompile(
		`(?i)\b(blockchain_transactions|payment_allocations|invoices)\b`,
	)
	statements := map[string]struct {
		sql      string
		function string
	}{
		"claim": {
			sql:      claimWindowSQL,
			function: "chain.claim_tron_discovery_window_v1(",
		},
		"targets": {
			sql:      listTargetsSQL,
			function: "chain.list_tron_discovery_targets_v1(",
		},
		"commit": {
			sql:      commitWindowSQL,
			function: "chain.commit_tron_discovery_window_v1(",
		},
		"fail": {
			sql:      failWindowSQL,
			function: "chain.fail_tron_discovery_window_v1(",
		},
	}
	for name, statement := range statements {
		t.Run(name, func(t *testing.T) {
			if directDML.MatchString(statement.sql) {
				t.Fatalf("repository contains direct DML: %s", statement.sql)
			}
			if protectedTables.MatchString(statement.sql) {
				t.Fatalf(
					"repository directly names protected tables: %s",
					statement.sql,
				)
			}
			if !strings.Contains(statement.sql, statement.function) ||
				strings.Count(statement.sql, "FROM chain.") != 1 {
				t.Fatalf(
					"repository does not use exactly one narrow function: %s",
					statement.sql,
				)
			}
		})
	}
}

func TestScannerNameMatchesUniqueMigrationContract(t *testing.T) {
	_, sourceFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("test source path is unavailable")
	}
	migrationPath := filepath.Join(
		filepath.Dir(sourceFile),
		"..",
		"..",
		"migrations",
		"000026_tron_shadow_discovery.up.sql",
	)
	document, err := os.ReadFile(migrationPath)
	if err != nil {
		t.Fatalf("read discovery migration: %v", err)
	}
	contractPattern := regexp.MustCompile(
		`'(TRON_USDT_[A-Z0-9_]+)'`,
	)
	matches := contractPattern.FindAllSubmatch(document, -1)
	contracts := make(map[string]struct{}, len(matches))
	for _, match := range matches {
		contracts[string(match[1])] = struct{}{}
	}
	if len(contracts) != 1 {
		t.Fatalf(
			"migration contains ambiguous scanner contracts: %v",
			contracts,
		)
	}
	if _, present := contracts[ScannerNameTRONUSDTMainnet]; !present {
		t.Fatalf(
			"Go scanner %q does not match migration contract %v",
			ScannerNameTRONUSDTMainnet,
			contracts,
		)
	}
	quotedContract := "'" + ScannerNameTRONUSDTMainnet + "'"
	if !strings.Contains(
		string(document),
		"scanner_name = "+quotedContract,
	) || !strings.Contains(
		string(document),
		"p_scanner_name <> "+quotedContract,
	) {
		t.Fatalf(
			"migration does not enforce scanner contract %q at both table and claim boundaries",
			ScannerNameTRONUSDTMainnet,
		)
	}
}

func TestPostgresRepositoryCommitSerializesMoneyAndHeightsAsStrings(
	t *testing.T,
) {
	claim := validScannerClaim(1)
	batch := validScannerBatch(t, claim)
	result := committedScannerResult(claim, batch)
	queryer := &scannerPGQueryer{
		row: scannerPGRow{values: []any{
			result.Status,
			*result.CursorID,
			*result.LeaseGeneration,
			*result.InsertedTransactionCount,
			*result.ReplayedTransactionCount,
			*result.InitializedProbeCount,
			int64(*result.NextBlockNumber),
			append([]byte(nil), result.BatchFingerprintSHA256...),
		}},
	}
	repository, err := newPostgresRepository(queryer)
	if err != nil {
		t.Fatal(err)
	}

	got, err := repository.Commit(
		context.Background(),
		claim,
		batch,
	)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "COMMITTED" ||
		queryer.rowSQL != commitWindowSQL ||
		len(queryer.rowArgs) != 17 {
		t.Fatalf(
			"unexpected Commit() result/query: %+v %q %v",
			got,
			queryer.rowSQL,
			queryer.rowArgs,
		)
	}
	for _, argumentIndex := range []int{11, 12, 13, 14} {
		if _, ok := queryer.rowArgs[argumentIndex].(int64); !ok {
			t.Fatalf(
				"bigint argument %d uses unsafe Go carrier %T",
				argumentIndex+1,
				queryer.rowArgs[argumentIndex],
			)
		}
	}
	manifestJSON, manifestOK := queryer.rowArgs[15].(string)
	eventsJSON, eventsOK := queryer.rowArgs[16].(string)
	if !manifestOK || !eventsOK {
		t.Fatalf(
			"JSON arguments are not strings: %T %T",
			queryer.rowArgs[15],
			queryer.rowArgs[16],
		)
	}
	var manifest []map[string]json.RawMessage
	if err := json.Unmarshal([]byte(manifestJSON), &manifest); err != nil {
		t.Fatalf("manifest JSON: %v", err)
	}
	if len(manifest) != 1 {
		t.Fatalf("manifest = %s", manifestJSON)
	}
	assertScannerJSONString(
		t,
		manifest[0],
		"block_number",
		"100",
	)
	assertScannerJSONString(t, manifest[0], "page_count", "1")
	assertScannerJSONString(t, manifest[0], "receipt_count", "1")

	var events []map[string]json.RawMessage
	if err := json.Unmarshal([]byte(eventsJSON), &events); err != nil {
		t.Fatalf("events JSON: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("events = %s", eventsJSON)
	}
	assertScannerJSONString(t, events[0], "block_number", "100")
	assertScannerJSONString(t, events[0], "event_index", "0")
	assertScannerJSONString(t, events[0], "amount_atomic", "1000000")
	if _, present := events[0]["amount_decimal"]; present {
		t.Fatal("database evidence unexpectedly contains a decimal float carrier")
	}
}

func TestPostgresRepositoryAcceptsExactRejectedCommitContract(
	t *testing.T,
) {
	claim := validScannerClaim(1)
	batch := validScannerBatch(t, claim)
	tests := map[string]struct {
		fingerprint []byte
	}{
		"CONFLICT": {
			fingerprint: scannerDigestSlice(0xc1),
		},
		"STALE_LEASE":      {},
		"STALE_CONFIG":     {},
		"INVALID_ARGUMENT": {},
	}
	for status, test := range tests {
		t.Run(status, func(t *testing.T) {
			queryer := &scannerPGQueryer{
				row: scannerPGRow{values: []any{
					status,
					claim.CursorID,
					claim.LeaseGeneration,
					int32(0),
					int32(0),
					int32(0),
					nil,
					test.fingerprint,
				}},
			}
			repository, err := newPostgresRepository(queryer)
			if err != nil {
				t.Fatal(err)
			}
			result, err := repository.Commit(
				context.Background(),
				claim,
				batch,
			)
			if err != nil {
				t.Fatalf("Commit() rejected %s contract: %v", status, err)
			}
			if result.Status != status ||
				result.InsertedTransactionCount == nil ||
				*result.InsertedTransactionCount != 0 ||
				result.ReplayedTransactionCount == nil ||
				*result.ReplayedTransactionCount != 0 ||
				result.InitializedProbeCount == nil ||
				*result.InitializedProbeCount != 0 ||
				result.NextBlockNumber != nil ||
				(status == "CONFLICT" &&
					len(result.BatchFingerprintSHA256) != 32) ||
				(status != "CONFLICT" &&
					len(result.BatchFingerprintSHA256) != 0) {
				t.Fatalf(
					"unexpected rejected result for %s: %+v",
					status,
					result,
				)
			}
		})
	}
}

func TestPostgresRepositoryCallsExactClaimTargetAndFailFunctions(
	t *testing.T,
) {
	claim := validScannerClaim(1)
	claimRows := &scannerPGRows{
		values: [][]any{scannerClaimValues(claim)},
	}
	claimQueryer := &scannerPGQueryer{rows: claimRows}
	repository, err := newPostgresRepository(claimQueryer)
	if err != nil {
		t.Fatal(err)
	}
	gotClaim, err := repository.Claim(
		context.Background(),
		claim.ScannerName,
		claim.LeaseOwner,
		5,
		1,
	)
	if err != nil || gotClaim == nil ||
		gotClaim.CursorID != claim.CursorID ||
		claimQueryer.querySQL != claimWindowSQL ||
		len(claimQueryer.queryArgs) != 4 ||
		!claimRows.closed {
		t.Fatalf(
			"Claim() = %+v, %v query=%q args=%v closed=%v",
			gotClaim,
			err,
			claimQueryer.querySQL,
			claimQueryer.queryArgs,
			claimRows.closed,
		)
	}

	target := validScannerTarget(t, 0x01, 60)
	targetRows := &scannerPGRows{values: [][]any{{
		target.WalletID,
		target.Address,
		append([]byte(nil), target.AddressCanonical[:]...),
		target.WalletVersion,
	}}}
	targetQueryer := &scannerPGQueryer{rows: targetRows}
	repository, err = newPostgresRepository(targetQueryer)
	if err != nil {
		t.Fatal(err)
	}
	targets, err := repository.ListTargets(
		context.Background(),
		claim.ChainAssetID,
	)
	if err != nil || len(targets) != 1 ||
		targets[0] != target ||
		targetQueryer.querySQL != listTargetsSQL ||
		len(targetQueryer.queryArgs) != 1 ||
		!targetRows.closed {
		t.Fatalf(
			"ListTargets() = %+v, %v query=%q args=%v closed=%v",
			targets,
			err,
			targetQueryer.querySQL,
			targetQueryer.queryArgs,
			targetRows.closed,
		)
	}

	failed := failedScannerResult(claim)
	failQueryer := &scannerPGQueryer{
		row: scannerPGRow{values: []any{
			failed.Status,
			*failed.CursorID,
			*failed.LeaseGeneration,
			*failed.ConsecutiveFailures,
			*failed.NextClaimAt,
		}},
	}
	repository, err = newPostgresRepository(failQueryer)
	if err != nil {
		t.Fatal(err)
	}
	gotFailure, err := repository.Fail(
		context.Background(),
		claim,
		Failure{
			Code:       "PROVIDER_NETWORK",
			RetryAfter: 1500 * time.Millisecond,
		},
	)
	if err != nil ||
		gotFailure.Status != "FAILED" ||
		failQueryer.rowSQL != failWindowSQL ||
		len(failQueryer.rowArgs) != 5 ||
		failQueryer.rowArgs[4] != 2 {
		t.Fatalf(
			"Fail() = %+v, %v query=%q args=%v",
			gotFailure,
			err,
			failQueryer.rowSQL,
			failQueryer.rowArgs,
		)
	}
}

func TestPostgresRepositoryAcceptsZeroFailuresOnlyForFreshCaughtUpCursor(
	t *testing.T,
) {
	claim := validScannerClaim(1)
	nextClaimAt := scannerFixtureNow.Add(time.Second)
	tests := map[string]struct {
		code    string
		wantErr error
	}{
		"head not ready": {
			code: "HEAD_NOT_READY",
		},
		"provider failure": {
			code:    "PROVIDER_NETWORK",
			wantErr: ErrInvalidContract,
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			queryer := &scannerPGQueryer{
				row: scannerPGRow{values: []any{
					"FAILED",
					claim.CursorID,
					claim.LeaseGeneration,
					int32(0),
					nextClaimAt,
				}},
			}
			repository, err := newPostgresRepository(queryer)
			if err != nil {
				t.Fatal(err)
			}
			result, err := repository.Fail(
				context.Background(),
				claim,
				Failure{
					Code:       test.code,
					RetryAfter: time.Second,
				},
			)
			if !errors.Is(err, test.wantErr) {
				t.Fatalf(
					"Fail() = %+v, %v, want error %v",
					result,
					err,
					test.wantErr,
				)
			}
			if test.wantErr == nil &&
				(result.ConsecutiveFailures == nil ||
					*result.ConsecutiveFailures != 0) {
				t.Fatalf("fresh caught-up result = %+v", result)
			}
		})
	}
}

func assertScannerJSONString(
	t *testing.T,
	object map[string]json.RawMessage,
	key string,
	want string,
) {
	t.Helper()
	raw, ok := object[key]
	if !ok {
		t.Fatalf("missing JSON field %q", key)
	}
	var got string
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%s is not a JSON string: %s (%v)", key, raw, err)
	}
	if got != want {
		t.Fatalf("%s = %q, want %q", key, got, want)
	}
}

func scannerClaimValues(claim Claim) []any {
	return []any{
		"CLAIMED",
		claim.CursorID,
		claim.ChainAssetID,
		claim.LeaseGeneration,
		int64(claim.ScanFromBlock),
		int64(claim.ScanThroughBlock),
		int64(claim.NextBlockNumber),
		claim.ProviderGroupID,
		claim.ProviderGroupConfigVersion,
		claim.ProviderID,
		claim.ProviderConfigVersion,
		claim.EndpointID,
		claim.EndpointConfigVersion,
		claim.EndpointURL,
		int32(claim.ConnectTimeout.Milliseconds()),
		int32(claim.RequestTimeout.Milliseconds()),
		claim.MaxResponseBytes,
		claim.MaxRedirects,
		claim.AuthScheme,
		nil,
		append([]byte(nil), claim.CredentialFingerprint...),
		claim.ExpectedNetworkIdentity,
		claim.LeaseExpiresAt,
	}
}
