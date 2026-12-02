package chainscanner

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDualClaimRejectsCorrelatedOrExpiredCohort(t *testing.T) {
	t.Parallel()

	claim := testDualClaim(t, 1)
	if err := claim.ValidateV2(1 << 20); err != nil {
		t.Fatalf("valid claim: %v", err)
	}

	correlated := claim
	correlated.Sources[1].OperatorKey =
		correlated.Sources[0].OperatorKey
	if err := correlated.ValidateV2(1 << 20); err == nil {
		t.Fatal("same operator key was accepted as independent")
	}

	expired := claim
	expired.IndependenceValidUntil =
		expired.LeaseExpiresAt.Add(-time.Millisecond)
	if err := expired.ValidateV2(1 << 20); err == nil {
		t.Fatal("lease beyond independence validity was accepted")
	}

	incompleteBaseline := claim
	incompleteBaseline.HasCommittedHistory = true
	incompleteBaseline.LastCommittedThrough =
		incompleteBaseline.NextBlockNumber - 1
	if err := incompleteBaseline.ValidateV2(1 << 20); err == nil {
		t.Fatal("committed height without its bound hash was accepted")
	}

	gappedBaseline := claim
	gappedBaseline.HasCommittedHistory = true
	gappedBaseline.LastCommittedThrough =
		gappedBaseline.NextBlockNumber - 2
	gappedBaseline.LastCommittedBlockHash = scannerBlockHash(
		gappedBaseline.LastCommittedThrough,
		0xab,
	)
	if err := gappedBaseline.ValidateV2(1 << 20); err == nil {
		t.Fatal("non-contiguous committed history was accepted")
	}

	unexpectedBaseline := claim
	unexpectedBaseline.LastCommittedThrough = 1
	unexpectedBaseline.LastCommittedBlockHash =
		scannerBlockHash(1, 0xaa)
	if err := unexpectedBaseline.ValidateV2(1 << 20); err == nil {
		t.Fatal("history fields without the history flag were accepted")
	}
}

func TestPostgresDualRepositoryUsesOnlyCapabilityFunctions(
	t *testing.T,
) {
	t.Parallel()

	statements := map[string]struct {
		sql      string
		function string
	}{
		"claim": {
			sql:      claimDualWindowSQL,
			function: "chain.claim_tron_discovery_window_v2(",
		},
		"targets": {
			sql:      listDualTargetsSQL,
			function: "chain.list_tron_discovery_targets_v2(",
		},
		"commit": {
			sql:      commitDualWindowSQL,
			function: "chain.commit_tron_discovery_window_v2(",
		},
		"fail": {
			sql:      failDualWindowSQL,
			function: "chain.fail_tron_discovery_window_v2(",
		},
	}
	for name, statement := range statements {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			upper := strings.ToUpper(statement.sql)
			for _, mutation := range []string{
				"INSERT ",
				"UPDATE ",
				"DELETE ",
				"MERGE ",
				"TRUNCATE ",
			} {
				if strings.Contains(upper, mutation) {
					t.Fatalf(
						"repository SQL contains direct mutation: %s",
						statement.sql,
					)
				}
			}
			if !strings.Contains(statement.sql, statement.function) ||
				strings.Count(statement.sql, "FROM chain.") != 1 {
				t.Fatalf(
					"repository SQL bypasses narrow function: %s",
					statement.sql,
				)
			}
		})
	}
}

func TestPostgresDualHistoryFailuresCannotSelectEndpoint(
	t *testing.T,
) {
	t.Parallel()

	claim := testDualClaim(t, 1)
	repository, err := newPostgresRepository(&scannerPGQueryer{})
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{
		"HEAD_NOT_READY",
		"HEAD_REGRESSION",
		"BASELINE_HASH_MISMATCH",
	} {
		_, err := repository.FailDual(
			context.Background(),
			claim,
			DualFailureSourceA,
			Failure{
				Code:       code,
				RetryAfter: time.Second,
			},
		)
		if !errors.Is(err, ErrInvalidConfiguration) {
			t.Fatalf(
				"source-attributed %s error = %v",
				code,
				err,
			)
		}
	}
}

func TestPostgresClaimDualCarriesCommittedBaseline(
	t *testing.T,
) {
	t.Parallel()

	expected := testDualClaim(t, 2)
	expected.NextBlockNumber = expected.ScanFromBlock + 1
	expected.HasCommittedHistory = true
	expected.LastCommittedThrough =
		expected.NextBlockNumber - 1
	expected.LastCommittedBlockHash = scannerBlockHash(
		expected.LastCommittedThrough,
		0xa4,
	)
	for sourceIndex := range expected.Sources {
		expected.Sources[sourceIndex].NextBlockNumber =
			expected.NextBlockNumber
	}
	if err := expected.ValidateV2(4 << 20); err != nil {
		t.Fatalf("history-bearing fixture invalid: %v", err)
	}

	queryer := &scannerPGQueryer{
		rows: &scannerPGRows{values: [][]any{
			dualClaimRowValues(expected),
		}},
	}
	repository, err := newPostgresRepository(queryer)
	if err != nil {
		t.Fatal(err)
	}
	claim, err := repository.ClaimDual(
		context.Background(),
		ScannerNameTRONUSDTDualMainnet,
		expected.LeaseOwner,
		20,
		2,
	)
	if err != nil {
		t.Fatal(err)
	}
	if claim == nil ||
		!claim.HasCommittedHistory ||
		claim.LastCommittedThrough !=
			expected.LastCommittedThrough ||
		claim.LastCommittedBlockHash !=
			expected.LastCommittedBlockHash ||
		queryer.querySQL != claimDualWindowSQL ||
		len(queryer.queryArgs) != 4 {
		t.Fatalf(
			"claim baseline/lease contract mismatch: claim=%#v args=%#v",
			claim,
			queryer.queryArgs,
		)
	}
}

func TestPostgresDualTargetCapabilityIsLeaseFenced(t *testing.T) {
	t.Parallel()

	claim := testDualClaim(t, 1)
	claim.TargetCount = 1
	target := validScannerTarget(t, 0x01, 60)
	queryer := &scannerPGQueryer{
		rows: &scannerPGRows{values: [][]any{{
			target.WalletID,
			target.Address,
			append([]byte(nil), target.AddressCanonical[:]...),
			target.WalletVersion,
		}}},
	}
	repository, err := newPostgresRepository(queryer)
	if err != nil {
		t.Fatal(err)
	}

	targets, err := repository.ListTargetsDual(
		context.Background(),
		claim,
	)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 ||
		queryer.querySQL != listDualTargetsSQL ||
		len(queryer.queryArgs) != 3 ||
		queryer.queryArgs[0] != claim.CursorID ||
		queryer.queryArgs[1] != claim.LeaseOwner ||
		queryer.queryArgs[2] != claim.LeaseGeneration {
		t.Fatalf(
			"target capability was not lease fenced: targets=%#v args=%#v",
			targets,
			queryer.queryArgs,
		)
	}
}

func dualClaimRowValues(claim DualClaim) []any {
	values := []any{
		"CLAIMED",
		claim.CursorID,
		claim.ChainAssetID,
		claim.LeaseGeneration,
		int64(claim.ScanFromBlock),
		int64(claim.ScanThroughBlock),
		int64(claim.NextBlockNumber),
		claim.HasCommittedHistory,
		nil,
		nil,
		claim.DiscoveryCohortID,
		claim.DiscoveryCohortConfigVersion,
		append([]byte(nil), claim.IndependenceEvidenceSHA256[:]...),
		claim.IndependenceCheckedAt,
		claim.IndependenceValidUntil,
	}
	if claim.HasCommittedHistory {
		values[8] = int64(claim.LastCommittedThrough)
		values[9] = claim.LastCommittedBlockHash
	}
	for sourceIndex := range claim.Sources {
		source := claim.Sources[sourceIndex]
		values = append(values,
			source.ProviderGroupID,
			source.ProviderGroupConfigVersion,
			source.OperatorKey,
			source.TrustDomain,
			source.ProviderID,
			source.ProviderConfigVersion,
			source.EndpointID,
			source.EndpointConfigVersion,
			source.EndpointURL,
			int32(source.ConnectTimeout/time.Millisecond),
			int32(source.RequestTimeout/time.Millisecond),
			source.MaxResponseBytes,
			source.MaxRedirects,
			source.AuthScheme,
			nil,
			append([]byte(nil), source.CredentialFingerprint...),
		)
	}
	return append(values,
		claim.ExpectedNetworkIdentity,
		claim.TargetCount,
		append([]byte(nil), claim.TargetFingerprintSHA256[:]...),
		claim.LeaseExpiresAt,
	)
}

func TestPostgresCommitDualSerializesCompleteSourceEvidence(
	t *testing.T,
) {
	t.Parallel()

	claim := testDualClaim(t, 1)
	left, right := validDualObservations(t, 1)
	left.Claim = claim.Sources[0].Claim
	right.Claim = claim.Sources[1].Claim
	right.Batch.BatchID = left.Batch.BatchID
	batch, err := CompareDualObservations(
		scannerFixtureNow,
		left,
		right,
	)
	if err != nil {
		t.Fatal(err)
	}

	cursorID := claim.CursorID
	generation := claim.LeaseGeneration
	inserted := int32(1)
	replayed := int32(0)
	probes := int32(2)
	union := int32(1)
	shared := int32(1)
	sourceAOnly := int32(0)
	sourceBOnly := int32(0)
	comparison := "AGREED"
	next := int64(batch.ScanThroughBlock + 1)
	queryer := &scannerPGQueryer{
		row: scannerPGRow{values: []any{
			"COMMITTED",
			cursorID,
			generation,
			inserted,
			replayed,
			probes,
			union,
			shared,
			sourceAOnly,
			sourceBOnly,
			comparison,
			next,
			scannerDigestSlice(0xf1),
		}},
	}
	repository, err := newPostgresRepository(queryer)
	if err != nil {
		t.Fatal(err)
	}

	result, err := repository.CommitDual(
		context.Background(),
		claim,
		batch,
	)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "COMMITTED" ||
		queryer.rowSQL != commitDualWindowSQL ||
		len(queryer.rowArgs) != 31 {
		t.Fatalf(
			"unexpected commit/result: %#v %#v",
			result,
			queryer.rowArgs,
		)
	}
	for _, argumentIndex := range []int{
		17, 18, 19, 21, 25, 27,
	} {
		if _, ok := queryer.rowArgs[argumentIndex].(int64); !ok {
			t.Fatalf(
				"bigint argument %d has type %T",
				argumentIndex+1,
				queryer.rowArgs[argumentIndex],
			)
		}
	}

	for _, manifestIndex := range []int{23, 29} {
		document, ok := queryer.rowArgs[manifestIndex].(string)
		if !ok {
			t.Fatalf(
				"manifest argument %d has type %T",
				manifestIndex+1,
				queryer.rowArgs[manifestIndex],
			)
		}
		var manifest []map[string]json.RawMessage
		if err := json.Unmarshal([]byte(document), &manifest); err != nil {
			t.Fatalf("manifest %d: %v", manifestIndex, err)
		}
		if len(manifest) != 1 {
			t.Fatalf("manifest %d = %s", manifestIndex, document)
		}
		assertScannerJSONString(
			t,
			manifest[0],
			"parent_block_hash",
			batch.Sources[0].Batch.Blocks[0].ParentHash,
		)
		assertScannerJSONString(
			t,
			manifest[0],
			"transaction_count",
			"1",
		)
		assertScannerJSONString(
			t,
			manifest[0],
			"receipt_count",
			"1",
		)
	}
}

func TestDualCommitResultAcceptsRecordedDatabaseConflictEvidence(
	t *testing.T,
) {
	t.Parallel()

	claim := testDualClaim(t, 1)
	left, right := validDualObservations(t, 1)
	left.Claim = claim.Sources[0].Claim
	right.Claim = claim.Sources[1].Claim
	right.Batch.BatchID = left.Batch.BatchID
	batch, err := CompareDualObservations(
		scannerFixtureNow,
		left,
		right,
	)
	if err != nil {
		t.Fatal(err)
	}

	cursorID := claim.CursorID
	generation := claim.LeaseGeneration
	zero := int32(0)
	union := int32(1)
	shared := int32(1)
	for _, status := range []string{
		"HEADER_CONFLICT",
		"EVENT_CONFLICT",
		"SOURCE_DRIFT",
		"REORG_SUSPECTED",
		"TRANSACTION_CONFLICT",
	} {
		status := status
		result := DualCommitResult{
			Status:                   "RECORDED_CONFLICT",
			CursorID:                 &cursorID,
			LeaseGeneration:          &generation,
			InsertedTransactionCount: &zero,
			ReplayedTransactionCount: &zero,
			InitializedProbeCount:    &zero,
			UnionEventCount:          &union,
			SharedEventCount:         &shared,
			SourceAOnlyEventCount:    &zero,
			SourceBOnlyEventCount:    &zero,
			ComparisonStatus:         &status,
			ComparisonFingerprint:    scannerDigestSlice(0xf2),
		}
		if !validDualCommitResult(result, claim, batch) {
			t.Fatalf(
				"valid database conflict %q was rejected: %#v",
				status,
				result,
			)
		}
	}

	invalidStatus := "CONFLICT"
	result := DualCommitResult{
		Status:                   "RECORDED_CONFLICT",
		CursorID:                 &cursorID,
		LeaseGeneration:          &generation,
		InsertedTransactionCount: &zero,
		ReplayedTransactionCount: &zero,
		InitializedProbeCount:    &zero,
		UnionEventCount:          &union,
		SharedEventCount:         &shared,
		SourceAOnlyEventCount:    &zero,
		SourceBOnlyEventCount:    &zero,
		ComparisonStatus:         &invalidStatus,
		ComparisonFingerprint:    scannerDigestSlice(0xf2),
	}
	if validDualCommitResult(result, claim, batch) {
		t.Fatal("unbounded conflict status was accepted")
	}
}

func TestDualCommitResultAcceptsEvidenceFreeNormalReplay(
	t *testing.T,
) {
	t.Parallel()

	claim := testDualClaim(t, 1)
	left, right := validDualObservations(t, 1)
	left.Claim = claim.Sources[0].Claim
	right.Claim = claim.Sources[1].Claim
	right.Batch.BatchID = left.Batch.BatchID
	batch, err := CompareDualObservations(
		scannerFixtureNow,
		left,
		right,
	)
	if err != nil {
		t.Fatal(err)
	}

	cursorID := claim.CursorID
	generation := claim.LeaseGeneration
	zero := int32(0)
	union := int32(1)
	shared := int32(1)
	comparison := "AGREED"
	next := batch.ScanThroughBlock + 1
	result := DualCommitResult{
		Status:                   "REPLAYED",
		CursorID:                 &cursorID,
		LeaseGeneration:          &generation,
		InsertedTransactionCount: &zero,
		ReplayedTransactionCount: &zero,
		InitializedProbeCount:    &zero,
		UnionEventCount:          &union,
		SharedEventCount:         &shared,
		SourceAOnlyEventCount:    &zero,
		SourceBOnlyEventCount:    &zero,
		ComparisonStatus:         &comparison,
		NextBlockNumber:          &next,
		ComparisonFingerprint:    scannerDigestSlice(0xf3),
	}
	if !validDualCommitResult(result, claim, batch) {
		t.Fatalf("evidence-free replay was rejected: %#v", result)
	}

	invalid := result
	invalid.InitializedProbeCount = &union
	if validDualCommitResult(invalid, claim, batch) {
		t.Fatal("replay that initialized new probes was accepted")
	}
}

func testDualClaim(t *testing.T, blockCount uint64) DualClaim {
	t.Helper()

	left := validScannerClaim(blockCount)
	left.ScannerName = ScannerNameTRONUSDTDualMainnet
	right := left
	right.ProviderGroupID =
		"00000000-0000-4000-8000-000000000014"
	right.ProviderGroupConfigVersion = 8
	right.ProviderID =
		"00000000-0000-4000-8000-000000000015"
	right.ProviderConfigVersion = 9
	right.EndpointID =
		"00000000-0000-4000-8000-000000000016"
	right.EndpointConfigVersion = 10
	right.EndpointURL = "https://api.tronstack.io"

	return DualClaim{
		ScannerName:                  left.ScannerName,
		CursorID:                     left.CursorID,
		ChainAssetID:                 left.ChainAssetID,
		LeaseOwner:                   left.LeaseOwner,
		LeaseGeneration:              left.LeaseGeneration,
		LeaseExpiresAt:               left.LeaseExpiresAt,
		ScanFromBlock:                left.ScanFromBlock,
		ScanThroughBlock:             left.ScanThroughBlock,
		NextBlockNumber:              left.NextBlockNumber,
		DiscoveryCohortID:            "00000000-0000-4000-8000-000000000020",
		DiscoveryCohortConfigVersion: 2,
		IndependenceEvidenceSHA256:   scannerDigest(0x71),
		IndependenceCheckedAt: scannerFixtureNow.Add(
			-24 * time.Hour,
		),
		IndependenceValidUntil: scannerFixtureNow.Add(
			30 * 24 * time.Hour,
		),
		Sources: [2]DualSourceClaim{
			{
				Claim:       left,
				OperatorKey: "operator-a",
				TrustDomain: "api.trongrid.io",
			},
			{
				Claim:       right,
				OperatorKey: "operator-b",
				TrustDomain: "api.tronstack.io",
			},
		},
		ExpectedNetworkIdentity: left.ExpectedNetworkIdentity,
		TargetCount:             0,
		TargetFingerprintSHA256: scannerDigest(0x72),
	}
}
