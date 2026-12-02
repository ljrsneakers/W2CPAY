package chainscanner

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"
)

const claimDualWindowSQL = `
SELECT
    result_status,
    result_cursor_id::text,
    result_chain_asset_id::text,
    result_lease_generation,
    result_scan_from_block,
    result_scan_through_block,
    result_next_block_number,
    result_has_committed_history,
    result_last_committed_through_block,
    result_last_committed_block_hash,
    result_discovery_cohort_id::text,
    result_discovery_cohort_config_version,
    result_independence_evidence_sha256,
    result_independence_checked_at,
    result_independence_valid_until,
    result_source_a_provider_group_id::text,
    result_source_a_provider_group_config_version,
    result_source_a_operator_key,
    result_source_a_trust_domain,
    result_source_a_provider_id::text,
    result_source_a_provider_config_version,
    result_source_a_endpoint_id::text,
    result_source_a_endpoint_config_version,
    result_source_a_endpoint_url,
    result_source_a_connect_timeout_ms,
    result_source_a_request_timeout_ms,
    result_source_a_max_response_bytes,
    result_source_a_max_redirects,
    result_source_a_auth_scheme,
    result_source_a_credential_secret_ref,
    result_source_a_credential_fingerprint_sha256,
    result_source_b_provider_group_id::text,
    result_source_b_provider_group_config_version,
    result_source_b_operator_key,
    result_source_b_trust_domain,
    result_source_b_provider_id::text,
    result_source_b_provider_config_version,
    result_source_b_endpoint_id::text,
    result_source_b_endpoint_config_version,
    result_source_b_endpoint_url,
    result_source_b_connect_timeout_ms,
    result_source_b_request_timeout_ms,
    result_source_b_max_response_bytes,
    result_source_b_max_redirects,
    result_source_b_auth_scheme,
    result_source_b_credential_secret_ref,
    result_source_b_credential_fingerprint_sha256,
    result_expected_network_identity,
    result_target_count,
    result_target_fingerprint_sha256,
    result_lease_expires_at
FROM chain.claim_tron_discovery_window_v2(
    $1::varchar,
    $2::uuid,
    $3::integer,
    $4::integer
)`

const listDualTargetsSQL = `
SELECT
    result_wallet_id::text,
    result_address,
    result_address_canonical,
    result_wallet_version
FROM chain.list_tron_discovery_targets_v2(
    $1::uuid,
    $2::uuid,
    $3::bigint
)`

const commitDualWindowSQL = `
SELECT
    result_status,
    result_cursor_id::text,
    result_lease_generation,
    result_inserted_transaction_count,
    result_replayed_transaction_count,
    result_initialized_probe_count,
    result_union_event_count,
    result_shared_event_count,
    result_source_a_only_event_count,
    result_source_b_only_event_count,
    result_comparison_status,
    result_next_block_number,
    result_comparison_fingerprint_sha256
FROM chain.commit_tron_discovery_window_v2(
    $1::uuid,
    $2::uuid,
    $3::bigint,
    $4::uuid,
    $5::uuid,
    $6::integer,
    $7::uuid,
    $8::integer,
    $9::uuid,
    $10::integer,
    $11::uuid,
    $12::integer,
    $13::uuid,
    $14::integer,
    $15::uuid,
    $16::integer,
    $17::varchar,
    $18::bigint,
    $19::bigint,
    $20::bigint,
    $21::varchar,
    $22::bigint,
    $23::varchar,
    $24::jsonb,
    $25::jsonb,
    $26::bigint,
    $27::varchar,
    $28::bigint,
    $29::varchar,
    $30::jsonb,
    $31::jsonb
)`

const failDualWindowSQL = `
SELECT
    result_status,
    result_cursor_id::text,
    result_lease_generation,
    result_consecutive_failures,
    result_next_claim_at
FROM chain.fail_tron_discovery_window_v2(
    $1::uuid,
    $2::uuid,
    $3::bigint,
    $4::varchar,
    $5::varchar,
    $6::integer
)`

type DualRepository interface {
	ClaimDual(
		context.Context,
		string,
		string,
		int,
		int,
	) (*DualClaim, error)
	ListTargetsDual(context.Context, DualClaim) ([]WalletTarget, error)
	CommitDual(
		context.Context,
		DualClaim,
		DualBatch,
	) (DualCommitResult, error)
	FailDual(
		context.Context,
		DualClaim,
		DualFailureSource,
		Failure,
	) (FailResult, error)
}

type DualFailureSource string

const (
	DualFailureSourceA    DualFailureSource = "SOURCE_A"
	DualFailureSourceB    DualFailureSource = "SOURCE_B"
	DualFailureSourceBoth DualFailureSource = "BOTH"
	DualFailureSourceNone DualFailureSource = "NONE"
)

func (source DualFailureSource) valid() bool {
	switch source {
	case DualFailureSourceA, DualFailureSourceB,
		DualFailureSourceBoth, DualFailureSourceNone:
		return true
	default:
		return false
	}
}

type DualCommitResult struct {
	Status                   string
	CursorID                 *string
	LeaseGeneration          *int64
	InsertedTransactionCount *int32
	ReplayedTransactionCount *int32
	InitializedProbeCount    *int32
	UnionEventCount          *int32
	SharedEventCount         *int32
	SourceAOnlyEventCount    *int32
	SourceBOnlyEventCount    *int32
	ComparisonStatus         *string
	NextBlockNumber          *uint64
	ComparisonFingerprint    []byte
}

func (repository *PostgresRepository) ClaimDual(
	ctx context.Context,
	scannerName string,
	leaseOwner string,
	leaseSeconds int,
	requestedBlockCount int,
) (*DualClaim, error) {
	if repository == nil ||
		isNilDependency(repository.queryer) ||
		ctx == nil ||
		scannerName != ScannerNameTRONUSDTDualMainnet ||
		!validUUID(leaseOwner) ||
		leaseSeconds < 5 ||
		leaseSeconds > 300 ||
		requestedBlockCount < 1 ||
		requestedBlockCount > 100 {
		return nil, ErrInvalidConfiguration
	}
	rows, err := repository.queryer.Query(
		ctx,
		claimDualWindowSQL,
		scannerName,
		leaseOwner,
		leaseSeconds,
		requestedBlockCount,
	)
	if err != nil {
		return nil, databaseError(ctx, "claim dual discovery window", err)
	}
	defer rows.Close()

	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, databaseError(
				ctx,
				"read dual discovery window claim",
				err,
			)
		}
		return nil, nil
	}
	claim, err := scanDualClaim(rows, scannerName, leaseOwner)
	if err != nil {
		return nil, databaseError(
			ctx,
			"scan dual discovery window claim",
			err,
		)
	}
	if rows.Next() {
		return nil, ErrInvalidContract
	}
	if err := rows.Err(); err != nil {
		return nil, databaseError(
			ctx,
			"read dual discovery window claim",
			err,
		)
	}
	return &claim, nil
}

func scanDualClaim(
	row postgresRow,
	scannerName string,
	leaseOwner string,
) (DualClaim, error) {
	var claim DualClaim
	var status string
	var scanFrom int64
	var scanThrough int64
	var nextBlock int64
	var lastCommittedThrough *int64
	var lastCommittedBlockHash *string
	var evidence []byte
	var targetFingerprint []byte
	var connectMilliseconds [2]int32
	var requestMilliseconds [2]int32
	var credentialFingerprints [2][]byte

	if err := row.Scan(
		&status,
		&claim.CursorID,
		&claim.ChainAssetID,
		&claim.LeaseGeneration,
		&scanFrom,
		&scanThrough,
		&nextBlock,
		&claim.HasCommittedHistory,
		&lastCommittedThrough,
		&lastCommittedBlockHash,
		&claim.DiscoveryCohortID,
		&claim.DiscoveryCohortConfigVersion,
		&evidence,
		&claim.IndependenceCheckedAt,
		&claim.IndependenceValidUntil,
		&claim.Sources[0].ProviderGroupID,
		&claim.Sources[0].ProviderGroupConfigVersion,
		&claim.Sources[0].OperatorKey,
		&claim.Sources[0].TrustDomain,
		&claim.Sources[0].ProviderID,
		&claim.Sources[0].ProviderConfigVersion,
		&claim.Sources[0].EndpointID,
		&claim.Sources[0].EndpointConfigVersion,
		&claim.Sources[0].EndpointURL,
		&connectMilliseconds[0],
		&requestMilliseconds[0],
		&claim.Sources[0].MaxResponseBytes,
		&claim.Sources[0].MaxRedirects,
		&claim.Sources[0].AuthScheme,
		&claim.Sources[0].CredentialSecretRef,
		&credentialFingerprints[0],
		&claim.Sources[1].ProviderGroupID,
		&claim.Sources[1].ProviderGroupConfigVersion,
		&claim.Sources[1].OperatorKey,
		&claim.Sources[1].TrustDomain,
		&claim.Sources[1].ProviderID,
		&claim.Sources[1].ProviderConfigVersion,
		&claim.Sources[1].EndpointID,
		&claim.Sources[1].EndpointConfigVersion,
		&claim.Sources[1].EndpointURL,
		&connectMilliseconds[1],
		&requestMilliseconds[1],
		&claim.Sources[1].MaxResponseBytes,
		&claim.Sources[1].MaxRedirects,
		&claim.Sources[1].AuthScheme,
		&claim.Sources[1].CredentialSecretRef,
		&credentialFingerprints[1],
		&claim.ExpectedNetworkIdentity,
		&claim.TargetCount,
		&targetFingerprint,
		&claim.LeaseExpiresAt,
	); err != nil {
		return DualClaim{}, err
	}
	if status != "CLAIMED" ||
		scanFrom < 1 ||
		scanThrough < scanFrom ||
		nextBlock < scanFrom ||
		nextBlock > scanThrough ||
		claim.HasCommittedHistory !=
			(lastCommittedThrough != nil &&
				lastCommittedBlockHash != nil) ||
		(!claim.HasCommittedHistory &&
			(lastCommittedThrough != nil ||
				lastCommittedBlockHash != nil)) ||
		len(evidence) != sha256.Size ||
		len(targetFingerprint) != sha256.Size {
		return DualClaim{}, ErrInvalidContract
	}

	claim.ScannerName = scannerName
	claim.LeaseOwner = leaseOwner
	claim.ScanFromBlock = uint64(scanFrom)
	claim.ScanThroughBlock = uint64(scanThrough)
	claim.NextBlockNumber = uint64(nextBlock)
	if claim.HasCommittedHistory {
		if *lastCommittedThrough < 1 {
			return DualClaim{}, ErrInvalidContract
		}
		claim.LastCommittedThrough =
			uint64(*lastCommittedThrough)
		claim.LastCommittedBlockHash =
			*lastCommittedBlockHash
	}
	claim.LeaseExpiresAt = claim.LeaseExpiresAt.UTC().Round(0)
	claim.IndependenceCheckedAt =
		claim.IndependenceCheckedAt.UTC().Round(0)
	claim.IndependenceValidUntil =
		claim.IndependenceValidUntil.UTC().Round(0)
	copy(claim.IndependenceEvidenceSHA256[:], evidence)
	copy(claim.TargetFingerprintSHA256[:], targetFingerprint)

	for sourceIndex := range claim.Sources {
		source := &claim.Sources[sourceIndex].Claim
		source.ScannerName = claim.ScannerName
		source.CursorID = claim.CursorID
		source.ChainAssetID = claim.ChainAssetID
		source.LeaseOwner = claim.LeaseOwner
		source.LeaseGeneration = claim.LeaseGeneration
		source.LeaseExpiresAt = claim.LeaseExpiresAt
		source.ScanFromBlock = claim.ScanFromBlock
		source.ScanThroughBlock = claim.ScanThroughBlock
		source.NextBlockNumber = claim.NextBlockNumber
		source.ConnectTimeout =
			time.Duration(connectMilliseconds[sourceIndex]) *
				time.Millisecond
		source.RequestTimeout =
			time.Duration(requestMilliseconds[sourceIndex]) *
				time.Millisecond
		source.CredentialFingerprint = append(
			[]byte(nil),
			credentialFingerprints[sourceIndex]...,
		)
		source.ExpectedNetworkIdentity =
			claim.ExpectedNetworkIdentity
	}
	if err := claim.ValidateV2(4 << 20); err != nil {
		return DualClaim{}, err
	}
	return claim, nil
}

func (repository *PostgresRepository) ListTargetsDual(
	ctx context.Context,
	claim DualClaim,
) ([]WalletTarget, error) {
	if repository == nil ||
		isNilDependency(repository.queryer) ||
		ctx == nil ||
		claim.ValidateV2(4<<20) != nil {
		return nil, ErrInvalidConfiguration
	}
	rows, err := repository.queryer.Query(
		ctx,
		listDualTargetsSQL,
		claim.CursorID,
		claim.LeaseOwner,
		claim.LeaseGeneration,
	)
	if err != nil {
		return nil, databaseError(
			ctx,
			"list dual discovery targets",
			err,
		)
	}
	defer rows.Close()

	targets, err := scanWalletTargets(rows)
	if err != nil {
		if errors.Is(err, ErrInvalidContract) {
			return nil, err
		}
		return nil, databaseError(
			ctx,
			"read dual discovery targets",
			err,
		)
	}
	if int64(len(targets)) != claim.TargetCount {
		return nil, ErrInvalidContract
	}
	return targets, nil
}

func scanWalletTargets(rows postgresRows) ([]WalletTarget, error) {
	targets := make([]WalletTarget, 0)
	seen := make(map[[21]byte]struct{})
	for rows.Next() {
		var target WalletTarget
		var canonical []byte
		if err := rows.Scan(
			&target.WalletID,
			&target.Address,
			&canonical,
			&target.WalletVersion,
		); err != nil {
			return nil, err
		}
		if len(canonical) != len(target.AddressCanonical) {
			return nil, ErrInvalidContract
		}
		copy(target.AddressCanonical[:], canonical)
		if !target.valid() {
			return nil, ErrInvalidContract
		}
		if _, duplicate := seen[target.AddressCanonical]; duplicate {
			return nil, ErrInvalidContract
		}
		seen[target.AddressCanonical] = struct{}{}
		targets = append(targets, target)
		if len(targets) > maxWalletTargets {
			return nil, ErrInvalidContract
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return targets, nil
}

func (repository *PostgresRepository) CommitDual(
	ctx context.Context,
	claim DualClaim,
	batch DualBatch,
) (DualCommitResult, error) {
	if repository == nil ||
		isNilDependency(repository.queryer) ||
		ctx == nil ||
		!validDualCommitInput(claim, batch) {
		return DualCommitResult{}, ErrInvalidConfiguration
	}

	var manifests [2][]byte
	var events [2][]byte
	for sourceIndex := range batch.Sources {
		var err error
		manifests[sourceIndex], events[sourceIndex], err =
			marshalBatchV2(batch.Sources[sourceIndex].Batch)
		if err != nil {
			return DualCommitResult{}, ErrInvalidContract
		}
	}
	sourceA := batch.Sources[0]
	sourceB := batch.Sources[1]
	var raw dualCommitResultRow
	err := repository.queryer.QueryRow(
		ctx,
		commitDualWindowSQL,
		claim.CursorID,
		claim.LeaseOwner,
		claim.LeaseGeneration,
		sourceA.Batch.BatchID,
		sourceA.Claim.ProviderGroupID,
		sourceA.Claim.ProviderGroupConfigVersion,
		sourceA.Claim.ProviderID,
		sourceA.Claim.ProviderConfigVersion,
		sourceA.Claim.EndpointID,
		sourceA.Claim.EndpointConfigVersion,
		sourceB.Claim.ProviderGroupID,
		sourceB.Claim.ProviderGroupConfigVersion,
		sourceB.Claim.ProviderID,
		sourceB.Claim.ProviderConfigVersion,
		sourceB.Claim.EndpointID,
		sourceB.Claim.EndpointConfigVersion,
		batch.NetworkIdentity,
		int64(batch.ScanFromBlock),
		int64(batch.ScanThroughBlock),
		int64(sourceA.Batch.LatestHead.Number),
		sourceA.Batch.LatestHead.Hash,
		int64(sourceA.Batch.SolidifiedHead.Number),
		sourceA.Batch.SolidifiedHead.Hash,
		string(manifests[0]),
		string(events[0]),
		int64(sourceB.Batch.LatestHead.Number),
		sourceB.Batch.LatestHead.Hash,
		int64(sourceB.Batch.SolidifiedHead.Number),
		sourceB.Batch.SolidifiedHead.Hash,
		string(manifests[1]),
		string(events[1]),
	).Scan(
		&raw.Status,
		&raw.CursorID,
		&raw.LeaseGeneration,
		&raw.InsertedTransactionCount,
		&raw.ReplayedTransactionCount,
		&raw.InitializedProbeCount,
		&raw.UnionEventCount,
		&raw.SharedEventCount,
		&raw.SourceAOnlyEventCount,
		&raw.SourceBOnlyEventCount,
		&raw.ComparisonStatus,
		&raw.NextBlockNumber,
		&raw.ComparisonFingerprint,
	)
	if err != nil {
		return DualCommitResult{}, databaseError(
			ctx,
			"commit dual discovery window",
			err,
		)
	}
	result, err := raw.result()
	if err != nil || !validDualCommitResult(result, claim, batch) {
		return DualCommitResult{}, ErrInvalidContract
	}
	return result, nil
}

func (repository *PostgresRepository) FailDual(
	ctx context.Context,
	claim DualClaim,
	source DualFailureSource,
	failure Failure,
) (FailResult, error) {
	if repository == nil ||
		isNilDependency(repository.queryer) ||
		ctx == nil ||
		claim.ValidateV2(4<<20) != nil ||
		!source.valid() ||
		!failure.valid() ||
		((failure.Code == "HEAD_NOT_READY" ||
			failure.Code == "HEAD_REGRESSION" ||
			failure.Code == "BASELINE_HASH_MISMATCH") &&
			source != DualFailureSourceNone) {
		return FailResult{}, ErrInvalidConfiguration
	}
	var result FailResult
	err := repository.queryer.QueryRow(
		ctx,
		failDualWindowSQL,
		claim.CursorID,
		claim.LeaseOwner,
		claim.LeaseGeneration,
		string(source),
		failure.Code,
		retrySeconds(failure.RetryAfter),
	).Scan(
		&result.Status,
		&result.CursorID,
		&result.LeaseGeneration,
		&result.ConsecutiveFailures,
		&result.NextClaimAt,
	)
	if err != nil {
		return FailResult{}, databaseError(
			ctx,
			"fail dual discovery window",
			err,
		)
	}
	if result.NextClaimAt != nil {
		value := result.NextClaimAt.UTC().Round(0)
		result.NextClaimAt = &value
	}
	if !validFailResult(
		result,
		claim.Sources[0].Claim,
		failure,
	) {
		return FailResult{}, ErrInvalidContract
	}
	return result, nil
}

type dualCommitResultRow struct {
	Status                   string
	CursorID                 *string
	LeaseGeneration          *int64
	InsertedTransactionCount *int32
	ReplayedTransactionCount *int32
	InitializedProbeCount    *int32
	UnionEventCount          *int32
	SharedEventCount         *int32
	SourceAOnlyEventCount    *int32
	SourceBOnlyEventCount    *int32
	ComparisonStatus         *string
	NextBlockNumber          *int64
	ComparisonFingerprint    []byte
}

func (row dualCommitResultRow) result() (DualCommitResult, error) {
	var next *uint64
	if row.NextBlockNumber != nil {
		if *row.NextBlockNumber < 1 {
			return DualCommitResult{}, ErrInvalidContract
		}
		value := uint64(*row.NextBlockNumber)
		next = &value
	}
	return DualCommitResult{
		Status:                   row.Status,
		CursorID:                 row.CursorID,
		LeaseGeneration:          row.LeaseGeneration,
		InsertedTransactionCount: row.InsertedTransactionCount,
		ReplayedTransactionCount: row.ReplayedTransactionCount,
		InitializedProbeCount:    row.InitializedProbeCount,
		UnionEventCount:          row.UnionEventCount,
		SharedEventCount:         row.SharedEventCount,
		SourceAOnlyEventCount:    row.SourceAOnlyEventCount,
		SourceBOnlyEventCount:    row.SourceBOnlyEventCount,
		ComparisonStatus:         row.ComparisonStatus,
		NextBlockNumber:          next,
		ComparisonFingerprint: append(
			[]byte(nil),
			row.ComparisonFingerprint...,
		),
	}, nil
}

type blockManifestV2JSON struct {
	BlockNumber             string `json:"block_number"`
	BlockHash               string `json:"block_hash"`
	ParentBlockHash         string `json:"parent_block_hash"`
	BlockTimestamp          string `json:"block_timestamp"`
	TransactionCount        string `json:"transaction_count"`
	ReceiptCount            string `json:"receipt_count"`
	PageCount               string `json:"page_count"`
	Complete                bool   `json:"complete"`
	RawResponseDigestSHA256 string `json:"raw_response_digest_sha256"`
}

func marshalBatchV2(batch Batch) ([]byte, []byte, error) {
	manifest := make([]blockManifestV2JSON, len(batch.Blocks))
	events := make([]eventJSON, 0)
	topic := tronTransferTopicHex()
	for index, block := range batch.Blocks {
		evidenceDigest := blockEvidenceDigest(block)
		manifest[index] = blockManifestV2JSON{
			BlockNumber:             decimalUint(block.Number),
			BlockHash:               block.Hash,
			ParentBlockHash:         block.ParentHash,
			BlockTimestamp:          formatMilliseconds(block.Timestamp),
			TransactionCount:        decimalUint(uint64(block.TransactionCount)),
			ReceiptCount:            decimalUint(uint64(block.TransactionCount)),
			PageCount:               decimalUint(uint64(block.PageCount)),
			Complete:                block.Complete,
			RawResponseDigestSHA256: digestHex(evidenceDigest),
		}
		for _, transfer := range block.Transfers {
			events = append(events, eventJSON{
				TransactionID: transfer.TransactionID,
				EventIndex: decimalUint(
					uint64(transfer.EventIndex),
				),
				BlockNumber:            decimalUint(block.Number),
				BlockHash:              block.Hash,
				BlockTimestamp:         formatMilliseconds(block.Timestamp),
				ReceiptSuccess:         true,
				TransferTopic:          topic,
				TokenContract:          transfer.Contract,
				TokenContractCanonical: digestHex21(transfer.ContractPayload),
				FromAddress:            transfer.From,
				FromAddressCanonical:   digestHex21(transfer.FromPayload),
				ToAddress:              transfer.To,
				ToAddressCanonical:     digestHex21(transfer.ToPayload),
				AmountAtomic:           transfer.AmountAtomic,
				RawResponseDigestSHA256: digestHex(
					evidenceDigest,
				),
			})
		}
	}
	manifestJSON, err := json.Marshal(manifest)
	if err != nil {
		return nil, nil, err
	}
	eventsJSON, err := json.Marshal(events)
	if err != nil {
		return nil, nil, err
	}
	return manifestJSON, eventsJSON, nil
}

func digestHex21(value [21]byte) string {
	const alphabet = "0123456789abcdef"
	result := make([]byte, len(value)*2)
	for index, part := range value {
		result[index*2] = alphabet[part>>4]
		result[index*2+1] = alphabet[part&0x0f]
	}
	return string(result)
}

func validDualCommitInput(
	claim DualClaim,
	batch DualBatch,
) bool {
	if claim.ValidateV2(4<<20) != nil ||
		batch.ScanFromBlock != claim.ScanFromBlock ||
		batch.ScanThroughBlock < batch.ScanFromBlock ||
		batch.ScanThroughBlock > claim.ScanThroughBlock ||
		batch.NetworkIdentity != claim.ExpectedNetworkIdentity ||
		!nonzeroDigest(batch.FingerprintSHA256) ||
		batch.Sources[0].Batch.BatchID !=
			batch.Sources[1].Batch.BatchID ||
		!validUUID(batch.Sources[0].Batch.BatchID) {
		return false
	}
	for sourceIndex := range batch.Sources {
		source := batch.Sources[sourceIndex]
		expected := claim.Sources[sourceIndex]
		if source.Claim.ProviderGroupID != expected.ProviderGroupID ||
			source.Claim.ProviderGroupConfigVersion !=
				expected.ProviderGroupConfigVersion ||
			source.Claim.ProviderID != expected.ProviderID ||
			source.Claim.ProviderConfigVersion !=
				expected.ProviderConfigVersion ||
			source.Claim.EndpointID != expected.EndpointID ||
			source.Claim.EndpointConfigVersion !=
				expected.EndpointConfigVersion ||
			!dualSourceSharesLease(claim, source.Claim) ||
			source.Batch.ScanFromBlock != batch.ScanFromBlock ||
			source.Batch.ScanThroughBlock !=
				batch.ScanThroughBlock {
			return false
		}
	}
	switch batch.ComparisonStatus {
	case DualComparisonAgreed, DualComparisonDisputed:
		return batch.Conflict == nil && len(batch.Blocks) > 0
	case DualComparisonConflict:
		return batch.Conflict != nil && len(batch.Blocks) == 0
	default:
		return false
	}
}

func validDualCommitResult(
	result DualCommitResult,
	claim DualClaim,
	batch DualBatch,
) bool {
	if result.CursorID == nil ||
		*result.CursorID != claim.CursorID ||
		result.LeaseGeneration == nil ||
		*result.LeaseGeneration != claim.LeaseGeneration {
		return false
	}
	paymentWriteCountsZero := func() bool {
		return valueOrZero(result.InsertedTransactionCount) == 0 &&
			valueOrZero(result.ReplayedTransactionCount) == 0 &&
			valueOrZero(result.InitializedProbeCount) == 0
	}
	allCountsPresent := func() bool {
		return result.InsertedTransactionCount != nil &&
			result.ReplayedTransactionCount != nil &&
			result.InitializedProbeCount != nil &&
			result.UnionEventCount != nil &&
			result.SharedEventCount != nil &&
			result.SourceAOnlyEventCount != nil &&
			result.SourceBOnlyEventCount != nil
	}
	observationCountsValid := func() bool {
		if !allCountsPresent() {
			return false
		}
		union := valueOrZero(result.UnionEventCount)
		shared := valueOrZero(result.SharedEventCount)
		sourceAOnly := valueOrZero(result.SourceAOnlyEventCount)
		sourceBOnly := valueOrZero(result.SourceBOnlyEventCount)
		return union >= 0 &&
			shared >= 0 &&
			sourceAOnly >= 0 &&
			sourceBOnly >= 0 &&
			shared+sourceAOnly+sourceBOnly == union
	}
	switch result.Status {
	case "COMMITTED":
		if result.NextBlockNumber == nil ||
			*result.NextBlockNumber != batch.ScanThroughBlock+1 ||
			result.ComparisonStatus == nil ||
			(*result.ComparisonStatus != "AGREED" &&
				*result.ComparisonStatus != "DISPUTED") ||
			len(result.ComparisonFingerprint) != sha256.Size ||
			!nonzeroBytes(result.ComparisonFingerprint) ||
			!allCountsPresent() ||
			!observationCountsValid() {
			return false
		}
		union := valueOrZero(result.UnionEventCount)
		return union >= 0 &&
			valueOrZero(result.InsertedTransactionCount)+
				valueOrZero(result.ReplayedTransactionCount) ==
				union &&
			valueOrZero(result.SharedEventCount)+
				valueOrZero(result.SourceAOnlyEventCount)+
				valueOrZero(result.SourceBOnlyEventCount) ==
				union
	case "REPLAYED":
		return result.NextBlockNumber != nil &&
			*result.NextBlockNumber ==
				batch.ScanThroughBlock+1 &&
			result.ComparisonStatus != nil &&
			(*result.ComparisonStatus == "AGREED" ||
				*result.ComparisonStatus == "DISPUTED") &&
			paymentWriteCountsZero() &&
			observationCountsValid() &&
			len(result.ComparisonFingerprint) == sha256.Size &&
			nonzeroBytes(result.ComparisonFingerprint)
	case "RECORDED_CONFLICT", "REPLAYED_CONFLICT":
		return result.NextBlockNumber == nil &&
			result.ComparisonStatus != nil &&
			validDualConflictComparisonStatus(
				*result.ComparisonStatus,
			) &&
			paymentWriteCountsZero() &&
			observationCountsValid() &&
			len(result.ComparisonFingerprint) == sha256.Size &&
			nonzeroBytes(result.ComparisonFingerprint)
	case "CONFLICT":
		return result.NextBlockNumber == nil &&
			result.ComparisonStatus == nil &&
			paymentWriteCountsZero() &&
			observationCountsValid() &&
			len(result.ComparisonFingerprint) == sha256.Size &&
			nonzeroBytes(result.ComparisonFingerprint)
	case "STALE_LEASE", "STALE_CONFIG", "INVALID_ARGUMENT":
		return result.NextBlockNumber == nil &&
			result.ComparisonStatus == nil &&
			paymentWriteCountsZero() &&
			observationCountsValid() &&
			len(result.ComparisonFingerprint) == 0
	default:
		return false
	}
}

func validDualConflictComparisonStatus(value string) bool {
	switch value {
	case "HEADER_CONFLICT", "EVENT_CONFLICT",
		"SOURCE_DRIFT", "REORG_SUSPECTED",
		"TRANSACTION_CONFLICT":
		return true
	default:
		return false
	}
}
