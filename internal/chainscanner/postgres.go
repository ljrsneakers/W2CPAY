package chainscanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/blockchain/tron"
)

const claimWindowSQL = `
SELECT
    result_status,
    result_cursor_id::text,
    result_chain_asset_id::text,
    result_lease_generation,
    result_scan_from_block,
    result_scan_through_block,
    result_next_block_number,
    result_provider_group_id::text,
    result_provider_group_config_version,
    result_provider_id::text,
    result_provider_config_version,
    result_endpoint_id::text,
    result_endpoint_config_version,
    result_endpoint_url,
    result_connect_timeout_ms,
    result_request_timeout_ms,
    result_max_response_bytes,
    result_max_redirects,
    result_auth_scheme,
    result_credential_secret_ref,
    result_credential_fingerprint_sha256,
    result_expected_network_identity,
    result_lease_expires_at
FROM chain.claim_tron_discovery_window_v1(
    $1::varchar,
    $2::uuid,
    $3::integer,
    $4::integer
)`

const listTargetsSQL = `
SELECT
    result_wallet_id::text,
    result_address,
    result_address_canonical,
    result_wallet_version
FROM chain.list_tron_discovery_targets_v1($1::uuid)`

const commitWindowSQL = `
SELECT
    result_status,
    result_cursor_id::text,
    result_lease_generation,
    result_inserted_transaction_count,
    result_replayed_transaction_count,
    result_initialized_probe_count,
    result_next_block_number,
    result_batch_fingerprint_sha256
FROM chain.commit_tron_discovery_window_v1(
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
    $11::varchar,
    $12::bigint,
    $13::bigint,
    $14::bigint,
    $15::bigint,
    $16::jsonb,
    $17::jsonb
)`

const failWindowSQL = `
SELECT
    result_status,
    result_cursor_id::text,
    result_lease_generation,
    result_consecutive_failures,
    result_next_claim_at
FROM chain.fail_tron_discovery_window_v1(
    $1::uuid,
    $2::uuid,
    $3::bigint,
    $4::varchar,
    $5::integer
)`

type postgresRow interface {
	Scan(...any) error
}

type postgresRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

type postgresQueryer interface {
	Query(context.Context, string, ...any) (postgresRows, error)
	QueryRow(context.Context, string, ...any) postgresRow
}

type poolQueryer struct {
	pool *pgxpool.Pool
}

func (queryer poolQueryer) Query(
	ctx context.Context,
	query string,
	arguments ...any,
) (postgresRows, error) {
	return queryer.pool.Query(ctx, query, arguments...)
}

func (queryer poolQueryer) QueryRow(
	ctx context.Context,
	query string,
	arguments ...any,
) postgresRow {
	return queryer.pool.QueryRow(ctx, query, arguments...)
}

type PostgresRepository struct {
	queryer postgresQueryer
}

func NewPostgresRepository(
	pool *pgxpool.Pool,
) (*PostgresRepository, error) {
	if pool == nil {
		return nil, ErrInvalidConfiguration
	}
	return newPostgresRepository(poolQueryer{pool: pool})
}

func newPostgresRepository(
	queryer postgresQueryer,
) (*PostgresRepository, error) {
	if isNilDependency(queryer) {
		return nil, ErrInvalidConfiguration
	}
	return &PostgresRepository{queryer: queryer}, nil
}

func (repository *PostgresRepository) Claim(
	ctx context.Context,
	scannerName string,
	leaseOwner string,
	leaseSeconds int,
	requestedBlockCount int,
) (*Claim, error) {
	if repository == nil ||
		isNilDependency(repository.queryer) ||
		ctx == nil ||
		!validScannerName(scannerName) ||
		!validUUID(leaseOwner) ||
		leaseSeconds < 5 ||
		leaseSeconds > 300 ||
		requestedBlockCount < 1 ||
		requestedBlockCount > 100 {
		return nil, ErrInvalidConfiguration
	}
	rows, err := repository.queryer.Query(
		ctx,
		claimWindowSQL,
		scannerName,
		leaseOwner,
		leaseSeconds,
		requestedBlockCount,
	)
	if err != nil {
		return nil, databaseError(ctx, "claim discovery window", err)
	}
	defer rows.Close()

	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, databaseError(
				ctx,
				"read discovery window claim",
				err,
			)
		}
		return nil, nil
	}
	claim, err := scanClaim(rows)
	if err != nil {
		return nil, databaseError(ctx, "scan discovery window claim", err)
	}
	if rows.Next() {
		return nil, ErrInvalidContract
	}
	if err := rows.Err(); err != nil {
		return nil, databaseError(ctx, "read discovery window claim", err)
	}
	claim.ScannerName = scannerName
	claim.LeaseOwner = leaseOwner
	return &claim, nil
}

func scanClaim(row postgresRow) (Claim, error) {
	var claim Claim
	var status string
	var scanFrom int64
	var scanThrough int64
	var nextBlock int64
	var connectMilliseconds int32
	var requestMilliseconds int32
	if err := row.Scan(
		&status,
		&claim.CursorID,
		&claim.ChainAssetID,
		&claim.LeaseGeneration,
		&scanFrom,
		&scanThrough,
		&nextBlock,
		&claim.ProviderGroupID,
		&claim.ProviderGroupConfigVersion,
		&claim.ProviderID,
		&claim.ProviderConfigVersion,
		&claim.EndpointID,
		&claim.EndpointConfigVersion,
		&claim.EndpointURL,
		&connectMilliseconds,
		&requestMilliseconds,
		&claim.MaxResponseBytes,
		&claim.MaxRedirects,
		&claim.AuthScheme,
		&claim.CredentialSecretRef,
		&claim.CredentialFingerprint,
		&claim.ExpectedNetworkIdentity,
		&claim.LeaseExpiresAt,
	); err != nil {
		return Claim{}, err
	}
	if status != "CLAIMED" ||
		scanFrom < 1 ||
		scanThrough < scanFrom ||
		nextBlock < 1 {
		return Claim{}, ErrInvalidContract
	}
	claim.ScanFromBlock = uint64(scanFrom)
	claim.ScanThroughBlock = uint64(scanThrough)
	claim.NextBlockNumber = uint64(nextBlock)
	claim.ConnectTimeout =
		time.Duration(connectMilliseconds) * time.Millisecond
	claim.RequestTimeout =
		time.Duration(requestMilliseconds) * time.Millisecond
	claim.LeaseExpiresAt = claim.LeaseExpiresAt.UTC().Round(0)
	claim.CredentialFingerprint = append(
		[]byte(nil),
		claim.CredentialFingerprint...,
	)
	return claim, nil
}

func (repository *PostgresRepository) ListTargets(
	ctx context.Context,
	chainAssetID string,
) ([]WalletTarget, error) {
	if repository == nil ||
		isNilDependency(repository.queryer) ||
		ctx == nil ||
		!validUUID(chainAssetID) {
		return nil, ErrInvalidConfiguration
	}
	rows, err := repository.queryer.Query(
		ctx,
		listTargetsSQL,
		chainAssetID,
	)
	if err != nil {
		return nil, databaseError(ctx, "list discovery targets", err)
	}
	defer rows.Close()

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
			return nil, databaseError(
				ctx,
				"scan discovery target",
				err,
			)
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
		return nil, databaseError(ctx, "read discovery targets", err)
	}
	return targets, nil
}

func (repository *PostgresRepository) Commit(
	ctx context.Context,
	claim Claim,
	batch Batch,
) (CommitResult, error) {
	if repository == nil ||
		isNilDependency(repository.queryer) ||
		ctx == nil ||
		claim.ValidateV1(4<<20) != nil ||
		batch.ValidateV1(claim) != nil {
		return CommitResult{}, ErrInvalidConfiguration
	}
	manifest, events, err := marshalBatch(batch)
	if err != nil {
		return CommitResult{}, ErrInvalidContract
	}
	var raw commitResultRow
	err = repository.queryer.QueryRow(
		ctx,
		commitWindowSQL,
		claim.CursorID,
		claim.LeaseOwner,
		claim.LeaseGeneration,
		batch.BatchID,
		claim.ProviderGroupID,
		claim.ProviderGroupConfigVersion,
		claim.ProviderID,
		claim.ProviderConfigVersion,
		claim.EndpointID,
		claim.EndpointConfigVersion,
		batch.LatestHead.NetworkIdentity,
		int64(batch.ScanFromBlock),
		int64(batch.ScanThroughBlock),
		int64(batch.LatestHead.Number),
		int64(batch.SolidifiedHead.Number),
		string(manifest),
		string(events),
	).Scan(
		&raw.Status,
		&raw.CursorID,
		&raw.LeaseGeneration,
		&raw.InsertedTransactionCount,
		&raw.ReplayedTransactionCount,
		&raw.InitializedProbeCount,
		&raw.NextBlockNumber,
		&raw.BatchFingerprintSHA256,
	)
	if err != nil {
		return CommitResult{}, databaseError(
			ctx,
			"commit discovery window",
			err,
		)
	}
	result, err := raw.result()
	if err != nil || !validCommitResult(result, claim, batch) {
		return CommitResult{}, ErrInvalidContract
	}
	return result, nil
}

type commitResultRow struct {
	Status                   string
	CursorID                 *string
	LeaseGeneration          *int64
	InsertedTransactionCount *int32
	ReplayedTransactionCount *int32
	InitializedProbeCount    *int32
	NextBlockNumber          *int64
	BatchFingerprintSHA256   []byte
}

func (row commitResultRow) result() (CommitResult, error) {
	var next *uint64
	if row.NextBlockNumber != nil {
		if *row.NextBlockNumber < 1 {
			return CommitResult{}, ErrInvalidContract
		}
		value := uint64(*row.NextBlockNumber)
		next = &value
	}
	return CommitResult{
		Status:                   row.Status,
		CursorID:                 row.CursorID,
		LeaseGeneration:          row.LeaseGeneration,
		InsertedTransactionCount: row.InsertedTransactionCount,
		ReplayedTransactionCount: row.ReplayedTransactionCount,
		InitializedProbeCount:    row.InitializedProbeCount,
		NextBlockNumber:          next,
		BatchFingerprintSHA256: append(
			[]byte(nil),
			row.BatchFingerprintSHA256...,
		),
	}, nil
}

func (repository *PostgresRepository) Fail(
	ctx context.Context,
	claim Claim,
	failure Failure,
) (FailResult, error) {
	if repository == nil ||
		isNilDependency(repository.queryer) ||
		ctx == nil ||
		!validUUID(claim.CursorID) ||
		!validUUID(claim.LeaseOwner) ||
		claim.LeaseGeneration < 1 ||
		!failure.valid() {
		return FailResult{}, ErrInvalidConfiguration
	}
	var result FailResult
	err := repository.queryer.QueryRow(
		ctx,
		failWindowSQL,
		claim.CursorID,
		claim.LeaseOwner,
		claim.LeaseGeneration,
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
			"fail discovery window",
			err,
		)
	}
	if result.NextClaimAt != nil {
		value := result.NextClaimAt.UTC().Round(0)
		result.NextClaimAt = &value
	}
	if !validFailResult(result, claim, failure) {
		return FailResult{}, ErrInvalidContract
	}
	return result, nil
}

type blockManifestJSON struct {
	BlockNumber             string `json:"block_number"`
	BlockHash               string `json:"block_hash"`
	BlockTimestamp          string `json:"block_timestamp"`
	PageCount               string `json:"page_count"`
	ReceiptCount            string `json:"receipt_count"`
	Complete                bool   `json:"complete"`
	RawResponseDigestSHA256 string `json:"raw_response_digest_sha256"`
}

type eventJSON struct {
	TransactionID           string `json:"txid"`
	EventIndex              string `json:"event_index"`
	BlockNumber             string `json:"block_number"`
	BlockHash               string `json:"block_hash"`
	BlockTimestamp          string `json:"block_timestamp"`
	ReceiptSuccess          bool   `json:"receipt_success"`
	TransferTopic           string `json:"transfer_topic"`
	TokenContract           string `json:"token_contract"`
	TokenContractCanonical  string `json:"token_contract_canonical"`
	FromAddress             string `json:"from_address"`
	FromAddressCanonical    string `json:"from_address_canonical"`
	ToAddress               string `json:"to_address"`
	ToAddressCanonical      string `json:"to_address_canonical"`
	AmountAtomic            string `json:"amount_atomic"`
	RawResponseDigestSHA256 string `json:"raw_response_digest_sha256"`
}

func marshalBatch(batch Batch) ([]byte, []byte, error) {
	manifest := make([]blockManifestJSON, len(batch.Blocks))
	events := make([]eventJSON, 0)
	topic := tronTransferTopicHex()
	for index, block := range batch.Blocks {
		evidenceDigest := blockEvidenceDigest(block)
		manifest[index] = blockManifestJSON{
			BlockNumber:             decimalUint(block.Number),
			BlockHash:               block.Hash,
			BlockTimestamp:          formatMilliseconds(block.Timestamp),
			PageCount:               decimalUint(uint64(block.PageCount)),
			ReceiptCount:            decimalUint(uint64(block.TransactionCount)),
			Complete:                block.Complete,
			RawResponseDigestSHA256: digestHex(evidenceDigest),
		}
		for _, transfer := range block.Transfers {
			events = append(events, eventJSON{
				TransactionID:           transfer.TransactionID,
				EventIndex:              decimalUint(uint64(transfer.EventIndex)),
				BlockNumber:             decimalUint(block.Number),
				BlockHash:               block.Hash,
				BlockTimestamp:          formatMilliseconds(block.Timestamp),
				ReceiptSuccess:          true,
				TransferTopic:           topic,
				TokenContract:           transfer.Contract,
				TokenContractCanonical:  hex.EncodeToString(transfer.ContractPayload[:]),
				FromAddress:             transfer.From,
				FromAddressCanonical:    hex.EncodeToString(transfer.FromPayload[:]),
				ToAddress:               transfer.To,
				ToAddressCanonical:      hex.EncodeToString(transfer.ToPayload[:]),
				AmountAtomic:            transfer.AmountAtomic,
				RawResponseDigestSHA256: digestHex(evidenceDigest),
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

func blockEvidenceDigest(block Block) [sha256.Size]byte {
	hasher := sha256.New()
	writeDigestField(hasher, []byte("w2cpay-tron-discovery-block-v1"))
	writeDigestField(hasher, block.NetworkResponseSHA256[:])
	writeDigestField(hasher, block.HeaderResponseSHA256[:])
	writeDigestField(
		hasher,
		block.TransactionCountResponseSHA256[:],
	)
	writeDigestField(hasher, block.ReceiptsResponseSHA256[:])
	var result [sha256.Size]byte
	copy(result[:], hasher.Sum(nil))
	return result
}

func writeDigestField(destination interface{ Write([]byte) (int, error) }, value []byte) {
	length := []byte{
		byte(len(value) >> 24),
		byte(len(value) >> 16),
		byte(len(value) >> 8),
		byte(len(value)),
	}
	_, _ = destination.Write(length)
	_, _ = destination.Write(value)
}

func tronTransferTopicHex() string {
	topic := tron.TRC20TransferTopic()
	return hex.EncodeToString(topic[:])
}

func formatMilliseconds(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000Z")
}

func validCommitResult(
	result CommitResult,
	claim Claim,
	batch Batch,
) bool {
	if result.CursorID == nil ||
		*result.CursorID != claim.CursorID ||
		result.LeaseGeneration == nil ||
		*result.LeaseGeneration != claim.LeaseGeneration {
		return false
	}
	switch result.Status {
	case "COMMITTED", "REPLAYED":
		return result.InsertedTransactionCount != nil &&
			*result.InsertedTransactionCount >= 0 &&
			result.ReplayedTransactionCount != nil &&
			*result.ReplayedTransactionCount >= 0 &&
			result.InitializedProbeCount != nil &&
			*result.InitializedProbeCount >= 0 &&
			result.NextBlockNumber != nil &&
			*result.NextBlockNumber == batch.ScanThroughBlock+1 &&
			len(result.BatchFingerprintSHA256) == sha256.Size &&
			nonzeroBytes(result.BatchFingerprintSHA256)
	case "CONFLICT":
		return result.NextBlockNumber == nil &&
			result.InsertedTransactionCount != nil &&
			*result.InsertedTransactionCount == 0 &&
			result.ReplayedTransactionCount != nil &&
			*result.ReplayedTransactionCount == 0 &&
			result.InitializedProbeCount != nil &&
			*result.InitializedProbeCount == 0 &&
			len(result.BatchFingerprintSHA256) == sha256.Size &&
			nonzeroBytes(result.BatchFingerprintSHA256)
	case "STALE_LEASE", "STALE_CONFIG", "INVALID_ARGUMENT":
		return result.NextBlockNumber == nil &&
			result.InsertedTransactionCount != nil &&
			*result.InsertedTransactionCount == 0 &&
			result.ReplayedTransactionCount != nil &&
			*result.ReplayedTransactionCount == 0 &&
			result.InitializedProbeCount != nil &&
			*result.InitializedProbeCount == 0 &&
			len(result.BatchFingerprintSHA256) == 0
	default:
		return false
	}
}

func validFailResult(
	result FailResult,
	claim Claim,
	failure Failure,
) bool {
	switch result.Status {
	case "FAILED":
		minimumFailures := int32(1)
		if failure.Code == "HEAD_NOT_READY" {
			minimumFailures = 0
		}
		return result.CursorID != nil &&
			*result.CursorID == claim.CursorID &&
			result.LeaseGeneration != nil &&
			*result.LeaseGeneration == claim.LeaseGeneration &&
			result.ConsecutiveFailures != nil &&
			*result.ConsecutiveFailures >= minimumFailures &&
			result.NextClaimAt != nil
	case "STALE_LEASE", "INVALID_ARGUMENT":
		return result.ConsecutiveFailures == nil &&
			result.NextClaimAt == nil
	default:
		return false
	}
}

func retrySeconds(value time.Duration) int {
	seconds := (value + time.Second - 1) / time.Second
	if seconds < 1 {
		return 1
	}
	if seconds > 3600 {
		return 3600
	}
	return int(seconds)
}

func nonzeroBytes(value []byte) bool {
	var combined byte
	for _, part := range value {
		combined |= part
	}
	return combined != 0
}

func databaseError(
	ctx context.Context,
	operation string,
	err error,
) error {
	if contextErr := ctx.Err(); contextErr != nil {
		return contextErr
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf(
			"%w: %s returned no row",
			ErrInvalidContract,
			operation,
		)
	}
	// Driver errors may include a database endpoint, SQL detail, or credential
	// carrier. Runtime logs retain only a bounded operation classification.
	return fmt.Errorf("%w: %s", ErrDatabaseUnavailable, operation)
}
