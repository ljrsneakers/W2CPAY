package chainscanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const claimWindowV3SQL = `SELECT result_status,result_window_id::text,
 result_chain_asset_id::text,result_lease_generation,result_scan_from_block,
 result_scan_through_block,result_provider_group_id::text,
 result_provider_group_config_version,result_provider_id::text,
 result_provider_config_version,result_endpoint_id::text,
 result_endpoint_config_version,result_endpoint_url,result_connect_timeout_ms,
 result_request_timeout_ms,result_max_response_bytes,result_max_redirects,
 result_auth_scheme,result_credential_secret_ref,
 result_credential_fingerprint_sha256,result_expected_network_identity,
 result_target_count,result_target_fingerprint_sha256,result_lease_expires_at
FROM chain.claim_tron_discovery_window_v3($1::varchar,$2::uuid,$3::integer,$4::integer)`

const scannerNameTRONUSDTIndependentV3 = "TRON_USDT_INDEPENDENT_V3"

const listTargetsV3SQL = `SELECT result_wallet_id::text,result_address,
 result_address_canonical,result_wallet_version
FROM chain.list_tron_discovery_targets_v3($1::uuid,$2::uuid,$3::bigint)`

const submitObservationV3SQL = `SELECT result_observation_id::text,result_status,
 result_provider_group_id::text,result_scan_from_block,result_scan_through_block
FROM chain.submit_tron_discovery_observation_v3(
 $1::uuid,$2::uuid,$3::bigint,$4::jsonb,$5::jsonb,$6::timestamptz)`

const failWindowV3SQL = `SELECT result_status,result_next_retry_at
FROM chain.fail_tron_discovery_window_v3(
 $1::uuid,$2::uuid,$3::bigint,$4::varchar,$5::bytea)`

type PostgresV3Repository struct{ queryer postgresQueryer }

func NewPostgresV3Repository(pool *pgxpool.Pool) (*PostgresV3Repository, error) {
	if pool == nil {
		return nil, ErrInvalidConfiguration
	}
	return &PostgresV3Repository{queryer: poolQueryer{pool: pool}}, nil
}

func (r *PostgresV3Repository) Claim(ctx context.Context, scanner, owner string, lease, blocks int) (*Claim, error) {
	if r == nil || r.queryer == nil || ctx == nil {
		return nil, ErrInvalidConfiguration
	}
	var status string
	var windowID, assetID, groupID, providerID, endpointID, endpointURL, auth, network *string
	var generation, from, through, targetCount *int64
	var groupVersion, providerVersion, endpointVersion, connectMS, requestMS, maxBytes *int32
	var redirects *int16
	var secretRef *string
	var credentialFingerprint, targetFingerprint []byte
	var expires *time.Time
	err := r.queryer.QueryRow(ctx, claimWindowV3SQL, scannerNameTRONUSDTIndependentV3, owner, lease, blocks).Scan(&status, &windowID, &assetID, &generation, &from, &through, &groupID, &groupVersion, &providerID, &providerVersion, &endpointID, &endpointVersion, &endpointURL, &connectMS, &requestMS, &maxBytes, &redirects, &auth, &secretRef, &credentialFingerprint, &network, &targetCount, &targetFingerprint, &expires)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, databaseError(ctx, "claim v3 discovery window", err)
	}
	if status == "BUSY" || status == "NO_CLAIM" {
		return nil, nil
	}
	if status != "CLAIMED" || windowID == nil || assetID == nil || generation == nil || from == nil || through == nil || groupID == nil || groupVersion == nil || providerID == nil || providerVersion == nil || endpointID == nil || endpointVersion == nil || endpointURL == nil || connectMS == nil || requestMS == nil || maxBytes == nil || redirects == nil || auth == nil || network == nil || expires == nil || targetCount == nil || *from < 1 || *through < *from || *targetCount < 0 || len(targetFingerprint) != sha256.Size {
		return nil, ErrInvalidContract
	}
	c := Claim{ScannerName: scanner, CursorID: *windowID, ChainAssetID: *assetID, LeaseOwner: owner, LeaseGeneration: *generation, LeaseExpiresAt: *expires, ScanFromBlock: uint64(*from), ScanThroughBlock: uint64(*through), NextBlockNumber: uint64(*from), ProviderGroupID: *groupID, ProviderGroupConfigVersion: *groupVersion, ProviderID: *providerID, ProviderConfigVersion: *providerVersion, EndpointID: *endpointID, EndpointConfigVersion: *endpointVersion, EndpointURL: *endpointURL, ConnectTimeout: time.Duration(*connectMS) * time.Millisecond, RequestTimeout: time.Duration(*requestMS) * time.Millisecond, MaxResponseBytes: int(*maxBytes), MaxRedirects: *redirects, AuthScheme: *auth, CredentialSecretRef: secretRef, CredentialFingerprint: credentialFingerprint, ExpectedNetworkIdentity: *network}
	return &c, nil
}

func (r *PostgresV3Repository) ListTargets(context.Context, string) ([]WalletTarget, error) {
	return nil, ErrInvalidContract
}

func (r *PostgresV3Repository) ListTargetsForClaim(ctx context.Context, c Claim) ([]WalletTarget, error) {
	rows, err := r.queryer.Query(ctx, listTargetsV3SQL, c.CursorID, c.LeaseOwner, c.LeaseGeneration)
	if err != nil {
		return nil, databaseError(ctx, "list v3 discovery targets", err)
	}
	defer rows.Close()
	var out []WalletTarget
	for rows.Next() {
		var t WalletTarget
		if err := rows.Scan(&t.WalletID, &t.Address, &t.AddressCanonical, &t.WalletVersion); err != nil {
			return nil, databaseError(ctx, "scan v3 discovery target", err)
		}
		if !t.valid() {
			return nil, ErrInvalidContract
		}
		out = append(out, t)
	}
	if err := rows.Err(); err != nil {
		return nil, databaseError(ctx, "iterate v3 discovery targets", err)
	}
	return out, nil
}

type canonicalBlockV3 struct {
	Number     uint64 `json:"number"`
	Hash       string `json:"hash"`
	ParentHash string `json:"parent_hash"`
	Timestamp  string `json:"timestamp"`
}
type observationManifestV3 struct {
	ScanFromBlock    uint64             `json:"scan_from_block"`
	ScanThroughBlock uint64             `json:"scan_through_block"`
	Blocks           []canonicalBlockV3 `json:"blocks"`
}
type canonicalTransferV3 struct {
	BlockNumber          uint64 `json:"block_number"`
	TransactionID        string `json:"txid"`
	EventIndex           uint32 `json:"event_index"`
	Contract             string `json:"contract"`
	From                 string `json:"from"`
	FromAddressCanonical string `json:"from_address_canonical"`
	To                   string `json:"to"`
	ToAddressCanonical   string `json:"to_address_canonical"`
	AmountAtomic         string `json:"amount_atomic"`
	TransactionStatus    string `json:"transaction_status"`
}
type observationEventsV3 struct {
	Transfers []canonicalTransferV3 `json:"transfers"`
}

func (r *PostgresV3Repository) Commit(ctx context.Context, c Claim, b Batch) (CommitResult, error) {
	manifest, events, digest, err := projectCanonicalObservationV3(b)
	if err != nil {
		return CommitResult{}, err
	}
	observed := time.Now().UTC().Round(0)
	var id, status, group string
	var from, through int64
	err = r.queryer.QueryRow(ctx, submitObservationV3SQL, c.CursorID, c.LeaseOwner, c.LeaseGeneration, manifest, events, observed).Scan(&id, &status, &group, &from, &through)
	if err != nil {
		return CommitResult{}, databaseError(ctx, "submit v3 discovery observation", err)
	}
	if group != c.ProviderGroupID || from != int64(b.ScanFromBlock) || through != int64(b.ScanThroughBlock) {
		return CommitResult{}, ErrInvalidContract
	}
	switch status {
	case "SUBMITTED", "REPLAYED":
		next := b.ScanThroughBlock + 1
		return CommitResult{Status: map[bool]string{true: "REPLAYED", false: "COMMITTED"}[status == "REPLAYED"], CursorID: &c.CursorID, LeaseGeneration: &c.LeaseGeneration, NextBlockNumber: &next, BatchFingerprintSHA256: digest}, nil
	case "STALE_LEASE", "STALE_CONFIG":
		return CommitResult{Status: status}, nil
	default:
		return CommitResult{}, ErrInvalidContract
	}
}

func projectCanonicalObservationV3(b Batch) ([]byte, []byte, []byte, error) {
	m := observationManifestV3{ScanFromBlock: b.ScanFromBlock, ScanThroughBlock: b.ScanThroughBlock, Blocks: make([]canonicalBlockV3, 0, len(b.Blocks))}
	e := observationEventsV3{Transfers: make([]canonicalTransferV3, 0)}
	for _, block := range b.Blocks {
		m.Blocks = append(m.Blocks, canonicalBlockV3{Number: block.Number, Hash: block.Hash, ParentHash: block.ParentHash, Timestamp: block.Timestamp.UTC().Format(time.RFC3339Nano)})
		for _, transfer := range block.Transfers {
			e.Transfers = append(e.Transfers, canonicalTransferV3{
				BlockNumber: block.Number, TransactionID: transfer.TransactionID,
				EventIndex: transfer.EventIndex, Contract: transfer.Contract,
				From: transfer.From, FromAddressCanonical: hex.EncodeToString(transfer.FromPayload[:]),
				To: transfer.To, ToAddressCanonical: hex.EncodeToString(transfer.ToPayload[:]),
				AmountAtomic: transfer.AmountAtomic, TransactionStatus: "SUCCESS",
			})
		}
	}
	sort.Slice(e.Transfers, func(i, j int) bool {
		a, b := e.Transfers[i], e.Transfers[j]
		if a.BlockNumber != b.BlockNumber {
			return a.BlockNumber < b.BlockNumber
		}
		if a.TransactionID != b.TransactionID {
			return a.TransactionID < b.TransactionID
		}
		return a.EventIndex < b.EventIndex
	})
	manifest, err := json.Marshal(m)
	if err != nil {
		return nil, nil, nil, ErrInvalidContract
	}
	events, err := json.Marshal(e)
	if err != nil {
		return nil, nil, nil, ErrInvalidContract
	}
	payload := append(append([]byte{}, manifest...), 0)
	payload = append(payload, events...)
	digest := sha256.Sum256(payload)
	return manifest, events, digest[:], nil
}

func (r *PostgresV3Repository) Fail(ctx context.Context, c Claim, f Failure) (FailResult, error) {
	if !f.valid() {
		return FailResult{}, ErrInvalidConfiguration
	}
	var status string
	var next *time.Time
	detail := sha256.Sum256([]byte(f.Code))
	err := r.queryer.QueryRow(ctx, failWindowV3SQL, c.CursorID, c.LeaseOwner, c.LeaseGeneration, f.Code, detail[:]).Scan(&status, &next)
	if err != nil {
		return FailResult{}, databaseError(ctx, "fail v3 discovery window", err)
	}
	if status != "FAILED" && status != "STALE_LEASE" {
		return FailResult{}, ErrInvalidContract
	}
	return FailResult{Status: status, CursorID: &c.CursorID, LeaseGeneration: &c.LeaseGeneration, NextClaimAt: next}, nil
}

var _ Repository = (*PostgresV3Repository)(nil)
var _ ClaimTargetRepository = (*PostgresV3Repository)(nil)
