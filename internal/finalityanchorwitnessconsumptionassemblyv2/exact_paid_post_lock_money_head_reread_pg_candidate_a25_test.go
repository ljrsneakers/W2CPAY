package finalityanchorwitnessconsumptionassemblyv2

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const exactPaidPostLockMoneyHeadRereadCandidateA25V1 = "A25_PROGRESS_TEST_ONLY_A4_A7_NO_RELOCK_MONEY_HEAD_REREAD_V1"

const exactPaidChainAssetRereadQueryCandidateA25V1 = `SELECT
  id,
  currency_id,
  network,
  chain_id,
  asset_code,
  token_standard,
  contract_address,
  contract_address_canonical,
  decimals,
  finality_policy,
  status,
  config_version,
  created_at,
  updated_at
FROM chain.chain_assets
WHERE id = $1
ORDER BY id`

const exactPaidTransactionRereadQueryCandidateA25V1 = `SELECT
  id,
  network,
  chain_asset_id,
  txid,
  event_index,
  block_number,
  block_hash,
  token_contract,
  from_address,
  to_address,
  from_address_canonical,
  to_address_canonical,
  amount,
  amount_atomic,
  transaction_status,
  confirmation_status,
  finality_status,
  match_status,
  block_timestamp,
  raw_payload,
  first_seen_at,
  confirmed_at,
  created_at,
  finality_decision_id,
  discovery_contract_version,
  discovery_provider_group_id,
  discovery_provider_group_config_version,
  discovery_provider_id,
  discovery_provider_config_version,
  discovery_endpoint_id,
  discovery_endpoint_config_version,
  discovery_event_fingerprint_sha256,
  raw_response_digest_sha256,
  last_seen_at,
  canonical_evidence_digest_sha256
FROM chain.blockchain_transactions
WHERE id = $1
ORDER BY id`

const exactPaidFinalityPolicyRereadQueryCandidateA25V1 = `SELECT
  chain_asset_id,
  policy_version,
  required_independent_groups,
  attestation_max_age_seconds,
  max_future_skew_seconds,
  not_found_solidified_margin_blocks,
  recheck_interval_seconds,
  failure_threshold,
  base_backoff_seconds,
  max_backoff_seconds,
  status,
  updated_at
FROM chain.chain_finality_policies
WHERE chain_asset_id = $1
ORDER BY chain_asset_id`

const exactPaidFinalityDecisionRereadQueryCandidateA25V1 = `SELECT
  id,
  blockchain_transaction_id,
  policy_version,
  required_independent_groups,
  agreed_event_fingerprint_sha256,
  status,
  reason_code,
  decision_version,
  decided_at,
  revoked_at,
  created_at,
  updated_at
FROM chain.chain_finality_decisions
WHERE id = $1
ORDER BY id`

const exactPaidProviderGroupRereadQueryCandidateA25V1 = `SELECT
  provider_group.id,
  provider_group.group_code,
  provider_group.network,
  provider_group.chain_id,
  provider_group.operator_key,
  provider_group.operator_name,
  provider_group.trust_domain,
  provider_group.assurance_type,
  provider_group.expected_network_identity,
  provider_group.status,
  provider_group.status_reason_code,
  provider_group.config_version,
  provider_group.public_metadata,
  provider_group.created_at,
  provider_group.updated_at,
  provider_group.status_changed_at
FROM chain.chain_provider_groups AS provider_group
WHERE provider_group.id IN (
  SELECT evidence.provider_group_id
  FROM chain.chain_finality_decision_evidence AS evidence
  WHERE evidence.decision_id = $1
)
ORDER BY provider_group.id`

const exactPaidProviderRereadQueryCandidateA25V1 = `SELECT
  provider.id,
  provider.provider_group_id,
  provider.provider_code,
  provider.display_name,
  provider.provider_type,
  provider.purpose,
  provider.priority,
  provider.status,
  provider.status_reason_code,
  provider.config_version,
  provider.public_metadata,
  provider.created_at,
  provider.updated_at,
  provider.status_changed_at
FROM chain.chain_providers AS provider
WHERE provider.id IN (
  SELECT attestation.provider_id
  FROM chain.chain_finality_decision_evidence AS evidence
  JOIN chain.chain_finality_attestations AS attestation
    ON attestation.id = evidence.attestation_id
  WHERE evidence.decision_id = $1
)
ORDER BY provider.id`

const exactPaidProviderEndpointRereadQueryCandidateA25V1 = `SELECT
  endpoint.id,
  endpoint.provider_id,
  endpoint.endpoint_code,
  endpoint.host,
  endpoint.port,
  endpoint.base_path,
  endpoint.auth_scheme,
  endpoint.credential_secret_ref,
  endpoint.credential_fingerprint_sha256,
  endpoint.tls_spki_sha256,
  endpoint.priority,
  endpoint.connect_timeout_ms,
  endpoint.request_timeout_ms,
  endpoint.max_response_bytes,
  endpoint.max_redirects,
  endpoint.status,
  endpoint.status_reason_code,
  endpoint.config_version,
  endpoint.public_metadata,
  endpoint.created_at,
  endpoint.updated_at,
  endpoint.status_changed_at
FROM chain.chain_provider_endpoints AS endpoint
WHERE endpoint.id IN (
  SELECT attestation.endpoint_id
  FROM chain.chain_finality_decision_evidence AS evidence
  JOIN chain.chain_finality_attestations AS attestation
    ON attestation.id = evidence.attestation_id
  WHERE evidence.decision_id = $1
)
ORDER BY endpoint.id`

type exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1 struct {
	Asset               exactPaidChainAssetRawCandidateA4V1
	Transaction         exactPaidTransactionRawCandidateA5V1
	FinalityPolicy      exactPaidFinalityPolicyRawCandidateA5V1
	FinalityDecision    exactPaidFinalityDecisionRawCandidateA6V1
	ProviderGroups      []exactPaidProviderGroupRawCandidateA7V1
	Providers           []exactPaidProviderRawCandidateA7V1
	ProviderEndpoints   []exactPaidProviderEndpointRawCandidateA7V1
	Quorum              []exactPaidQuorumEvidenceRawCandidateA24V1
	TransactionEvidence []exactPaidTransactionAttestationRawCandidateA24V1
}

var errExactPaidPostLockMoneyHeadRereadCandidateA25V1 = errors.New("exact-paid A25 post-lock A4-A7 money-head reread invariant")

func validateExactPaidPostLockMoneyHeadEvidenceCandidateA25V1(value exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1) error {
	if !value.FinalityDecision.ID.Valid || !value.FinalityDecision.DecidedAt.Valid ||
		!value.Transaction.ID.Valid || len(value.FinalityDecision.AgreedEventFingerprintSHA256) != 32 ||
		len(value.Quorum) != int(value.FinalityDecision.RequiredIndependentGroups) || len(value.Quorum) != 2 {
		return errExactPaidPostLockMoneyHeadRereadCandidateA25V1
	}
	groups := map[[16]byte]bool{}
	attestations := map[[16]byte]bool{}
	for _, evidence := range value.Quorum {
		if !evidence.DecisionID.Valid || evidence.DecisionID.Bytes != value.FinalityDecision.ID.Bytes ||
			!evidence.EvidenceTransactionID.Valid || evidence.EvidenceTransactionID.Bytes != value.Transaction.ID.Bytes ||
			!evidence.AttestationTransactionID.Valid || evidence.AttestationTransactionID.Bytes != value.Transaction.ID.Bytes ||
			!evidence.EvidenceProviderGroupID.Valid || !evidence.AttestationProviderGroupID.Valid ||
			evidence.EvidenceProviderGroupID.Bytes != evidence.AttestationProviderGroupID.Bytes ||
			!evidence.AttestationID.Valid || groups[evidence.EvidenceProviderGroupID.Bytes] || attestations[evidence.AttestationID.Bytes] ||
			!bytes.Equal(evidence.EvidenceEventFingerprint, value.FinalityDecision.AgreedEventFingerprintSHA256) ||
			!bytes.Equal(evidence.AttestationEventFingerprint, value.FinalityDecision.AgreedEventFingerprintSHA256) ||
			evidence.ObservationResult != "PRESENT" || !evidence.ReceiptSuccess.Valid || !evidence.ReceiptSuccess.Bool ||
			!evidence.TransactionBlockNumber.Valid || evidence.TransactionBlockNumber.Int64 != value.Transaction.BlockNumber ||
			evidence.SolidifiedHeadNumber < evidence.TransactionBlockNumber.Int64 ||
			!evidence.AttestationValidUntil.After(value.FinalityDecision.DecidedAt.Time) ||
			!exactPaidContainsProviderGroupCandidateA24V1(value.ProviderGroups, evidence.EvidenceProviderGroupID, evidence.ProviderGroupConfigVersion) ||
			!exactPaidContainsProviderCandidateA24V1(value.Providers, evidence.ProviderID, evidence.EvidenceProviderGroupID, evidence.ProviderConfigVersion) ||
			!exactPaidContainsEndpointCandidateA24V1(value.ProviderEndpoints, evidence.EndpointID, evidence.ProviderID, evidence.EndpointConfigVersion) {
			return errExactPaidPostLockMoneyHeadRereadCandidateA25V1
		}
		groups[evidence.EvidenceProviderGroupID.Bytes] = true
		attestations[evidence.AttestationID.Bytes] = true
	}
	for _, evidence := range value.TransactionEvidence {
		if !evidence.ID.Valid || evidence.CreatedAt.Before(value.FinalityDecision.DecidedAt.Time) ||
			(evidence.ObservationResult != "PRESENT" && evidence.ObservationResult != "NOT_FOUND") {
			return errExactPaidPostLockMoneyHeadRereadCandidateA25V1
		}
	}
	return nil
}

func queryExactPaidA25SetV1[T any](rows pgx.Rows, scan func(exactPaidRawScannerCandidateA7V1) (T, error)) ([]T, error) {
	defer rows.Close()
	var values []T
	for rows.Next() {
		value, err := scan(rows)
		if err != nil {
			return nil, err
		}
		values = append(values, value)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return values, nil
}

func acquireExactPaidPostLockMoneyHeadRereadCandidateA25V1(
	ctx context.Context,
	transaction pgx.Tx,
	locked exactPaidBusinessRootHandleCandidateA22ResultV1,
	authority exactPaidPostLockAuthorityRereadCandidateA25ResultV1,
) (exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1, error) {
	lockedRoot, lockedEffect, lockedHandleErr := locked.Anchor.Handle.FieldsV2()
	authorityRoot, authorityEffect, authorityHandleErr := authority.Anchor.Handle.FieldsV2()
	lockedMoney := locked.Prefix.Money
	if lockedHandleErr != nil || authorityHandleErr != nil || lockedRoot != authorityRoot || lockedEffect != authorityEffect ||
		!lockedMoney.Asset.ID.Valid || !lockedMoney.Transaction.ID.Valid || !lockedMoney.FinalityDecision.ID.Valid {
		return exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{}, errExactPaidPostLockMoneyHeadRereadCandidateA25V1
	}

	asset, err := scanExactPaidChainAssetRawCandidateA4V1(
		transaction.QueryRow(ctx, exactPaidChainAssetRereadQueryCandidateA25V1, lockedMoney.Asset.ID),
	)
	if err != nil || !asset.ID.Valid || asset.ID.Bytes != lockedMoney.Asset.ID.Bytes {
		return exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{}, errExactPaidPostLockMoneyHeadRereadCandidateA25V1
	}
	transactionValue, err := scanExactPaidTransactionRawCandidateA5V1(
		transaction.QueryRow(ctx, exactPaidTransactionRereadQueryCandidateA25V1, lockedMoney.Transaction.ID),
	)
	if err != nil || !transactionValue.ID.Valid || transactionValue.ID.Bytes != lockedMoney.Transaction.ID.Bytes {
		return exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{}, errExactPaidPostLockMoneyHeadRereadCandidateA25V1
	}
	policy, err := scanExactPaidFinalityPolicyRawCandidateA5V1(
		transaction.QueryRow(ctx, exactPaidFinalityPolicyRereadQueryCandidateA25V1, asset.ID),
	)
	if err != nil {
		return exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{}, err
	}
	decision, err := scanExactPaidFinalityDecisionRawCandidateA6V1(
		transaction.QueryRow(ctx, exactPaidFinalityDecisionRereadQueryCandidateA25V1, transactionValue.FinalityDecisionID),
	)
	if err != nil || !decision.ID.Valid || decision.ID.Bytes != lockedMoney.FinalityDecision.ID.Bytes {
		return exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{}, errExactPaidPostLockMoneyHeadRereadCandidateA25V1
	}
	rows, err := transaction.Query(ctx, exactPaidQuorumEvidenceRereadQueryCandidateA24V1, decision.ID)
	if err != nil {
		return exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{}, err
	}
	quorum, err := queryExactPaidA24SetV1(rows, scanExactPaidQuorumEvidenceRawCandidateA24V1)
	if err != nil {
		return exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{}, err
	}
	rows, err = transaction.Query(ctx, exactPaidTransactionAttestationRereadQueryCandidateA24V1, transactionValue.ID, decision.DecidedAt.Time)
	if err != nil {
		return exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{}, err
	}
	transactionEvidence, err := queryExactPaidA24SetV1(rows, scanExactPaidTransactionAttestationRawCandidateA24V1)
	if err != nil {
		return exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{}, err
	}
	rows, err = transaction.Query(ctx, exactPaidProviderGroupRereadQueryCandidateA25V1, decision.ID)
	if err != nil {
		return exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{}, err
	}
	groups, err := queryExactPaidA25SetV1(rows, scanExactPaidProviderGroupRawCandidateA7V1)
	if err != nil {
		return exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{}, err
	}
	rows, err = transaction.Query(ctx, exactPaidProviderRereadQueryCandidateA25V1, decision.ID)
	if err != nil {
		return exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{}, err
	}
	providers, err := queryExactPaidA25SetV1(rows, scanExactPaidProviderRawCandidateA7V1)
	if err != nil {
		return exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{}, err
	}
	rows, err = transaction.Query(ctx, exactPaidProviderEndpointRereadQueryCandidateA25V1, decision.ID)
	if err != nil {
		return exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{}, err
	}
	endpoints, err := queryExactPaidA25SetV1(rows, scanExactPaidProviderEndpointRawCandidateA7V1)
	result := exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{
		Asset: asset, Transaction: transactionValue, FinalityPolicy: policy, FinalityDecision: decision,
		ProviderGroups: groups, Providers: providers, ProviderEndpoints: endpoints,
		Quorum: quorum, TransactionEvidence: transactionEvidence,
	}
	if err != nil || exactPaidValidateA19TopologyV1(asset, transactionValue, policy, decision, groups, providers, endpoints) != nil ||
		validateExactPaidPostLockMoneyHeadEvidenceCandidateA25V1(result) != nil {
		return exactPaidPostLockMoneyHeadRereadCandidateA25ResultV1{}, errExactPaidPostLockMoneyHeadRereadCandidateA25V1
	}
	return result, nil
}

func TestExactPaidPostLockMoneyHeadRereadCandidateA25ShapeV1(t *testing.T) {
	if exactPaidPostLockMoneyHeadRereadCandidateA25V1 != "A25_PROGRESS_TEST_ONLY_A4_A7_NO_RELOCK_MONEY_HEAD_REREAD_V1" {
		t.Fatal("candidate A25 A4-A7 identity drifted")
	}
	queries := map[string]string{
		"asset":       exactPaidChainAssetRereadQueryCandidateA25V1,
		"transaction": exactPaidTransactionRereadQueryCandidateA25V1,
		"policy":      exactPaidFinalityPolicyRereadQueryCandidateA25V1,
		"decision":    exactPaidFinalityDecisionRereadQueryCandidateA25V1,
		"groups":      exactPaidProviderGroupRereadQueryCandidateA25V1,
		"providers":   exactPaidProviderRereadQueryCandidateA25V1,
		"endpoints":   exactPaidProviderEndpointRereadQueryCandidateA25V1,
	}
	for name, query := range queries {
		lower := strings.ToLower(query)
		for _, forbidden := range []string{"select *", " for update", " for share", "clock_timestamp", "statement_timestamp", "current_timestamp", "insert ", "update ", "delete ", "execute ", "format("} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("candidate A25 %s query contains forbidden post-lock mechanism %q", name, forbidden)
			}
		}
		if strings.Count(query, "ORDER BY") != 1 {
			t.Fatalf("candidate A25 %s query lost deterministic ordering", name)
		}
	}
	wantDigests := map[string]string{
		"asset":       "afc1abeaf83b9080d8b8acb445a31e2fb3167d7b18858e7926bbf81e84dd6d02",
		"transaction": "9d5d2365998e6c414a07527d1863fe7a3417c9cce3e5f059c91a7b820983991b",
		"policy":      "7b00f935666467576afc366e2bb69766cb6bfb37fbc628a40e7653451fa493d4",
		"decision":    "2865867bd034616beabde728f19bc0a3aefa4522a8e65337177a9fb096c90cad",
		"groups":      "e0917fd2707e72696f76bb19ad8fed206fedab3a6ac8f1dff679296ca1e6017b",
		"providers":   "0f00b7fe5fa644f7f494586d43fc66191278c06df04cc14c5fa36b0cba9c4d56",
		"endpoints":   "e3f2e7630b219d3c24a7b333656a5f852b11c1e75c0c3380c95f75081b477c06",
	}
	for name, query := range queries {
		if got := exactPaidRawQueryDigestCandidateA22V1(query); got != wantDigests[name] {
			t.Fatalf("candidate A25 %s query digest drifted: got %s want %s", name, got, wantDigests[name])
		}
	}
}

func TestExactPaidPostLockMoneyHeadRereadCandidateA25SourceOrderV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	path := filepath.Join(root, "internal", "finalityanchorwitnessconsumptionassemblyv2", "exact_paid_post_lock_money_head_reread_pg_candidate_a25_test.go")
	source := exactPaidFunctionSourceCandidateA18V1(t, path, "acquireExactPaidPostLockMoneyHeadRereadCandidateA25V1")
	exactPaidAssertOrderedAnchorsCandidateA18V1(t, source,
		"exactPaidChainAssetRereadQueryCandidateA25V1", "exactPaidTransactionRereadQueryCandidateA25V1",
		"exactPaidFinalityPolicyRereadQueryCandidateA25V1", "exactPaidFinalityDecisionRereadQueryCandidateA25V1",
		"exactPaidQuorumEvidenceRereadQueryCandidateA24V1", "exactPaidTransactionAttestationRereadQueryCandidateA24V1",
		"exactPaidProviderGroupRereadQueryCandidateA25V1", "exactPaidProviderRereadQueryCandidateA25V1",
		"exactPaidProviderEndpointRereadQueryCandidateA25V1", "exactPaidValidateA19TopologyV1",
	)
	for _, forbidden := range []string{
		"acquireExactPaidBusinessRootHandleCandidateA22V1", "exactPaidAcquireCompleteMoneyPrefixA19V1",
		"clock_timestamp", "statement_timestamp", ".Exec(", ".Commit(", "strings.Replace",
	} {
		if strings.Contains(source, forbidden) {
			t.Fatalf("candidate A25 money-head contains forbidden relock/write/dynamic mechanism %q", forbidden)
		}
	}
}

func TestExactPaidPostLockMoneyHeadRereadCandidateA25PG16V1(t *testing.T) {
	dsn := os.Getenv("W2CPAY_EXACT_PAID_POST_LOCK_MONEY_HEAD_REREAD_A25_RUNTIME_DSN")
	if dsn == "" {
		t.Skip("managed Schema54 PG16 post-lock A4-A7 money-head reread A25 runtime DSN is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	connection, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close(context.Background())
	keys := exactPaidPreReadCandidateKeysA21V1(t, ctx, connection)
	transaction, err := connection.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer transaction.Rollback(context.Background())
	locked, err := acquireExactPaidBusinessRootHandleCandidateA22V1(t, ctx, transaction, keys, "root.finality.primary")
	if err != nil {
		t.Fatal(err)
	}
	authority, err := acquireExactPaidPostLockAuthorityRereadCandidateA25V1(ctx, transaction, locked)
	if err != nil {
		t.Fatal(err)
	}
	locked.Prefix.Money.Asset.AssetCode = "STALE"
	locked.Prefix.Money.Transaction.TxID = "stale-txid"
	locked.Prefix.Money.FinalityDecision.Status = "STALE"
	for index := range locked.Prefix.Money.ProviderGroups {
		locked.Prefix.Money.ProviderGroups[index].Status = "STALE"
	}
	result, err := acquireExactPaidPostLockMoneyHeadRereadCandidateA25V1(ctx, transaction, locked, authority)
	if err != nil {
		t.Fatal(err)
	}
	if result.Asset.AssetCode == "STALE" || result.Transaction.TxID == "stale-txid" ||
		result.FinalityDecision.Status == "STALE" || len(result.ProviderGroups) != 2 ||
		len(result.Providers) != 2 || len(result.ProviderEndpoints) != 2 || len(result.Quorum) != 2 ||
		len(result.TransactionEvidence) != 0 {
		t.Fatalf("candidate A25 money-head projected stale A22 facts or lost exact topology: %+v", result)
	}
	t.Log("FINALITY_AUTHORITY_EXACT_PAID_POST_LOCK_MONEY_HEAD_A4_A7_REREAD_A25_PG16_OK|1")
}

func TestExactPaidPostLockMoneyHeadRereadCandidateA25RemainsTestOnlyV1(t *testing.T) {
	root := assemblyRepositoryRootV2(t)
	for _, subtree := range []string{"cmd", "internal", "migrations"} {
		err := filepath.WalkDir(filepath.Join(root, subtree), func(path string, entry os.DirEntry, walkErr error) error {
			if walkErr != nil || entry.IsDir() || strings.HasSuffix(path, "_test.go") ||
				(!strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, ".sql")) {
				return walkErr
			}
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			for _, forbidden := range []string{exactPaidPostLockMoneyHeadRereadCandidateA25V1, "W2CPAY_EXACT_PAID_POST_LOCK_MONEY_HEAD_REREAD_A25_RUNTIME_DSN"} {
				if strings.Contains(string(raw), forbidden) {
					t.Fatalf("test-only A25 A4-A7 reread acquired a production consumer: %s contains %s", path, forbidden)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}
