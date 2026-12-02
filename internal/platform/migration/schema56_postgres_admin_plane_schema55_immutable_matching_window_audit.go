package migration

import (
	"context"
	"crypto/sha256"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	schema56PostgresAdminPlaneImmutableMatchingWindowAuditVersion = "schema55-immutable-matching-window-audit-v1"
	schema56PostgresAdminPlaneImmutableMatchingWindowAuditDomain  = "w2cpay/schema56/admin-plane/schema55/immutable-matching-window-audit/v1"
	schema56PostgresAdminPlaneImmutableMatchingWindowRawWidth     = 10
)

var errSchema56PostgresAdminPlaneImmutableMatchingWindowAudit = errors.New(
	"schema56 PostgreSQL admin-plane immutable matching-window audit refused",
)

var schema56PostgresAdminPlaneImmutableMatchingWindowDestinationPattern = regexp.MustCompile(`^41[0-9a-f]{40}$`)
var schema56PostgresAdminPlaneImmutableMatchingWindowAuthorityPattern = regexp.MustCompile(
	`^V[23]\|[A-Z0-9][A-Z0-9_-]{0,19}\|[0-9a-f]{64}\|(?:0|[1-9][0-9]{0,9})$`,
)

type schema56PostgresAdminPlaneImmutableMatchingWindowAuditTransaction interface {
	loadImmutableMatchingWindowRows(
		context.Context,
		schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
		string,
	) ([][]string, error)
}

// The query starts from every Allocation so a broken business association
// cannot disappear behind an inner join. The released V28 matching envelope is
// the closed interval Invoice.created_at through Invoice.expires_at. The wider
// matching_until/reuse_after topology is checked independently and is never
// substituted for that V1 endpoint. Immutable predecessor History facts have
// priority over the mutable current Invoice status and make V1 ineligible.
func schema56PostgresAdminPlaneImmutableMatchingWindowAuditSQL() string {
	return `
WITH joined AS (
	SELECT
		allocation.id AS allocation_id,
		allocation.invoice_id AS allocation_invoice_id,
		allocation.reservation_id AS allocation_reservation_id,
		allocation.blockchain_transaction_id AS allocation_transaction_id,
		allocation.allocated_amount_atomic,
		allocation.status AS allocation_status,
		allocation.match_contract_version,
		allocation.eligibility_class,
		allocation.created_at AS allocation_created_at,
		invoice.*,
		reservation.id AS exact_reservation_id,
		reservation.invoice_id AS reservation_invoice_id,
		reservation.store_id AS reservation_store_id,
		reservation.wallet_id AS reservation_wallet_id,
		reservation.chain_asset_id AS reservation_chain_asset_id,
		reservation.expected_amount_atomic AS reservation_expected_atomic,
		reservation.expires_at AS reservation_expires_at,
		reservation.reuse_after AS reservation_reuse_after,
		reservation.released_at AS reservation_released_at,
		wallet.id AS exact_wallet_id,
		wallet.merchant_id AS wallet_merchant_id,
		wallet.chain_asset_id AS wallet_chain_asset_id,
		wallet.network AS wallet_network,
		wallet.asset AS wallet_asset,
		wallet.address_canonical AS wallet_destination,
		chain_asset.id AS exact_chain_asset_id,
		chain_asset.network AS asset_network,
		chain_asset.chain_id AS asset_chain_id,
		chain_asset.asset_code AS asset_code,
		chain_asset.token_standard AS asset_token_standard,
		chain_asset.contract_address AS asset_contract,
		chain_asset.contract_address_canonical AS asset_contract_canonical,
		chain_asset.decimals AS chain_asset_decimals,
		chain_asset.finality_policy AS asset_finality_policy,
		chain_asset.status AS asset_status,
		transaction.id AS exact_transaction_id,
		transaction.network AS transaction_network,
		btrim(transaction.txid) AS transaction_txid,
		transaction.event_index AS transaction_event_index,
		transaction.chain_asset_id AS transaction_chain_asset_id,
		transaction.token_contract AS transaction_token_contract,
		transaction.to_address_canonical AS transaction_destination,
		transaction.amount_atomic AS transaction_amount_atomic,
		transaction.block_timestamp,
		transaction.discovery_contract_version,
		transaction.transaction_status,
		transaction.confirmation_status,
		transaction.finality_status,
		(SELECT count(*) FROM payments.invoice_status_history AS history
		 WHERE history.invoice_id = allocation.invoice_id
		   AND history.to_status = 'PAID'
		   AND history.created_at < allocation.created_at) AS prior_paid_count,
		(SELECT count(*) FROM payments.invoice_status_history AS history
		 WHERE history.invoice_id = allocation.invoice_id
		   AND history.to_status = 'CANCELLED'
		   AND history.created_at < allocation.created_at) AS prior_cancelled_count
	FROM payments.payment_allocations AS allocation
	LEFT JOIN payments.invoices AS invoice ON invoice.id = allocation.invoice_id
	LEFT JOIN payments.invoice_amount_reservations AS reservation
	  ON reservation.id = allocation.reservation_id
	LEFT JOIN wallet.wallets AS wallet ON wallet.id = invoice.wallet_id
	LEFT JOIN chain.chain_assets AS chain_asset ON chain_asset.id = invoice.chain_asset_id
	LEFT JOIN chain.blockchain_transactions AS transaction
	  ON transaction.id = allocation.blockchain_transaction_id
), classified AS (
	SELECT joined.*,
		CASE
			WHEN prior_paid_count > 0 AND prior_cancelled_count > 0 THEN '<MISMATCH>'
			WHEN prior_paid_count > 0 THEN 'POST_PAID'
			WHEN prior_cancelled_count > 0 THEN 'POST_CANCELLED'
			WHEN block_timestamp > expires_at THEN 'LATE'
			ELSE 'IN_WINDOW'
		END AS derived_eligibility
	FROM joined
)
SELECT
	COALESCE(id::text,'<NULL>'),
	COALESCE(exact_reservation_id::text,'<NULL>'),
	COALESCE(exact_wallet_id::text,'<NULL>'),
	COALESCE(chain_asset_id::text,'<NULL>'),
	COALESCE(encode(payment_address_canonical,'hex'),'<NULL>'),
	COALESCE(to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'<NULL>'),
	COALESCE(to_char(expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'<NULL>'),
	COALESCE(to_char(block_timestamp AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),'<NULL>'),
	CASE WHEN exact_transaction_id IS NULL THEN '<NULL>' ELSE
		'V' || discovery_contract_version::text || '|' || transaction_network || '|' ||
		transaction_txid || '|' || transaction_event_index::text END,
	CASE WHEN
		allocation_invoice_id = id
		AND allocation_reservation_id = exact_reservation_id
		AND allocation_transaction_id = exact_transaction_id
		AND reservation_invoice_id = id
		AND reservation_store_id = store_id
		AND reservation_wallet_id = wallet_id
		AND reservation_chain_asset_id = chain_asset_id
		AND reservation_expected_atomic = expected_amount_atomic
		AND reservation_expires_at >= expires_at
		AND reservation_reuse_after >= matching_until
		AND reservation_reuse_after >= reuse_after
		AND reservation_released_at IS NULL
		AND exact_wallet_id = wallet_id
		AND wallet_merchant_id = merchant_id
		AND wallet_chain_asset_id = chain_asset_id
		AND wallet_network = network
		AND wallet_asset = asset
		AND wallet_destination = payment_address_canonical
		AND exact_chain_asset_id = chain_asset_id
		AND asset_network = network AND network = 'TRON'
		AND asset_chain_id = 'mainnet'
		AND asset_code = asset AND asset = 'USDT'
		AND asset_token_standard = 'TRC20'
		AND asset_contract = token_contract
		AND token_contract = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'
		AND asset_contract_canonical = decode('41a614f803b6fd780986a42c78ec9c7f77e6ded13c','hex')
		AND chain_asset_decimals = asset_decimals AND asset_decimals = 6
		AND asset_finality_policy = 'SOLIDIFIED'
		AND asset_status = 'ACTIVE'
		AND transaction_chain_asset_id = chain_asset_id
		AND transaction_network = network
		AND transaction_token_contract = token_contract
		AND transaction_destination = payment_address_canonical
		AND transaction_amount_atomic = allocated_amount_atomic
		AND allocated_amount_atomic > 0
		AND allocation_status = 'CONFIRMED'
		AND transaction_status = 'SUCCESS'
		AND confirmation_status = 'CONFIRMED'
		AND finality_status = 'SATISFIED'
		AND discovery_contract_version = 2
		AND created_at < expires_at
		AND expires_at <= matching_until
		AND matching_until <= reuse_after
		AND block_timestamp BETWEEN created_at AND expires_at
		AND derived_eligibility <> '<MISMATCH>'
		AND match_contract_version = 1
		AND eligibility_class IS NULL
		AND derived_eligibility = 'IN_WINDOW'
	THEN derived_eligibility ELSE '<MISMATCH>' END
FROM classified
ORDER BY id,exact_reservation_id,
	CASE WHEN exact_transaction_id IS NULL THEN '<NULL>' ELSE
		'V' || discovery_contract_version::text || '|' || transaction_network || '|' ||
		transaction_txid || '|' || transaction_event_index::text END`
}

func schema56PostgresAdminPlaneAuditImmutableMatchingWindow(
	ctx context.Context,
	capability schema56PostgresAdminPlanePreMarkerBootstrapTransactionCapability,
	transaction schema56PostgresAdminPlaneImmutableMatchingWindowAuditTransaction,
) ([sha256.Size]byte, error) {
	if ctx == nil || ctx.Err() != nil || capability.state == nil ||
		capability.state.transitionSHA256 == ([sha256.Size]byte{}) ||
		schema56PostgresExternalAdminPlaneNilInterface(transaction) {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneImmutableMatchingWindowAudit
	}
	rows, err := transaction.loadImmutableMatchingWindowRows(
		ctx, capability, schema56PostgresAdminPlaneImmutableMatchingWindowAuditSQL(),
	)
	if err != nil {
		return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneImmutableMatchingWindowAudit
	}
	return schema56PostgresAdminPlaneClassifyImmutableMatchingWindowRows(rows)
}

func schema56PostgresAdminPlaneClassifyImmutableMatchingWindowRows(rows [][]string) ([sha256.Size]byte, error) {
	previousKey := ""
	for _, row := range rows {
		key, _, err := schema56PostgresAdminPlaneValidateImmutableMatchingWindowRow(row)
		if err != nil || previousKey != "" && previousKey >= key {
			return [sha256.Size]byte{}, errSchema56PostgresAdminPlaneImmutableMatchingWindowAudit
		}
		previousKey = key
	}
	hash := sha256.New()
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneImmutableMatchingWindowAuditDomain)
	schema56PostgresAdminPlaneCrashWriteString(hash, schema56PostgresAdminPlaneImmutableMatchingWindowAuditVersion)
	canonicalRows := schema56CanonicalRowsSHA256(rows)
	_, _ = hash.Write(canonicalRows[:])
	return schema56PostgresAdminPlaneCrashHashSum(hash), nil
}

func schema56PostgresAdminPlaneValidateImmutableMatchingWindowRow(row []string) (string, string, error) {
	refuse := func() (string, string, error) {
		return "", "", errSchema56PostgresAdminPlaneImmutableMatchingWindowAudit
	}
	if len(row) != schema56PostgresAdminPlaneImmutableMatchingWindowRawWidth ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[0]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[1]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[2]) ||
		!schema56PostgresAdminPlaneAuditUUIDPattern.MatchString(row[3]) ||
		!schema56PostgresAdminPlaneImmutableMatchingWindowDestinationPattern.MatchString(row[4]) ||
		len(row[4])%2 != 0 ||
		!schema56PostgresAdminPlaneImmutableMatchingWindowAuthorityPattern.MatchString(row[8]) {
		return refuse()
	}
	opened, openedErr := time.Parse(schema56PostgresAdminPlaneUnallocatedAuthorityWindowLayout, row[5])
	expires, expiresErr := time.Parse(schema56PostgresAdminPlaneUnallocatedAuthorityWindowLayout, row[6])
	block, blockErr := time.Parse(schema56PostgresAdminPlaneUnallocatedAuthorityWindowLayout, row[7])
	if openedErr != nil || expiresErr != nil || blockErr != nil ||
		!expires.After(opened) || block.Before(opened) || block.After(expires) {
		return refuse()
	}
	if row[9] != "IN_WINDOW" {
		return refuse()
	}
	parts := strings.Split(row[8], "|")
	if len(parts) != 4 {
		return refuse()
	}
	eventIndex, err := strconv.ParseUint(parts[3], 10, 31)
	if err != nil || strconv.FormatUint(eventIndex, 10) != parts[3] {
		return refuse()
	}
	key := strings.Join([]string{row[0], row[1], row[8]}, "\x00")
	return key, strings.Join(parts[1:], "\x00"), nil
}
