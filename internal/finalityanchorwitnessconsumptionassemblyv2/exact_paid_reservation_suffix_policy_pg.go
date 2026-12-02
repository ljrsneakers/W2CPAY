package finalityanchorwitnessconsumptionassemblyv2

import (
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidReservationRawQueryV1 = `SELECT
  reservation_state.id,
  reservation_state.invoice_id,
  reservation_state.store_id,
  reservation_state.wallet_id,
  reservation_state.chain_asset_id,
  reservation_state.base_amount_atomic,
  reservation_state.expected_amount_atomic,
  reservation_state.base_bucket_id,
  reservation_state.suffix_config_version,
  reservation_state.suffix_units,
  reservation_state.suffix_scale,
  reservation_state.reserved_at,
  reservation_state.expires_at,
  reservation_state.reuse_after,
  reservation_state.released_at,
  reservation_state.release_reason
FROM payments.invoice_amount_reservations AS reservation_state
WHERE reservation_state.id = $1
ORDER BY reservation_state.id
FOR UPDATE OF reservation_state`

const exactPaidSuffixPolicyRawQueryV1 = `SELECT
  suffix_policy.id,
  suffix_policy.store_id,
  suffix_policy.chain_asset_id,
  suffix_policy.config_version,
  suffix_policy.suffix_min_atomic,
  suffix_policy.suffix_max_atomic,
  suffix_policy.suffix_step_atomic,
  suffix_policy.soft_limit,
  suffix_policy.hard_limit,
  suffix_policy.status,
  suffix_policy.created_at,
  suffix_policy.updated_at
FROM payments.store_amount_suffix_policies AS suffix_policy
WHERE suffix_policy.store_id = $1
  AND suffix_policy.chain_asset_id = $2
  AND suffix_policy.config_version = $3
ORDER BY suffix_policy.id
FOR SHARE OF suffix_policy`

type exactPaidReservationRawV1 struct {
	ID                   pgtype.UUID
	InvoiceID            pgtype.UUID
	StoreID              pgtype.UUID
	WalletID             pgtype.UUID
	ChainAssetID         pgtype.UUID
	BaseAmountAtomic     pgtype.Numeric
	ExpectedAmountAtomic pgtype.Numeric
	BaseBucketID         pgtype.UUID
	SuffixConfigVersion  int64
	SuffixUnits          int32
	SuffixScale          int16
	ReservedAt           time.Time
	ExpiresAt            time.Time
	ReuseAfter           time.Time
	ReleasedAt           pgtype.Timestamptz
	ReleaseReason        pgtype.Text
}

type exactPaidSuffixPolicyRawV1 struct {
	ID               pgtype.UUID
	StoreID          pgtype.UUID
	ChainAssetID     pgtype.UUID
	ConfigVersion    int64
	SuffixMinAtomic  pgtype.Numeric
	SuffixMaxAtomic  pgtype.Numeric
	SuffixStepAtomic pgtype.Numeric
	SoftLimit        int32
	HardLimit        int32
	Status           string
	CreatedAt        time.Time
	UpdatedAt        time.Time
}

func scanExactPaidReservationRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidReservationRawV1, error) {
	var value exactPaidReservationRawV1
	err := row.Scan(
		&value.ID, &value.InvoiceID, &value.StoreID, &value.WalletID,
		&value.ChainAssetID, &value.BaseAmountAtomic, &value.ExpectedAmountAtomic,
		&value.BaseBucketID, &value.SuffixConfigVersion, &value.SuffixUnits,
		&value.SuffixScale, &value.ReservedAt, &value.ExpiresAt,
		&value.ReuseAfter, &value.ReleasedAt, &value.ReleaseReason,
	)
	return value, err
}

func scanExactPaidSuffixPolicyRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidSuffixPolicyRawV1, error) {
	var value exactPaidSuffixPolicyRawV1
	err := row.Scan(
		&value.ID, &value.StoreID, &value.ChainAssetID, &value.ConfigVersion,
		&value.SuffixMinAtomic, &value.SuffixMaxAtomic, &value.SuffixStepAtomic,
		&value.SoftLimit, &value.HardLimit, &value.Status,
		&value.CreatedAt, &value.UpdatedAt,
	)
	return value, err
}
