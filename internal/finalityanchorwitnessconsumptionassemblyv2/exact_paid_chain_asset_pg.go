package finalityanchorwitnessconsumptionassemblyv2

import (
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

const exactPaidChainAssetQueryV1 = `SELECT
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
ORDER BY id
FOR SHARE`

type exactPaidChainAssetRawV1 struct {
	id                       pgtype.UUID
	currencyID               pgtype.UUID
	network                  string
	chainID                  string
	assetCode                string
	tokenStandard            string
	contractAddress          string
	contractAddressCanonical []byte
	decimals                 int16
	finalityPolicy           string
	status                   string
	configVersion            int32
	createdAt                time.Time
	updatedAt                time.Time
}

func scanExactPaidChainAssetRawV1(row exactPaidOwnerSourceRowScannerV1) (exactPaidChainAssetRawV1, error) {
	var value exactPaidChainAssetRawV1
	err := row.Scan(
		&value.id,
		&value.currencyID,
		&value.network,
		&value.chainID,
		&value.assetCode,
		&value.tokenStandard,
		&value.contractAddress,
		&value.contractAddressCanonical,
		&value.decimals,
		&value.finalityPolicy,
		&value.status,
		&value.configVersion,
		&value.createdAt,
		&value.updatedAt,
	)
	return value, err
}
