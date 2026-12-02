package tron

import "errors"

const (
	MainnetNetwork                   = "TRON"
	MainnetChainID                   = "mainnet"
	USDTAssetCode                    = "USDT"
	TRC20TokenStandard               = "TRC20"
	OfficialUSDTContractAddress      = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
	OfficialUSDTContractCanonicalHex = "41a614f803b6fd780986a42c78ec9c7f77e6ded13c"
	USDTDecimals                     = uint8(6)
	SolidifiedFinalityPolicy         = "SOLIDIFIED"
	MainnetCheckpointBlockNumber     = uint64(7_000_000)
	MainnetCheckpointBlockID         = "00000000006acfc007dc3ec1d8022c1388268ce7bbd836015558103ee4fb75b5"
	MainnetCheckpointTimestampMS     = int64(1_551_102_291_000)
	MainnetCheckpointIdentity        = "TRON/mainnet#7000000/" + MainnetCheckpointBlockID
)

var (
	ErrInvalidNetworkIdentity = errors.New("invalid TRON network identity")
	ErrInvalidAssetIdentity   = errors.New("invalid TRON asset identity")
	ErrInvalidContractAddress = errors.New("invalid TRON contract address")
)

// NetworkIdentity is the trusted-registry identity expected by the V1
// settlement path. It is not proof of a provider's network: the adapter
// readiness boundary must separately verify a fixed Mainnet checkpoint (or an
// equivalent immutable network fingerprint) before accepting provider data.
type NetworkIdentity struct {
	Network string
	ChainID string
}

func MainnetIdentity() NetworkIdentity {
	return NetworkIdentity{
		Network: MainnetNetwork,
		ChainID: MainnetChainID,
	}
}

func (identity NetworkIdentity) Valid() bool {
	return identity == MainnetIdentity()
}

// AssetIdentity is a trusted-registry projection. Provider-reported token
// names and symbols must never be used to construct it.
type AssetIdentity struct {
	Network         NetworkIdentity
	AssetCode       string
	TokenStandard   string
	ContractAddress string
	ContractPayload [MainnetPayloadLength]byte
	Decimals        uint8
	FinalityPolicy  string
}

func OfficialUSDTContractPayload() [MainnetPayloadLength]byte {
	return [MainnetPayloadLength]byte{
		0x41,
		0xa6, 0x14, 0xf8, 0x03, 0xb6, 0xfd, 0x78, 0x09, 0x86,
		0xa4, 0x2c, 0x78, 0xec, 0x9c, 0x7f, 0x77, 0xe6, 0xde,
		0xd1, 0x3c,
	}
}

func OfficialUSDTIdentity() AssetIdentity {
	return AssetIdentity{
		Network:         MainnetIdentity(),
		AssetCode:       USDTAssetCode,
		TokenStandard:   TRC20TokenStandard,
		ContractAddress: OfficialUSDTContractAddress,
		ContractPayload: OfficialUSDTContractPayload(),
		Decimals:        USDTDecimals,
		FinalityPolicy:  SolidifiedFinalityPolicy,
	}
}

func (identity AssetIdentity) Valid() bool {
	return ValidateOfficialUSDTIdentity(identity) == nil
}

// ValidateOfficialUSDTIdentity fail-closes on every registry field used by the
// V1 settlement path. This prevents a configurable look-alike token from being
// treated as official USDT.
func ValidateOfficialUSDTIdentity(identity AssetIdentity) error {
	if !identity.Network.Valid() {
		return ErrInvalidNetworkIdentity
	}
	if identity.AssetCode != USDTAssetCode ||
		identity.TokenStandard != TRC20TokenStandard ||
		identity.Decimals != USDTDecimals ||
		identity.FinalityPolicy != SolidifiedFinalityPolicy {
		return ErrInvalidAssetIdentity
	}
	if identity.ContractAddress != OfficialUSDTContractAddress ||
		identity.ContractPayload != OfficialUSDTContractPayload() {
		return ErrInvalidContractAddress
	}

	decoded, ok := DecodeMainnetAddress(identity.ContractAddress)
	if !ok || decoded != identity.ContractPayload {
		return ErrInvalidContractAddress
	}
	return nil
}

func IsOfficialUSDTContract(payload [MainnetPayloadLength]byte) bool {
	return payload == OfficialUSDTContractPayload()
}
