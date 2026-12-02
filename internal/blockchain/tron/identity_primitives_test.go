package tron

import (
	"errors"
	"testing"
)

func TestOfficialUSDTIdentityIsExactAndSelfConsistent(t *testing.T) {
	identity := OfficialUSDTIdentity()
	if err := ValidateOfficialUSDTIdentity(identity); err != nil {
		t.Fatalf("ValidateOfficialUSDTIdentity() error = %v", err)
	}
	if !identity.Valid() ||
		identity.Network != MainnetIdentity() ||
		identity.ContractPayload != OfficialUSDTContractPayload() ||
		!IsOfficialUSDTContract(identity.ContractPayload) {
		t.Fatalf("official identity is inconsistent: %+v", identity)
	}
	if OfficialUSDTContractCanonicalHex !=
		"41a614f803b6fd780986a42c78ec9c7f77e6ded13c" {
		t.Fatalf(
			"official contract canonical hex = %q",
			OfficialUSDTContractCanonicalHex,
		)
	}

	// Returned arrays are values. A caller cannot mutate the package's trusted
	// identity through a shared backing slice.
	payload := OfficialUSDTContractPayload()
	payload[0] = 0
	if OfficialUSDTContractPayload()[0] != mainnetAddressPrefix {
		t.Fatal("official contract payload was globally mutated")
	}
}

func TestOfficialUSDTIdentityRejectsEveryMutableRegistryField(
	t *testing.T,
) {
	tests := map[string]struct {
		mutate func(*AssetIdentity)
		want   error
	}{
		"network": {
			mutate: func(value *AssetIdentity) {
				value.Network.Network = "ETHEREUM"
			},
			want: ErrInvalidNetworkIdentity,
		},
		"chain": {
			mutate: func(value *AssetIdentity) {
				value.Network.ChainID = "nile"
			},
			want: ErrInvalidNetworkIdentity,
		},
		"asset code": {
			mutate: func(value *AssetIdentity) {
				value.AssetCode = "USDC"
			},
			want: ErrInvalidAssetIdentity,
		},
		"token standard": {
			mutate: func(value *AssetIdentity) {
				value.TokenStandard = "ERC20"
			},
			want: ErrInvalidAssetIdentity,
		},
		"contract text": {
			mutate: func(value *AssetIdentity) {
				value.ContractAddress =
					"TNUC9Qb1rRpS5CbWLmNMxXBjyFoydXjWFR"
			},
			want: ErrInvalidContractAddress,
		},
		"contract bytes": {
			mutate: func(value *AssetIdentity) {
				value.ContractPayload[20] ^= 1
			},
			want: ErrInvalidContractAddress,
		},
		"decimals": {
			mutate: func(value *AssetIdentity) {
				value.Decimals = 18
			},
			want: ErrInvalidAssetIdentity,
		},
		"finality": {
			mutate: func(value *AssetIdentity) {
				value.FinalityPolicy = "CONFIRMATIONS"
			},
			want: ErrInvalidAssetIdentity,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			identity := OfficialUSDTIdentity()
			test.mutate(&identity)
			err := ValidateOfficialUSDTIdentity(identity)
			if !errors.Is(err, test.want) {
				t.Fatalf("error = %v, want classification %v", err, test.want)
			}
			if identity.Valid() {
				t.Fatal("mutated identity is valid")
			}
		})
	}
}

func TestNetworkIdentityRejectsNonCanonicalValues(t *testing.T) {
	for _, identity := range []NetworkIdentity{
		{},
		{Network: "tron", ChainID: MainnetChainID},
		{Network: MainnetNetwork, ChainID: "MAINNET"},
		{Network: MainnetNetwork, ChainID: MainnetChainID + " "},
	} {
		if identity.Valid() {
			t.Fatalf("identity unexpectedly valid: %+v", identity)
		}
	}
}
