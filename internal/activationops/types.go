package activationops

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/netip"
	"regexp"
	"strings"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type Digest [sha256.Size]byte

func ValidateIndependence(in RequestInput) error {
	if in.GroupA == in.GroupB || in.ManifestA == in.ManifestB || in.ASNA == in.ASNB || in.IPA == in.IPB || in.LegalA == in.LegalB || in.CloudA == in.CloudB || in.BackendA == in.BackendB {
		return errors.New("activation independence collision")
	}
	return nil
}

func ParseUUID(value string) (string, error) {
	if !uuidPattern.MatchString(value) {
		return "", errors.New("invalid UUID")
	}
	return value, nil
}
func ParseDigest(value string) (Digest, error) {
	var out Digest
	if len(value) != 64 || value != strings.ToLower(value) {
		return out, errors.New("invalid SHA-256")
	}
	decoded, err := hex.DecodeString(value)
	if err != nil {
		return out, errors.New("invalid SHA-256")
	}
	copy(out[:], decoded)
	return out, nil
}
func ParseASN(value uint64) (int64, error) {
	if value < 1 || value > 4294967295 {
		return 0, errors.New("invalid ASN")
	}
	return int64(value), nil
}
func ParseIP(value string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(value)
	if err != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return netip.Addr{}, errors.New("invalid public IP")
	}
	return ip.Unmap(), nil
}
func ParseTTL(value int) (int, error) {
	if value < 3600 || value > 2592000 {
		return 0, errors.New("invalid activation TTL")
	}
	return value, nil
}
func ParseReason(value string) (string, error) {
	value = strings.TrimSpace(value)
	if len(value) < 16 || len(value) > 512 {
		return "", errors.New("invalid activation reason")
	}
	for _, b := range []byte(value) {
		if b < 0x20 || b > 0x7e {
			return "", errors.New("invalid activation reason")
		}
	}
	return value, nil
}
func ParseRegion(value string) (string, error) {
	value = strings.TrimSpace(value)
	if len(value) < 3 || len(value) > 64 || !regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$`).MatchString(value) {
		return "", errors.New("invalid cloud region")
	}
	return value, nil
}
