package migration

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
)

const (
	schema56PostgresAdminPlaneCrashRecordCodecDomain = "w2cpay/schema56/admin-plane/crash-record-codec/v1\x00"
	schema56PostgresAdminPlaneCrashChainCodecDomain  = "w2cpay/schema56/admin-plane/crash-chain-codec/v1\x00"
	schema56PostgresAdminPlaneCrashRecordCodecSize   = len(schema56PostgresAdminPlaneCrashRecordCodecDomain) +
		3*sha256.Size + 1 + 2*sha256.Size + 8 + sha256.Size + 1 + sha256.Size + 8 + 2 + 10*sha256.Size
)

// schema56PostgresAdminPlaneMarshalCrashRecord freezes comparison bytes for a
// future authoritative Store. It does not select a relation or authorize DDL.
func schema56PostgresAdminPlaneMarshalCrashRecord(
	value schema56PostgresAdminPlaneCrashRecord,
	manifest schema56PostgresAdminPlaneCrashManifest,
) ([]byte, error) {
	if schema56PostgresAdminPlaneValidateCrashRecord(value, manifest) != nil {
		return nil, errSchema56PostgresAdminPlaneCrashRecovery
	}
	raw := make([]byte, 0, schema56PostgresAdminPlaneCrashRecordCodecSize)
	raw = append(raw, schema56PostgresAdminPlaneCrashRecordCodecDomain...)
	raw = append(raw, value.key.selectorSHA256[:]...)
	raw = append(raw, value.key.stoppedReceiptSHA256[:]...)
	raw = append(raw, value.key.manifestSHA256[:]...)
	raw = append(raw, byte(value.phase))
	raw = append(raw, value.owner.selectorSHA256[:]...)
	raw = append(raw, value.owner.ownerID[:]...)
	raw = schema56PostgresAdminPlaneCrashCodecAppendUint64(raw, value.owner.epoch)
	raw = append(raw, value.owner.externalAuthoritySHA[:]...)
	raw = schema56PostgresAdminPlaneCrashCodecAppendBool(raw, value.owner.admissionClosed)
	raw = append(raw, value.owner.factsSHA256[:]...)
	raw = schema56PostgresAdminPlaneCrashCodecAppendUint64(raw, uint64(value.markerVersion))
	raw = schema56PostgresAdminPlaneCrashCodecAppendBool(raw, value.markerDirty)
	raw = schema56PostgresAdminPlaneCrashCodecAppendBool(raw, value.admissionClosed)
	raw = append(raw, value.stopStateSHA256[:]...)
	raw = append(raw, value.authorizationSHA256[:]...)
	raw = append(raw, value.clusterDrainSHA256[:]...)
	raw = append(raw, value.controlSessionsSHA256[:]...)
	raw = append(raw, value.sourceSHA256[:]...)
	raw = append(raw, value.catalogSHA256[:]...)
	raw = append(raw, value.businessSHA256[:]...)
	raw = append(raw, value.priorRecordSHA256[:]...)
	raw = append(raw, value.commitResolutionSHA256[:]...)
	raw = append(raw, value.factsSHA256[:]...)
	if len(raw) != schema56PostgresAdminPlaneCrashRecordCodecSize {
		return nil, errSchema56PostgresAdminPlaneCrashRecovery
	}
	return raw, nil
}

func schema56PostgresAdminPlaneUnmarshalCrashRecord(
	raw []byte,
	manifest schema56PostgresAdminPlaneCrashManifest,
) (schema56PostgresAdminPlaneCrashRecord, error) {
	var zero schema56PostgresAdminPlaneCrashRecord
	if len(raw) != schema56PostgresAdminPlaneCrashRecordCodecSize ||
		subtle.ConstantTimeCompare(raw[:len(schema56PostgresAdminPlaneCrashRecordCodecDomain)], []byte(schema56PostgresAdminPlaneCrashRecordCodecDomain)) != 1 {
		return zero, errSchema56PostgresAdminPlaneCrashRecovery
	}
	offset := len(schema56PostgresAdminPlaneCrashRecordCodecDomain)
	value := schema56PostgresAdminPlaneCrashRecord{}
	value.key.selectorSHA256 = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	value.key.stoppedReceiptSHA256 = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	value.key.manifestSHA256 = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	value.phase = schema56PostgresAdminPlaneDurablePhase(raw[offset])
	offset++
	value.owner.selectorSHA256 = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	value.owner.ownerID = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	value.owner.epoch = schema56PostgresAdminPlaneCrashCodecReadUint64(raw, &offset)
	value.owner.externalAuthoritySHA = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	var ok bool
	value.owner.admissionClosed, ok = schema56PostgresAdminPlaneCrashCodecReadBool(raw, &offset)
	if !ok {
		return zero, errSchema56PostgresAdminPlaneCrashRecovery
	}
	value.owner.factsSHA256 = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	markerVersion := schema56PostgresAdminPlaneCrashCodecReadUint64(raw, &offset)
	if uint64(uint(markerVersion)) != markerVersion {
		return zero, errSchema56PostgresAdminPlaneCrashRecovery
	}
	value.markerVersion = uint(markerVersion)
	value.markerDirty, ok = schema56PostgresAdminPlaneCrashCodecReadBool(raw, &offset)
	if !ok {
		return zero, errSchema56PostgresAdminPlaneCrashRecovery
	}
	value.admissionClosed, ok = schema56PostgresAdminPlaneCrashCodecReadBool(raw, &offset)
	if !ok {
		return zero, errSchema56PostgresAdminPlaneCrashRecovery
	}
	value.stopStateSHA256 = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	value.authorizationSHA256 = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	value.clusterDrainSHA256 = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	value.controlSessionsSHA256 = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	value.sourceSHA256 = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	value.catalogSHA256 = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	value.businessSHA256 = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	value.priorRecordSHA256 = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	value.commitResolutionSHA256 = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	value.factsSHA256 = schema56PostgresAdminPlaneCrashCodecReadDigest(raw, &offset)
	if offset != len(raw) || schema56PostgresAdminPlaneValidateCrashRecord(value, manifest) != nil {
		return zero, errSchema56PostgresAdminPlaneCrashRecovery
	}
	canonical, err := schema56PostgresAdminPlaneMarshalCrashRecord(value, manifest)
	if err != nil || subtle.ConstantTimeCompare(canonical, raw) != 1 {
		return zero, errSchema56PostgresAdminPlaneCrashRecovery
	}
	return value, nil
}

func schema56PostgresAdminPlaneMarshalCrashChain(
	records []schema56PostgresAdminPlaneCrashRecord,
	manifest schema56PostgresAdminPlaneCrashManifest,
) ([]byte, error) {
	if schema56PostgresAdminPlaneValidateCrashChain(records, manifest) != nil {
		return nil, errSchema56PostgresAdminPlaneCrashRecovery
	}
	raw := make([]byte, 0, len(schema56PostgresAdminPlaneCrashChainCodecDomain)+1+
		len(records)*(4+schema56PostgresAdminPlaneCrashRecordCodecSize))
	raw = append(raw, schema56PostgresAdminPlaneCrashChainCodecDomain...)
	raw = append(raw, byte(len(records)))
	for _, record := range records {
		recordRaw, err := schema56PostgresAdminPlaneMarshalCrashRecord(record, manifest)
		if err != nil {
			return nil, errSchema56PostgresAdminPlaneCrashRecovery
		}
		raw = schema56PostgresAdminPlaneCrashCodecAppendUint32(raw, uint32(len(recordRaw)))
		raw = append(raw, recordRaw...)
	}
	return raw, nil
}

func schema56PostgresAdminPlaneUnmarshalCrashChain(
	raw []byte,
	manifest schema56PostgresAdminPlaneCrashManifest,
) ([]schema56PostgresAdminPlaneCrashRecord, error) {
	prefixSize := len(schema56PostgresAdminPlaneCrashChainCodecDomain)
	if len(raw) < prefixSize+1 ||
		subtle.ConstantTimeCompare(raw[:prefixSize], []byte(schema56PostgresAdminPlaneCrashChainCodecDomain)) != 1 {
		return nil, errSchema56PostgresAdminPlaneCrashRecovery
	}
	count := int(raw[prefixSize])
	if count < 1 || count > 3 {
		return nil, errSchema56PostgresAdminPlaneCrashRecovery
	}
	offset := prefixSize + 1
	records := make([]schema56PostgresAdminPlaneCrashRecord, 0, count)
	for range count {
		if len(raw)-offset < 4 {
			return nil, errSchema56PostgresAdminPlaneCrashRecovery
		}
		recordSize := int(binary.BigEndian.Uint32(raw[offset : offset+4]))
		offset += 4
		if recordSize != schema56PostgresAdminPlaneCrashRecordCodecSize || len(raw)-offset < recordSize {
			return nil, errSchema56PostgresAdminPlaneCrashRecovery
		}
		record, err := schema56PostgresAdminPlaneUnmarshalCrashRecord(raw[offset:offset+recordSize], manifest)
		if err != nil {
			return nil, errSchema56PostgresAdminPlaneCrashRecovery
		}
		records = append(records, record)
		offset += recordSize
	}
	if offset != len(raw) || schema56PostgresAdminPlaneValidateCrashChain(records, manifest) != nil {
		return nil, errSchema56PostgresAdminPlaneCrashRecovery
	}
	canonical, err := schema56PostgresAdminPlaneMarshalCrashChain(records, manifest)
	if err != nil || subtle.ConstantTimeCompare(canonical, raw) != 1 {
		return nil, errSchema56PostgresAdminPlaneCrashRecovery
	}
	return records, nil
}

func schema56PostgresAdminPlaneCrashCodecAppendUint32(raw []byte, value uint32) []byte {
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], value)
	return append(raw, encoded[:]...)
}

func schema56PostgresAdminPlaneCrashCodecAppendUint64(raw []byte, value uint64) []byte {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	return append(raw, encoded[:]...)
}

func schema56PostgresAdminPlaneCrashCodecAppendBool(raw []byte, value bool) []byte {
	if value {
		return append(raw, 1)
	}
	return append(raw, 0)
}

func schema56PostgresAdminPlaneCrashCodecReadDigest(raw []byte, offset *int) [sha256.Size]byte {
	var value [sha256.Size]byte
	copy(value[:], raw[*offset:*offset+sha256.Size])
	*offset += sha256.Size
	return value
}

func schema56PostgresAdminPlaneCrashCodecReadUint64(raw []byte, offset *int) uint64 {
	value := binary.BigEndian.Uint64(raw[*offset : *offset+8])
	*offset += 8
	return value
}

func schema56PostgresAdminPlaneCrashCodecReadBool(raw []byte, offset *int) (bool, bool) {
	value := raw[*offset]
	*offset++
	switch value {
	case 0:
		return false, true
	case 1:
		return true, true
	default:
		return false, false
	}
}
