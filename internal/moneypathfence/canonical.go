package moneypathfence

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"time"
)

const (
	commandFingerprintDomain = "W2CPAY_MONEY_PATH_COMMAND_V2"
	ledgerProofDomain        = "W2CPAY_MONEY_PATH_LEDGER_PROOF_V2"
	resolutionProofDomain    = "W2CPAY_MONEY_PATH_RESOLUTION_PROOF_V2"
)

func parseCanonicalUUID(value string) ([16]byte, error) {
	var parsed [16]byte
	if len(value) != 36 || value[8] != '-' || value[13] != '-' ||
		value[18] != '-' || value[23] != '-' || value != strings.ToLower(value) {
		return parsed, ErrInvalidCommand
	}
	encoded := make([]byte, 32)
	writeIndex := 0
	for index := range len(value) {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			continue
		}
		encoded[writeIndex] = value[index]
		writeIndex++
	}
	if _, err := hex.Decode(parsed[:], encoded); err != nil || !validUUIDBytes(parsed) ||
		formatUUID(parsed) != value {
		return [16]byte{}, ErrInvalidCommand
	}
	return parsed, nil
}

func formatUUID(value [16]byte) string {
	var encoded [36]byte
	hex.Encode(encoded[0:8], value[0:4])
	encoded[8] = '-'
	hex.Encode(encoded[9:13], value[4:6])
	encoded[13] = '-'
	hex.Encode(encoded[14:18], value[6:8])
	encoded[18] = '-'
	hex.Encode(encoded[19:23], value[8:10])
	encoded[23] = '-'
	hex.Encode(encoded[24:36], value[10:16])
	return string(encoded[:])
}

func validUUIDBytes(value [16]byte) bool {
	var zero [16]byte
	version := value[6] >> 4
	return value != zero && version >= 1 && version <= 8 && value[8]&0xc0 == 0x80
}

func commandFingerprint(envelope commandEnvelope) [sha256.Size]byte {
	hash := sha256.New()
	writeString(hash, commandFingerprintDomain)
	writeUint32(hash, ContractVersion)
	writeString(hash, string(envelope.descriptor.Kind))
	writeString(hash, string(envelope.descriptor.RootKind))
	writeBytes(hash, envelope.commandID.value[:])
	writeBytes(hash, envelope.root.id.value[:])
	writeUint64(hash, envelope.root.generation)
	writeBytes(hash, envelope.root.intentDigest[:])
	writeBytes(hash, envelope.root.authorityDigest[:])
	writeString(hash, envelope.descriptor.OwnerCommand)
	writeString(hash, envelope.descriptor.ResolverCommand)
	writeString(hash, string(envelope.descriptor.Isolation))
	writeString(hash, string(envelope.descriptor.ResolverIsolation))
	writeString(hash, envelope.descriptor.RequiredSessionUser)
	writeString(hash, envelope.descriptor.RequiredCurrentUser)
	writeString(hash, envelope.descriptor.CanonicalSearchPath)
	writeUint8(hash, envelope.descriptor.MaximumAttempts)
	for _, sqlState := range envelope.descriptor.RetrySQLStates {
		writeString(hash, sqlState)
	}
	writeUint32(hash, envelope.descriptor.MinimumTargetCount)
	writeUint32(hash, envelope.descriptor.MinimumMutationCount)
	writeUint32(hash, envelope.descriptor.MinimumAuditCount)
	writeUint32(hash, envelope.descriptor.MinimumOutboxCount)
	writeBool(hash, envelope.descriptor.RequiresIdempotencyLedger)
	writeBool(hash, envelope.descriptor.RequiresAuthoritativeScope)
	writeString(hash, envelope.descriptor.RequiredResolverSessionUser)
	return sumDigest(hash)
}

// ledgerProofDigest binds only facts that the owner command can store in the
// immutable ledger before COMMIT. It intentionally contains no post-COMMIT
// resolver identity, resolution mode or resolution timestamp.
func ledgerProofDigest(result databaseResult) [sha256.Size]byte {
	hash := sha256.New()
	writeString(hash, ledgerProofDomain)
	writeUint32(hash, result.ContractVersion)
	writeUint32(hash, result.ABIVersion)
	writeString(hash, string(result.CommandKind))
	writeBytes(hash, result.CommandID.value[:])
	writeString(hash, string(result.RootKind))
	writeBytes(hash, result.RootID.value[:])
	writeUint64(hash, result.RootGenerationBefore)
	writeUint64(hash, result.RootGenerationAfter)
	writeBytes(hash, result.RootIntentDigest[:])
	writeBytes(hash, result.RootAuthorityDigest[:])
	writeString(hash, result.OwnerCommand)
	writeString(hash, result.ResolverCommand)
	writeBytes(hash, result.CommandFingerprint[:])
	writeUint32(hash, result.ScopeCount)
	writeBytes(hash, result.ScopeSetDigest[:])
	writeUint32(hash, result.TargetCount)
	writeBytes(hash, result.TargetSetDigest[:])
	writeUint32(hash, result.MutationCount)
	writeBytes(hash, result.MutationDigest[:])
	writeUint32(hash, result.AuditCount)
	writeBytes(hash, result.AuditDigest[:])
	writeUint32(hash, result.OutboxCount)
	writeBytes(hash, result.OutboxDigest[:])
	writeBytes(hash, result.RetryTraceDigest[:])
	for _, sqlState := range result.RetrySQLStates {
		writeString(hash, sqlState)
	}
	writeUint8(hash, result.AttemptCount)
	writeAuthoritySnapshot(hash, result.ExecutedOn)
	writeBool(hash, result.IdempotencyLedgerBound)
	writeTime(hash, result.LedgerRecordedAt)
	return sumDigest(hash)
}

// resolutionProofDigest is produced only after the resolver has observed the
// committed immutable ledger from an independent primary connection. It binds
// the stored ledger proof to the post-COMMIT identity and retry outcome.
func resolutionProofDigest(result databaseResult) [sha256.Size]byte {
	hash := sha256.New()
	writeString(hash, resolutionProofDomain)
	writeUint32(hash, result.ContractVersion)
	writeUint32(hash, result.ABIVersion)
	writeBytes(hash, result.LedgerProofDigest[:])
	writeBytes(hash, result.CommandID.value[:])
	writeBytes(hash, result.CommandFingerprint[:])
	writeString(hash, result.ResolverCommand)
	writeAuthoritySnapshot(hash, result.ResolvedOn)
	writeDurabilityWitness(hash, result.Durability)
	writeString(hash, string(result.CommitStatus))
	writeString(hash, string(result.ResolutionMode))
	writeTime(hash, result.ResolvedAt)
	return sumDigest(hash)
}

func validDatabaseResult(envelope commandEnvelope, result databaseResult) bool {
	descriptor := envelope.descriptor
	if result.ContractVersion != ContractVersion ||
		result.ABIVersion != OwnerCommandABIVersion ||
		result.CommandKind != descriptor.Kind ||
		result.CommandID != envelope.commandID ||
		result.RootKind != descriptor.RootKind ||
		result.RootID != envelope.root.id ||
		result.RootGenerationBefore != envelope.root.generation ||
		result.RootGenerationAfter <= result.RootGenerationBefore ||
		!sameDigest(result.RootIntentDigest, envelope.root.intentDigest) ||
		!sameDigest(result.RootAuthorityDigest, envelope.root.authorityDigest) ||
		result.OwnerCommand != descriptor.OwnerCommand ||
		result.ResolverCommand != descriptor.ResolverCommand ||
		!sameDigest(result.CommandFingerprint, envelope.fingerprint) ||
		result.ScopeCount == 0 || result.ScopeCount > MaximumDerivedScopes ||
		!nonzeroDigest(result.ScopeSetDigest) ||
		result.TargetCount < descriptor.MinimumTargetCount ||
		result.TargetCount > MaximumDerivedTargets ||
		!nonzeroDigest(result.TargetSetDigest) ||
		result.MutationCount < descriptor.MinimumMutationCount ||
		result.MutationCount > MaximumMutations ||
		!nonzeroDigest(result.MutationDigest) ||
		result.AuditCount < descriptor.MinimumAuditCount ||
		result.AuditCount > MaximumAuditEntries ||
		!nonzeroDigest(result.AuditDigest) ||
		result.OutboxCount < descriptor.MinimumOutboxCount ||
		result.OutboxCount > MaximumOutboxEntries ||
		!nonzeroDigest(result.OutboxDigest) ||
		!nonzeroDigest(result.RetryTraceDigest) ||
		!nonzeroDigest(result.LedgerProofDigest) ||
		!nonzeroDigest(result.ResolutionProofDigest) ||
		!validExecutionAuthoritySnapshot(result.ExecutedOn, descriptor) ||
		!validResolverAuthoritySnapshot(result.ResolvedOn, descriptor) ||
		!validDurabilityWitness(result) ||
		result.ExecutedOn.DatabaseOID != result.ResolvedOn.DatabaseOID ||
		result.ExecutedOn.DatabaseDeploymentID != result.ResolvedOn.DatabaseDeploymentID ||
		result.ExecutedOn.SystemIdentifier != result.ResolvedOn.SystemIdentifier ||
		result.ExecutedOn.PrimaryEpoch != result.ResolvedOn.PrimaryEpoch ||
		!sameDigest(result.ExecutedOn.PrimaryLeaseDigest, result.ResolvedOn.PrimaryLeaseDigest) ||
		result.ExecutedOn.TimelineID != result.ResolvedOn.TimelineID ||
		result.ResolvedOn.ObservedWALLSN < result.ExecutedOn.ObservedWALLSN ||
		(result.ExecutedOn.BackendPID == result.ResolvedOn.BackendPID &&
			result.ExecutedOn.BackendStart.Equal(result.ResolvedOn.BackendStart)) ||
		result.ResolvedOn.TransactionID == result.ExecutedOn.TransactionID ||
		result.AttemptCount == 0 || result.AttemptCount > descriptor.MaximumAttempts ||
		!validRetrySQLStateTrace(result.AttemptCount, result.RetrySQLStates, descriptor) ||
		!descriptor.RequiresIdempotencyLedger || !result.IdempotencyLedgerBound ||
		result.CommitStatus != CommitStatusCommitted ||
		(result.ResolutionMode != ResolutionAcknowledgedCommitLedger &&
			result.ResolutionMode != ResolutionAmbiguousCommitLedger) ||
		!validDatabaseTime(result.LedgerRecordedAt) ||
		!validDatabaseTime(result.ResolvedAt) ||
		result.ExecutedOn.BackendStart.After(result.LedgerRecordedAt) ||
		result.ExecutedOn.TransactionStartedAt.After(result.LedgerRecordedAt) ||
		result.ResolvedOn.BackendStart.After(result.ResolvedAt) ||
		result.ResolvedOn.TransactionStartedAt.Before(result.LedgerRecordedAt) ||
		result.ResolvedOn.TransactionStartedAt.After(result.ResolvedAt) ||
		result.ResolvedAt.Before(result.LedgerRecordedAt) {
		return false
	}
	expectedLedger := ledgerProofDigest(result)
	if !sameDigest(expectedLedger, result.LedgerProofDigest) {
		return false
	}
	expectedResolution := resolutionProofDigest(result)
	return sameDigest(expectedResolution, result.ResolutionProofDigest)
}

func validExecutionAuthoritySnapshot(identity AuthoritySnapshot, descriptor CommandDescriptor) bool {
	return validAuthorityIdentity(identity, descriptor.RequiredSessionUser, descriptor) &&
		identity.Isolation == descriptor.Isolation && !identity.ReadOnly
}

func validResolverAuthoritySnapshot(identity AuthoritySnapshot, descriptor CommandDescriptor) bool {
	return validAuthorityIdentity(identity, descriptor.RequiredResolverSessionUser, descriptor) &&
		identity.Isolation == descriptor.ResolverIsolation && identity.ReadOnly
}

func validAuthorityIdentity(
	identity AuthoritySnapshot,
	requiredSessionUser string,
	descriptor CommandDescriptor,
) bool {
	return identity.BackendPID > 0 && validDatabaseTime(identity.BackendStart) &&
		validDatabaseTime(identity.TransactionStartedAt) &&
		!identity.TransactionStartedAt.Before(identity.BackendStart) &&
		identity.DatabaseOID > 0 && validUUIDBytes(identity.DatabaseDeploymentID) &&
		identity.SystemIdentifier > 0 &&
		identity.PrimaryEpoch > 0 && identity.TimelineID > 0 &&
		nonzeroDigest(identity.PrimaryLeaseDigest) &&
		identity.ObservedWALLSN > 0 && identity.TransactionID > 0 &&
		identity.SessionUser == requiredSessionUser &&
		identity.CurrentUser == descriptor.RequiredCurrentUser &&
		validDatabaseIdentifier(identity.SessionUser) &&
		validDatabaseIdentifier(identity.CurrentUser) && !identity.InRecovery &&
		identity.SynchronousCommit == RequiredSynchronousCommit &&
		identity.RowSecurity && identity.SearchPath == descriptor.CanonicalSearchPath
}

func validDurabilityWitness(result databaseResult) bool {
	witness := result.Durability
	return validUUIDBytes(witness.DatabaseDeploymentID) &&
		witness.DatabaseDeploymentID == result.ExecutedOn.DatabaseDeploymentID &&
		witness.DatabaseDeploymentID == result.ResolvedOn.DatabaseDeploymentID &&
		witness.SystemIdentifier > 0 &&
		witness.SystemIdentifier == result.ExecutedOn.SystemIdentifier &&
		witness.SystemIdentifier == result.ResolvedOn.SystemIdentifier &&
		witness.PrimaryEpoch > 0 &&
		witness.PrimaryEpoch == result.ExecutedOn.PrimaryEpoch &&
		witness.PrimaryEpoch == result.ResolvedOn.PrimaryEpoch &&
		nonzeroDigest(witness.PrimaryLeaseDigest) &&
		sameDigest(witness.PrimaryLeaseDigest, result.ExecutedOn.PrimaryLeaseDigest) &&
		sameDigest(witness.PrimaryLeaseDigest, result.ResolvedOn.PrimaryLeaseDigest) &&
		witness.TimelineID > 0 && witness.TimelineID == result.ExecutedOn.TimelineID &&
		witness.TimelineID == result.ResolvedOn.TimelineID &&
		nonzeroDigest(witness.TimelineAncestryDigest) &&
		witness.CommitWALLSN > result.ExecutedOn.ObservedWALLSN &&
		result.ResolvedOn.ObservedWALLSN >= witness.CommitWALLSN &&
		nonzeroDigest(witness.CommitMarkerDigest) &&
		nonzeroDigest(witness.SynchronousStandbySetDigest) &&
		witness.RequiredStandbyQuorum > 0 &&
		witness.ConfirmedStandbyCount >= witness.RequiredStandbyQuorum &&
		witness.MinimumStandbyApplyLSN >= witness.CommitWALLSN &&
		nonzeroDigest(witness.FencingAuthorityDigest) &&
		witness.FencingAuthorityKeyVersion > 0 &&
		validDatabaseTime(witness.LeaseValidFrom) &&
		validDatabaseTime(witness.LeaseValidUntil) &&
		!witness.LeaseValidFrom.After(result.ExecutedOn.TransactionStartedAt) &&
		!witness.LeaseValidUntil.Before(result.ResolvedAt) &&
		validDatabaseTime(witness.ValidatedAt) &&
		!witness.ValidatedAt.Before(result.LedgerRecordedAt) &&
		!witness.ValidatedAt.After(result.ResolvedAt) &&
		nonzeroDigest(witness.ExternalAttestationDigest)
}

func validRetrySQLStateTrace(attemptCount uint8, trace [2]string, descriptor CommandDescriptor) bool {
	retries := int(attemptCount - 1)
	for index, sqlState := range trace {
		if index >= retries {
			if sqlState != "" {
				return false
			}
			continue
		}
		if sqlState != descriptor.RetrySQLStates[0] &&
			sqlState != descriptor.RetrySQLStates[1] {
			return false
		}
	}
	return true
}

func validDatabaseIdentifier(value string) bool {
	if len(value) == 0 || len(value) > 63 || value != strings.ToLower(value) {
		return false
	}
	for index, character := range []byte(value) {
		if (character >= 'a' && character <= 'z') || character == '_' ||
			(index > 0 && character >= '0' && character <= '9') {
			continue
		}
		return false
	}
	return true
}

func validDatabaseTime(value time.Time) bool {
	return !value.IsZero() && value.Nanosecond()%1_000 == 0
}

func nonzeroDigest(value [sha256.Size]byte) bool {
	return value != [sha256.Size]byte{}
}

func sameDigest(left, right [sha256.Size]byte) bool {
	return subtle.ConstantTimeCompare(left[:], right[:]) == 1
}

type binaryWriter interface {
	Write([]byte) (int, error)
}

func writeString(writer binaryWriter, value string) { writeBytes(writer, []byte(value)) }

func writeBytes(writer binaryWriter, value []byte) {
	writeUint32(writer, uint32(len(value)))
	_, _ = writer.Write(value)
}

func writeUint8(writer binaryWriter, value uint8) { _, _ = writer.Write([]byte{value}) }

func writeUint32(writer binaryWriter, value uint32) {
	var encoded [4]byte
	binary.BigEndian.PutUint32(encoded[:], value)
	_, _ = writer.Write(encoded[:])
}

func writeUint64(writer binaryWriter, value uint64) {
	var encoded [8]byte
	binary.BigEndian.PutUint64(encoded[:], value)
	_, _ = writer.Write(encoded[:])
}

func writeBool(writer binaryWriter, value bool) {
	if value {
		writeUint8(writer, 1)
		return
	}
	writeUint8(writer, 0)
}

func writeTime(writer binaryWriter, value time.Time) {
	writeUint64(writer, uint64(value.UTC().UnixMicro()))
}

func writeAuthoritySnapshot(writer binaryWriter, identity AuthoritySnapshot) {
	writeUint32(writer, uint32(identity.BackendPID))
	writeTime(writer, identity.BackendStart)
	writeTime(writer, identity.TransactionStartedAt)
	writeUint32(writer, identity.DatabaseOID)
	writeBytes(writer, identity.DatabaseDeploymentID[:])
	writeUint64(writer, identity.SystemIdentifier)
	writeUint64(writer, identity.PrimaryEpoch)
	writeBytes(writer, identity.PrimaryLeaseDigest[:])
	writeUint32(writer, identity.TimelineID)
	writeUint64(writer, identity.ObservedWALLSN)
	writeUint64(writer, identity.TransactionID)
	writeString(writer, identity.SessionUser)
	writeString(writer, identity.CurrentUser)
	writeString(writer, string(identity.Isolation))
	writeString(writer, identity.SynchronousCommit)
	writeBool(writer, identity.ReadOnly)
	writeBool(writer, identity.RowSecurity)
	writeBool(writer, identity.InRecovery)
	writeString(writer, identity.SearchPath)
}

func writeDurabilityWitness(writer binaryWriter, witness DurabilityWitness) {
	writeBytes(writer, witness.DatabaseDeploymentID[:])
	writeUint64(writer, witness.SystemIdentifier)
	writeUint64(writer, witness.PrimaryEpoch)
	writeBytes(writer, witness.PrimaryLeaseDigest[:])
	writeUint32(writer, witness.TimelineID)
	writeBytes(writer, witness.TimelineAncestryDigest[:])
	writeUint64(writer, witness.CommitWALLSN)
	writeBytes(writer, witness.CommitMarkerDigest[:])
	writeBytes(writer, witness.SynchronousStandbySetDigest[:])
	writeUint32(writer, witness.RequiredStandbyQuorum)
	writeUint32(writer, witness.ConfirmedStandbyCount)
	writeUint64(writer, witness.MinimumStandbyApplyLSN)
	writeBytes(writer, witness.FencingAuthorityDigest[:])
	writeUint64(writer, witness.FencingAuthorityKeyVersion)
	writeTime(writer, witness.LeaseValidFrom)
	writeTime(writer, witness.LeaseValidUntil)
	writeTime(writer, witness.ValidatedAt)
	writeBytes(writer, witness.ExternalAttestationDigest[:])
}

func sumDigest(hash binaryWriterWithSum) [sha256.Size]byte {
	var result [sha256.Size]byte
	copy(result[:], hash.Sum(nil))
	return result
}

type binaryWriterWithSum interface {
	binaryWriter
	Sum([]byte) []byte
}
