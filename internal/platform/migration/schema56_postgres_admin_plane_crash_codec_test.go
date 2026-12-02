package migration

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"
)

func TestSchema56PostgresAdminPlaneCrashRecordCodecRoundTripsEveryPhase(t *testing.T) {
	t.Parallel()
	manifest, records := schema56PostgresAdminPlaneCrashCodecFixture(t)
	for _, record := range records {
		raw, err := schema56PostgresAdminPlaneMarshalCrashRecord(record, manifest)
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) != schema56PostgresAdminPlaneCrashRecordCodecSize {
			t.Fatalf("phase %d raw size = %d", record.phase, len(raw))
		}
		decoded, err := schema56PostgresAdminPlaneUnmarshalCrashRecord(raw, manifest)
		if err != nil || decoded != record {
			t.Fatalf("phase %d decoded/error = %#v/%v", record.phase, decoded, err)
		}
		again, err := schema56PostgresAdminPlaneMarshalCrashRecord(decoded, manifest)
		if err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("phase %d canonical bytes changed: %v", record.phase, err)
		}
	}
}

func TestSchema56PostgresAdminPlaneCrashChainCodecRoundTripsExactPrefixes(t *testing.T) {
	t.Parallel()
	manifest, records := schema56PostgresAdminPlaneCrashCodecFixture(t)
	for count := 1; count <= len(records); count++ {
		raw, err := schema56PostgresAdminPlaneMarshalCrashChain(records[:count], manifest)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := schema56PostgresAdminPlaneUnmarshalCrashChain(raw, manifest)
		if err != nil || len(decoded) != count {
			t.Fatalf("count %d decoded/error = %d/%v", count, len(decoded), err)
		}
		for index := range decoded {
			if decoded[index] != records[index] {
				t.Fatalf("count/index %d/%d changed", count, index)
			}
		}
		again, err := schema56PostgresAdminPlaneMarshalCrashChain(decoded, manifest)
		if err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("count %d canonical bytes changed: %v", count, err)
		}
	}
}

func TestSchema56PostgresAdminPlaneCrashRecordCodecRejectsEveryByteTamper(t *testing.T) {
	t.Parallel()
	manifest, records := schema56PostgresAdminPlaneCrashCodecFixture(t)
	for _, record := range records {
		raw, err := schema56PostgresAdminPlaneMarshalCrashRecord(record, manifest)
		if err != nil {
			t.Fatal(err)
		}
		for index := range raw {
			tampered := append([]byte(nil), raw...)
			tampered[index] ^= 0xff
			if _, err := schema56PostgresAdminPlaneUnmarshalCrashRecord(tampered, manifest); !errors.Is(
				err, errSchema56PostgresAdminPlaneCrashRecovery,
			) {
				t.Fatalf("phase %d byte %d tamper error = %v", record.phase, index, err)
			}
		}
	}
}

func TestSchema56PostgresAdminPlaneCrashCodecRejectsMalformedFramingAndManifest(t *testing.T) {
	t.Parallel()
	manifest, records := schema56PostgresAdminPlaneCrashCodecFixture(t)
	recordRaw, err := schema56PostgresAdminPlaneMarshalCrashRecord(records[0], manifest)
	if err != nil {
		t.Fatal(err)
	}
	chainRaw, err := schema56PostgresAdminPlaneMarshalCrashChain(records, manifest)
	if err != nil {
		t.Fatal(err)
	}
	wrongManifest := manifest
	wrongManifest.baseBusinessContractSHA256[0] ^= 0xff
	wrongManifest.factsSHA256 = schema56PostgresAdminPlaneCrashManifestSHA256(wrongManifest)
	recordCases := [][]byte{
		nil,
		recordRaw[:len(recordRaw)-1],
		append(append([]byte(nil), recordRaw...), 0),
		func() []byte { value := append([]byte(nil), recordRaw...); value[0] ^= 1; return value }(),
		func() []byte {
			value := append([]byte(nil), recordRaw...)
			offset := len(schema56PostgresAdminPlaneCrashRecordCodecDomain) + 3*sha256.Size + 1 + 2*sha256.Size + 8 + sha256.Size
			value[offset] = 2
			return value
		}(),
	}
	for index, raw := range recordCases {
		if _, err := schema56PostgresAdminPlaneUnmarshalCrashRecord(raw, manifest); !errors.Is(
			err, errSchema56PostgresAdminPlaneCrashRecovery,
		) {
			t.Fatalf("record case %d error = %v", index, err)
		}
	}
	if _, err := schema56PostgresAdminPlaneUnmarshalCrashRecord(recordRaw, wrongManifest); !errors.Is(
		err, errSchema56PostgresAdminPlaneCrashRecovery,
	) {
		t.Fatalf("cross-manifest record error = %v", err)
	}

	prefixSize := len(schema56PostgresAdminPlaneCrashChainCodecDomain)
	chainCases := [][]byte{
		nil,
		chainRaw[:len(chainRaw)-1],
		append(append([]byte(nil), chainRaw...), 0),
		func() []byte { value := append([]byte(nil), chainRaw...); value[0] ^= 1; return value }(),
		func() []byte { value := append([]byte(nil), chainRaw...); value[prefixSize] = 0; return value }(),
		func() []byte { value := append([]byte(nil), chainRaw...); value[prefixSize] = 4; return value }(),
		func() []byte { value := append([]byte(nil), chainRaw...); value[prefixSize+4] ^= 1; return value }(),
	}
	for index, raw := range chainCases {
		if _, err := schema56PostgresAdminPlaneUnmarshalCrashChain(raw, manifest); !errors.Is(
			err, errSchema56PostgresAdminPlaneCrashRecovery,
		) {
			t.Fatalf("chain case %d error = %v", index, err)
		}
	}
	if _, err := schema56PostgresAdminPlaneUnmarshalCrashChain(chainRaw, wrongManifest); !errors.Is(
		err, errSchema56PostgresAdminPlaneCrashRecovery,
	) {
		t.Fatalf("cross-manifest chain error = %v", err)
	}
}

func TestSchema56PostgresAdminPlaneCrashCodecRejectsChainSpliceAndSelectorSplice(t *testing.T) {
	t.Parallel()
	manifest, records := schema56PostgresAdminPlaneCrashCodecFixture(t)
	spliced := records[0]
	spliced.owner.selectorSHA256 = sha256.Sum256([]byte("different-selector"))
	spliced.owner.factsSHA256 = schema56PostgresAdminPlaneCrashOwnerSHA256(spliced.owner)
	spliced.factsSHA256 = schema56PostgresAdminPlaneCrashRecordSHA256(spliced)
	if err := schema56PostgresAdminPlaneValidateCrashRecord(spliced, manifest); !errors.Is(
		err, errSchema56PostgresAdminPlaneCrashRecovery,
	) {
		t.Fatalf("selector splice error = %v", err)
	}
	if _, err := schema56PostgresAdminPlaneMarshalCrashRecord(spliced, manifest); !errors.Is(
		err, errSchema56PostgresAdminPlaneCrashRecovery,
	) {
		t.Fatalf("selector splice marshal error = %v", err)
	}

	for _, bad := range [][]schema56PostgresAdminPlaneCrashRecord{
		{records[1]},
		{records[0], records[2]},
		{records[1], records[0]},
		{records[0], records[1], records[1]},
		{records[0], records[1], records[2], records[2]},
	} {
		if _, err := schema56PostgresAdminPlaneMarshalCrashChain(bad, manifest); !errors.Is(
			err, errSchema56PostgresAdminPlaneCrashRecovery,
		) {
			t.Fatalf("spliced chain error = %v", err)
		}
	}
}

func schema56PostgresAdminPlaneCrashCodecFixture(t *testing.T) (
	schema56PostgresAdminPlaneCrashManifest,
	[]schema56PostgresAdminPlaneCrashRecord,
) {
	t.Helper()
	_, _, manifest, owner, stoppedTruth := schema56PostgresAdminPlaneCrashValidFixture(t)
	key := schema56PostgresAdminPlaneCrashKey{
		selectorSHA256:       owner.selectorSHA256,
		stoppedReceiptSHA256: stoppedTruth.stoppedReceiptSHA256,
		manifestSHA256:       manifest.factsSHA256,
	}
	stopped, err := schema56PostgresAdminPlaneNewCrashRecord(schema56PostgresAdminPlaneCrashTransition{
		key: key, phase: schema56PostgresAdminPlaneDurableStopped55, owner: owner, manifest: manifest,
	}, stoppedTruth)
	if err != nil {
		t.Fatal(err)
	}
	dirtyTruth := schema56PostgresAdminPlaneCrashTruthForPhase(manifest, stoppedTruth, schema56PostgresAdminPlaneDurableDirty56)
	dirty, err := schema56PostgresAdminPlaneNewCrashRecord(schema56PostgresAdminPlaneCrashTransition{
		key: key, phase: schema56PostgresAdminPlaneDurableDirty56, owner: owner, prior: stopped, manifest: manifest,
	}, dirtyTruth)
	if err != nil {
		t.Fatal(err)
	}
	cleanTruth := schema56PostgresAdminPlaneCrashTruthForPhase(manifest, stoppedTruth, schema56PostgresAdminPlaneDurableClean56)
	clean, err := schema56PostgresAdminPlaneNewCrashRecord(schema56PostgresAdminPlaneCrashTransition{
		key: key, phase: schema56PostgresAdminPlaneDurableClean56, owner: owner, prior: dirty, manifest: manifest,
	}, cleanTruth)
	if err != nil {
		t.Fatal(err)
	}
	return manifest, []schema56PostgresAdminPlaneCrashRecord{stopped, dirty, clean}
}
