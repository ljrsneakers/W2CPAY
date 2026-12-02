package m55startupgate

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

func goldenFieldDescriptions() []pgconn.FieldDescription {
	fields := make([]pgconn.FieldDescription, len(factsABI))
	for i, column := range factsABI {
		fields[i] = pgconn.FieldDescription{Name: column.name, DataTypeOID: column.pgOID}
	}
	return fields
}

func TestFactsABIGoldenRejectsStructuralDrift(t *testing.T) {
	golden := goldenFieldDescriptions()
	if !validateFactsABI(golden) {
		t.Fatal("31-column golden rejected")
	}
	tests := map[string]func([]pgconn.FieldDescription) []pgconn.FieldDescription{
		"missing": func(v []pgconn.FieldDescription) []pgconn.FieldDescription { return v[:len(v)-1] },
		"extra": func(v []pgconn.FieldDescription) []pgconn.FieldDescription {
			return append(v, pgconn.FieldDescription{Name: "extra", DataTypeOID: pgtype.TextOID})
		},
		"reordered": func(v []pgconn.FieldDescription) []pgconn.FieldDescription { v[0], v[1] = v[1], v[0]; return v },
		"renamed":   func(v []pgconn.FieldDescription) []pgconn.FieldDescription { v[8].Name = "application"; return v },
		"type_drift": func(v []pgconn.FieldDescription) []pgconn.FieldDescription {
			v[14].DataTypeOID = pgtype.Int4OID
			return v
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			copyOfGolden := append([]pgconn.FieldDescription(nil), golden...)
			if validateFactsABI(mutate(copyOfGolden)) {
				t.Fatal("ABI drift accepted")
			}
		})
	}
}

type valueScanner struct{ values []any }

func (s valueScanner) Scan(dest ...any) error {
	if len(dest) != len(s.values) {
		return errors.New("arity")
	}
	for i, value := range s.values {
		if value == nil {
			return errors.New("null")
		}
		target := reflect.ValueOf(dest[i])
		if target.Kind() != reflect.Pointer || target.IsNil() {
			return errors.New("destination")
		}
		source := reflect.ValueOf(value)
		if !source.Type().AssignableTo(target.Elem().Type()) {
			return errors.New("type")
		}
		target.Elem().Set(source)
	}
	return nil
}

type scriptedFactsRows struct {
	fields []pgconn.FieldDescription
	rows   [][]any
	index  int
	err    error
}

func (r *scriptedFactsRows) FieldDescriptions() []pgconn.FieldDescription { return r.fields }
func (r *scriptedFactsRows) Next() bool {
	if r.index+1 >= len(r.rows) {
		return false
	}
	r.index++
	return true
}
func (r *scriptedFactsRows) Scan(dest ...any) error {
	if r.index < 0 || r.index >= len(r.rows) {
		return errors.New("no current row")
	}
	return (valueScanner{values: r.rows[r.index]}).Scan(dest...)
}
func (r *scriptedFactsRows) Err() error { return r.err }

func validFactsValues() []any {
	return []any{"w2cpay_m55_dispatcher_login", "w2cpay_m55_dispatcher_login", "w2cpay_m55_three_pool_startup_fixture", int64(16384), int32(16), false, true, "pg_catalog", DispatcherApplicationName, int64(123456), int32(1), int32(0), true, pgtype.UUID{Bytes: [16]byte{1}, Valid: true}, int64(7), int32(55), time.Unix(1, 0).UTC(), int64(1), true, true, true, make([]byte, 32), make([]byte, 32), false, "UTC", "ISO, YMD", "UTF8", "on", "5s", "2s", "5s"}
}

func TestFactsScanDestinationsRejectEveryNULLAndArityDrift(t *testing.T) {
	values := validFactsValues()
	if _, ok := scanFactsRow(valueScanner{values: values}); !ok {
		t.Fatal("valid scan rejected")
	}
	for i := range values {
		t.Run(factsABI[i].name, func(t *testing.T) {
			mutated := append([]any(nil), values...)
			mutated[i] = nil
			if _, ok := scanFactsRow(valueScanner{values: mutated}); ok {
				t.Fatal("NULL accepted")
			}
		})
	}
	if _, ok := scanFactsRow(valueScanner{values: values[:len(values)-1]}); ok {
		t.Fatal("short row accepted")
	}
	if _, ok := scanFactsRow(valueScanner{values: append(values, "extra")}); ok {
		t.Fatal("long row accepted")
	}
}

func TestFactsScanClearsDigestSourceAliases(t *testing.T) {
	for _, failAfterDigests := range []bool{false, true} {
		name := "success"
		if failAfterDigests {
			name = "later_scan_failure"
		}
		t.Run(name, func(t *testing.T) {
			values := validFactsValues()
			catalog := values[21].([]byte)
			acl := values[22].([]byte)
			for i := range catalog {
				catalog[i] = 0xa5
				acl[i] = 0x5a
			}
			if failAfterDigests {
				values[30] = nil
			}

			_, ok := scanFactsRow(valueScanner{values: values})
			if ok == failAfterDigests {
				t.Fatalf("unexpected scan result: ok=%v", ok)
			}
			if !allZero(catalog) || !allZero(acl) {
				t.Fatal("digest source alias was not cleared")
			}
		})
	}
}

func TestFactsRowCardinalityAndStreamErrors(t *testing.T) {
	fields, values := goldenFieldDescriptions(), validFactsValues()
	if _, ok := readFactsRows(&scriptedFactsRows{fields: fields, rows: [][]any{values}, index: -1}); !ok {
		t.Fatal("one row rejected")
	}
	for name, rows := range map[string][][]any{"zero": nil, "duplicate": {values, values}} {
		t.Run(name, func(t *testing.T) {
			if _, ok := readFactsRows(&scriptedFactsRows{fields: fields, rows: rows, index: -1}); ok {
				t.Fatal("cardinality drift accepted")
			}
		})
	}
	if _, ok := readFactsRows(&scriptedFactsRows{fields: fields, rows: [][]any{values}, index: -1, err: errors.New("stream")}); ok {
		t.Fatal("stream error accepted")
	}
}

func TestCohortRejectsDuplicateBackendAndEvidenceMismatches(t *testing.T) {
	e := expectedFixture()
	base := facts{databaseOID: int64(e.DatabaseOID), systemID: e.SystemIdentifier, timeline: e.TimelineID, clusterID: e.ClusterIdentity, epoch: e.DeploymentEpoch, catalogVersion: e.CatalogVersion, catalogDigest: e.CatalogDigest, aclDigest: e.ACLDigest, backendPID: 1}
	a, b, c := base, base, base
	b.backendPID, c.backendPID = 2, 3
	if !sameCohort([]facts{a, b, c}) {
		t.Fatal("valid cohort rejected")
	}
	for name, mutate := range map[string]func(*facts){
		"timeline": func(f *facts) { f.timeline++ },
		"epoch":    func(f *facts) { f.epoch++ },
		"catalog":  func(f *facts) { f.catalogDigest[0]++ },
		"acl":      func(f *facts) { f.aclDigest[0]++ },
		"cluster":  func(f *facts) { f.clusterID[0]++ },
	} {
		t.Run(name, func(t *testing.T) {
			drift := c
			mutate(&drift)
			if sameCohort([]facts{a, b, drift}) {
				t.Fatal("mismatch accepted")
			}
		})
	}
	if sameCohort([]facts{a, b, b}) {
		t.Fatal("duplicate backend accepted")
	}
	if sameCohort([]facts{a, b}) || sameCohort([]facts{a, b, c, c}) {
		t.Fatal("cohort arity drift accepted")
	}
	recheck := []facts{a, b, c}
	recheck[0].aclDigest[0]++
	if sameEvidence([]facts{a, b, c}, recheck) {
		t.Fatal("cross-round drift accepted")
	}
}

func TestEverySlotRejectsOtherSlotIdentity(t *testing.T) {
	e := expectedFixture()
	slots := []slot{
		{kind: dispatcherKind, login: "w2cpay_m55_dispatcher_login", capability: "w2cpay_m55_request_dispatcher", app: DispatcherApplicationName},
		{kind: reconcilerKind, login: "w2cpay_m55_reconciler_login", capability: "w2cpay_m55_reconciler", app: ReconcilerApplicationName},
		{kind: promoterKind, login: "w2cpay_m55_primary_promoter_login", capability: "w2cpay_m55_primary_promoter", app: PromoterApplicationName},
	}
	for i, want := range slots {
		for j, wrong := range slots {
			if i == j {
				continue
			}
			f := validFactsForSlot(want, e, uint32(i+1))
			f.session, f.current, f.application = wrong.login, wrong.login, wrong.app
			if validFacts(f, want, e) {
				t.Fatalf("slot %d accepted slot %d identity", i, j)
			}
		}
	}
}

func validFactsForSlot(s slot, e Expected, pid uint32) facts {
	return facts{session: s.login, current: s.login, database: e.Database, databaseOID: int64(e.DatabaseOID), serverMajor: 16, readOnly: true, tls: true, searchPath: "pg_catalog", application: s.app, systemID: e.SystemIdentifier, timeline: e.TimelineID, clusterID: e.ClusterIdentity, epoch: e.DeploymentEpoch, catalogVersion: e.CatalogVersion, observedAt: time.Unix(1, 0), membershipCount: 1, roleGraphOK: true, functionCatalogOK: true, aclSurfaceOK: true, catalogDigest: e.CatalogDigest, aclDigest: e.ACLDigest, timeZone: "UTC", dateStyle: "ISO, YMD", clientEncoding: "UTF8", rowSecurity: "on", statementTimeout: "5s", lockTimeout: "2s", idleTxTimeout: "5s", backendPID: pid}
}
