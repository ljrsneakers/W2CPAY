package m55startupgate

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func expectedFixture() Expected {
	return Expected{
		Database:         "w2cpay_m55_three_pool_startup_fixture",
		DatabaseOID:      16384,
		SystemIdentifier: 123456,
		TimelineID:       1,
		ClusterIdentity:  [16]byte{0x85, 0, 0, 0, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 1},
		DeploymentEpoch:  7,
		CatalogVersion:   55,
		CatalogDigest:    [32]byte{1},
		ACLDigest:        [32]byte{2},
	}
}

func inputsFixture() Inputs {
	base := ConnectionSpec{Host: "postgres", Port: 5432, Database: "w2cpay_m55_three_pool_startup_fixture", Trust: &TrustBundle{roots: x509.NewCertPool()}, TLSServerName: "postgres", ConnectTimeout: time.Second, MaxConns: 2, MaxConnLifetime: time.Hour, MaxConnIdleTime: time.Minute, HealthCheckPeriod: time.Minute}
	d, r, p := base, base, base
	d.User, d.Secret = "w2cpay_m55_dispatcher_login", mustLease("dispatcher-secret")
	r.User, r.Secret = "w2cpay_m55_reconciler_login", mustLease("reconciler-secret")
	p.User, p.Secret = "w2cpay_m55_primary_promoter_login", mustLease("promoter-secret-1")
	return Inputs{Template: mustConfigTemplate(), Dispatcher: d, Reconciler: r, Promoter: p}
}

func mustConfigTemplate() *ConfigTemplate {
	config, err := pgxpool.ParseConfig(ParserSeedDSN)
	if err != nil {
		panic(err)
	}
	template, err := NewConfigTemplate(config)
	if err != nil {
		panic(err)
	}
	return template
}

func mustLease(value string) *SecretLease { lease, _ := NewSecretLease([]byte(value)); return lease }

func TestValidateInputsAndBuildOwnedConfig(t *testing.T) {
	e := expectedFixture()
	i := inputsFixture()
	slots, err := validateInputs(i, e)
	if err != nil {
		t.Fatal(err)
	}
	state := &gateState{expected: e, slot: slots[0]}
	c, err := buildConfig(i.Template, i.Dispatcher, []byte("dispatcher-secret"), slots[0], state)
	if err != nil {
		t.Fatal(err)
	}
	if c.AfterConnect == nil || c.PrepareConn == nil || c.AfterRelease == nil || c.ShouldPing == nil || c.BeforeConnect != nil || c.BeforeAcquire != nil || c.BeforeClose != nil || c.MaxConnLifetimeJitter != 0 || c.MinIdleConns != 0 || c.ConnConfig.ValidateConnect != nil || len(c.ConnConfig.Fallbacks) != 0 || c.ConnConfig.Password != "dispatcher-secret" || c.ConnConfig.RuntimeParams["application_name"] != DispatcherApplicationName || c.ConnConfig.TLSConfig == nil || c.ConnConfig.TLSConfig.InsecureSkipVerify {
		t.Fatal("owned config callback or identity policy drift")
	}
	pgConn := &pgconn.PgConn{}
	handler, ok := c.ConnConfig.BuildContextWatcherHandler(pgConn).(*pgconn.DeadlineContextWatcherHandler)
	if !ok || handler.DeadlineDelay != 0 || handler.Conn != pgConn.Conn() {
		t.Fatal("context watcher is not deadline-only; CancelRequest is forbidden")
	}
}

// This golden makes an upstream pgx Config surface change a deliberate review
// event. It is pinned to github.com/jackc/pgx/v5 v5.7.6 in go.mod.
func assertFieldShape(t *testing.T, typ reflect.Type, want []string) {
	t.Helper()
	if typ.NumField() != len(want) {
		t.Fatalf("%s field count changed: got %d want %d", typ, typ.NumField(), len(want))
	}
	for i, shape := range want {
		field := typ.Field(i)
		if got := field.Name + "|" + field.Type.String(); got != shape {
			t.Fatalf("%s field %d changed: got %q want %q", typ, i, got, shape)
		}
	}
}

func TestPGX576ConfigFieldShapeGolden(t *testing.T) {
	assertFieldShape(t, reflect.TypeOf(pgconn.Config{}), []string{"Host|string", "Port|uint16", "Database|string", "User|string", "Password|string", "TLSConfig|*tls.Config", "ConnectTimeout|time.Duration", "DialFunc|pgconn.DialFunc", "LookupFunc|pgconn.LookupFunc", "BuildFrontend|pgconn.BuildFrontendFunc", "BuildContextWatcherHandler|func(*pgconn.PgConn) ctxwatch.Handler", "RuntimeParams|map[string]string", "KerberosSrvName|string", "KerberosSpn|string", "Fallbacks|[]*pgconn.FallbackConfig", "SSLNegotiation|string", "ValidateConnect|pgconn.ValidateConnectFunc", "AfterConnect|pgconn.AfterConnectFunc", "OnNotice|pgconn.NoticeHandler", "OnNotification|pgconn.NotificationHandler", "OnPgError|pgconn.PgErrorHandler", "createdByParseConfig|bool"})
	assertFieldShape(t, reflect.TypeOf(pgx.ConnConfig{}), []string{"Config|pgconn.Config", "Tracer|pgx.QueryTracer", "connString|string", "StatementCacheCapacity|int", "DescriptionCacheCapacity|int", "DefaultQueryExecMode|pgx.QueryExecMode", "createdByParseConfig|bool"})
	assertFieldShape(t, reflect.TypeOf(pgxpool.Config{}), []string{"ConnConfig|*pgx.ConnConfig", "BeforeConnect|func(context.Context, *pgx.ConnConfig) error", "AfterConnect|func(context.Context, *pgx.Conn) error", "BeforeAcquire|func(context.Context, *pgx.Conn) bool", "PrepareConn|func(context.Context, *pgx.Conn) (bool, error)", "AfterRelease|func(*pgx.Conn) bool", "BeforeClose|func(*pgx.Conn)", "ShouldPing|func(context.Context, pgxpool.ShouldPingParams) bool", "MaxConnLifetime|time.Duration", "MaxConnLifetimeJitter|time.Duration", "MaxConnIdleTime|time.Duration", "MaxConns|int32", "MinConns|int32", "MinIdleConns|int32", "HealthCheckPeriod|time.Duration", "createdByParseConfig|bool"})
}

func TestOwnedResolverIgnoresGlobalDefaultResolverReplacement(t *testing.T) {
	marker := errors.New("global resolver used")
	original := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) { return nil, marker }}
	defer func() { net.DefaultResolver = original }()
	i, e := inputsFixture(), expectedFixture()
	slots, err := validateInputs(i, e)
	if err != nil {
		t.Fatal(err)
	}
	c, err := buildConfig(i.Template, i.Dispatcher, []byte("dispatcher-secret"), slots[0], &gateState{expected: e, slot: slots[0]})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, err = c.ConnConfig.LookupFunc(ctx, "does-not-exist.invalid")
	if errors.Is(err, marker) || (err != nil && fmt.Sprint(err) == marker.Error()) {
		t.Fatal("config captured mutable net.DefaultResolver")
	}
}

func TestSingleTemplateCopiesIgnoreMaliciousPostValidationPGEnvironment(t *testing.T) {
	i, e := inputsFixture(), expectedFixture()
	malicious := map[string]string{
		"PGHOST": "attacker.invalid,second.invalid", "PGPORT": "1,2", "PGDATABASE": "attacker", "PGUSER": "attacker", "PGPASSWORD": "attacker-password",
		"PGPASSFILE": "missing-passfile", "PGAPPNAME": "attacker-app", "PGCONNECT_TIMEOUT": "999", "PGSSLMODE": "disable", "PGSSLKEY": "missing-key", "PGSSLCERT": "missing-cert", "PGSSNI": "0", "PGSSLROOTCERT": "missing-root", "PGSSLPASSWORD": "attacker", "PGSSLNEGOTIATION": "direct", "PGTARGETSESSIONATTRS": "standby", "PGSERVICE": "missing-service", "PGSERVICEFILE": "missing-service-file", "PGTZ": "Pacific/Honolulu", "PGOPTIONS": "-c search_path=public",
	}
	for key, value := range malicious {
		t.Setenv(key, value)
	}
	slots, err := validateInputs(i, e)
	if err != nil {
		t.Fatal(err)
	}
	specs := []ConnectionSpec{i.Dispatcher, i.Reconciler, i.Promoter}
	secrets := [][]byte{[]byte("dispatcher-secret"), []byte("reconciler-secret"), []byte("promoter-secret-1")}
	for index := range slots {
		state := &gateState{expected: e, slot: slots[index]}
		config, err := buildConfig(i.Template, specs[index], secrets[index], slots[index], state)
		if err != nil {
			t.Fatalf("slot %d inherited PG environment: %v", index, err)
		}
		if !validEffectiveConfig(config, specs[index], slots[index], string(secrets[index])) {
			t.Fatalf("slot %d effective config drift", index)
		}
		if config.ConnConfig.Host != "postgres" || config.ConnConfig.Database != e.Database || config.ConnConfig.User != slots[index].login || config.ConnConfig.TLSConfig == nil || config.ConnConfig.TLSConfig.ServerName != "postgres" || config.ConnConfig.ConnectTimeout != time.Second {
			t.Fatalf("slot %d identity/TLS/timeout changed", index)
		}
	}
}

func TestConfigTemplateOwnsCopy(t *testing.T) {
	original, err := pgxpool.ParseConfig(ParserSeedDSN)
	if err != nil {
		t.Fatal(err)
	}
	original.ConnConfig.Host = "ambient-attacker.invalid"
	original.ConnConfig.Database = "ambient-attacker"
	original.ConnConfig.User = "ambient-attacker"
	original.ConnConfig.Password = "ambient-password"
	original.ConnConfig.RuntimeParams["application_name"] = "ambient-attacker"
	template, err := NewConfigTemplate(original)
	if err != nil {
		t.Fatal(err)
	}
	original.ConnConfig.Host = "mutated.invalid"
	original.ConnConfig.RuntimeParams["application_name"] = "mutated"
	if template.config.ConnConfig.Host != "127.0.0.1" || template.config.ConnConfig.Database != "w2cpay_template" || template.config.ConnConfig.User != "w2cpay_template" || template.config.ConnConfig.Password != "" || len(template.config.ConnConfig.RuntimeParams) != 0 || template.config.ConnConfig.Host == original.ConnConfig.Host {
		t.Fatal("template retained caller aliases")
	}
}

func TestConfigTemplateRejectsRealDSN(t *testing.T) {
	realConfig, err := pgxpool.ParseConfig("postgres://merchant:real-password@database.example:5432/payments?sslmode=require")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = NewConfigTemplate(realConfig); !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("real DSN accepted as parser seed: %v", err)
	}
}

func TestValidHostRequiresCanonicalForm(t *testing.T) {
	for _, host := range []string{"postgres", "db-1.example.com", "127.0.0.1", "2001:db8::1"} {
		if !validHost(host) {
			t.Fatalf("canonical host rejected: %q", host)
		}
	}
	for _, host := range []string{"POSTGRES", "Db.Example.com", "127.000.000.001", "2001:0db8:0:0:0:0:0:1"} {
		if validHost(host) {
			t.Fatalf("non-canonical host accepted: %q", host)
		}
	}
}

func TestValidateInputsRejectsAliasAndIdentitySwap(t *testing.T) {
	e := expectedFixture()
	for name, mutate := range map[string]func(*Inputs){
		"same_secret":   func(i *Inputs) { i.Reconciler.Secret = i.Dispatcher.Secret },
		"wrong_login":   func(i *Inputs) { i.Dispatcher.User = i.Reconciler.User },
		"wrong_db":      func(i *Inputs) { i.Promoter.Database = "replacement" },
		"fallback_host": func(i *Inputs) { i.Dispatcher.Host = "a,b" },
		"empty_secret":  func(i *Inputs) { i.Dispatcher.Secret = nil },
	} {
		t.Run(name, func(t *testing.T) {
			i := inputsFixture()
			mutate(&i)
			if _, err := validateInputs(i, e); !errors.Is(err, ErrInvalidConfiguration) {
				t.Fatalf("accepted invalid input: %v", err)
			}
		})
	}
}

func TestLoadSecretsRejectsActualAliasDespiteDifferentProviderIdentity(t *testing.T) {
	i := inputsFixture()
	i.Dispatcher.Secret = mustLease("same-actual-secret")
	i.Reconciler.Secret = mustLease("same-actual-secret")
	_, err := loadSecrets(context.Background(), []ConnectionSpec{i.Dispatcher, i.Reconciler, i.Promoter})
	if !errors.Is(err, ErrInvalidConfiguration) {
		t.Fatalf("actual secret alias accepted: %v", err)
	}
}

func TestValidateFactsAndCohort(t *testing.T) {
	e := expectedFixture()
	s := slot{kind: dispatcherKind, login: "w2cpay_m55_dispatcher_login", capability: "w2cpay_m55_request_dispatcher", app: DispatcherApplicationName}
	f := facts{session: s.login, current: s.login, database: e.Database, databaseOID: int64(e.DatabaseOID), serverMajor: 16, tls: true, readOnly: true, searchPath: "pg_catalog", application: s.app, timeZone: "UTC", dateStyle: "ISO, YMD", clientEncoding: "UTF8", rowSecurity: "on", statementTimeout: "5s", lockTimeout: "2s", idleTxTimeout: "5s", systemID: e.SystemIdentifier, timeline: e.TimelineID, clusterID: e.ClusterIdentity, epoch: e.DeploymentEpoch, catalogVersion: e.CatalogVersion, observedAt: time.Now(), membershipCount: 1, roleGraphOK: true, functionCatalogOK: true, aclSurfaceOK: true, catalogDigest: e.CatalogDigest, aclDigest: e.ACLDigest, backendPID: 10}
	if !validFacts(f, s, e) {
		t.Fatal("valid facts rejected")
	}
	mutations := map[string]func(*facts){
		"login": func(f *facts) { f.session = "swapped" }, "database": func(f *facts) { f.databaseOID++ }, "system": func(f *facts) { f.systemID++ }, "timeline": func(f *facts) { f.timeline++ }, "epoch": func(f *facts) { f.epoch++ }, "catalog_version": func(f *facts) { f.catalogVersion++ }, "catalog_digest": func(f *facts) { f.catalogDigest[0]++ }, "acl_digest": func(f *facts) { f.aclDigest[0]++ }, "role": func(f *facts) { f.roleGraphOK = false }, "catalog": func(f *facts) { f.functionCatalogOK = false }, "acl": func(f *facts) { f.aclSurfaceOK = false }, "readonly": func(f *facts) { f.readOnly = false }, "recovery": func(f *facts) { f.recovery = true }, "app": func(f *facts) { f.application = "dirty" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			got := f
			mutate(&got)
			if validFacts(got, s, e) {
				t.Fatal("mutated facts accepted")
			}
		})
	}
	f2, f3 := f, f
	f2.backendPID, f3.backendPID = 11, 12
	if !sameCohort([]facts{f, f2, f3}) {
		t.Fatal("valid cohort rejected")
	}
	f3.epoch++
	if sameCohort([]facts{f, f2, f3}) {
		t.Fatal("drifted cohort accepted")
	}
}

func TestCloseInvalidatesOpaqueHandles(t *testing.T) {
	owner := &cohortOwner{}
	c := &Capabilities{owner: owner, Dispatcher: DispatcherCapability{owner}, Reconciler: ReconcilerCapability{owner}, Promoter: PromoterCapability{owner}}
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Dispatcher.NewRepository(); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if got := preserveContext(context.Background(), errors.New("password=secret")); !errors.Is(got, ErrCapabilityRejected) || got.Error() == "password=secret" {
		t.Fatal("error was not redacted")
	}
}

func TestCloseIsBoundedSharedAndClosesAdmissionBeforeWaiting(t *testing.T) {
	block := make(chan struct{})
	var closeCalls atomic.Int32
	owner := &cohortOwner{
		pools: [3]*pgxpool.Pool{{}, {}, {}},
		closePools: func([3]*pgxpool.Pool) {
			closeCalls.Add(1)
			<-block
		},
	}
	caps := Capabilities{owner: owner, Dispatcher: DispatcherCapability{owner}, Reconciler: ReconcilerCapability{owner}, Promoter: PromoterCapability{owner}}
	copyOfCaps := caps

	const callers = 8
	var wg sync.WaitGroup
	wg.Add(callers)
	results := make(chan error, callers)
	for n := 0; n < callers; n++ {
		go func(useCopy bool) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
			defer cancel()
			if useCopy {
				results <- copyOfCaps.Close(ctx)
			} else {
				results <- caps.Close(ctx)
			}
		}(n%2 == 0)
	}
	wg.Wait()
	close(results)
	for err := range results {
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("unbounded close did not preserve deadline: %v", err)
		}
	}
	if closeCalls.Load() != 1 {
		t.Fatalf("physical close started %d times", closeCalls.Load())
	}
	if _, err := caps.Dispatcher.NewRepository(); !errors.Is(err, ErrClosed) {
		t.Fatalf("repository admission remained open: %v", err)
	}
	close(block)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := copyOfCaps.Close(ctx); err != nil {
		t.Fatalf("repeat close did not observe shared completion: %v", err)
	}
}
