// Package m55startupgate implements the intentionally unwired Schema 55
// three-pool startup capability gate.
package m55startupgate

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentreconcilerjournalpg"
	"github.com/w2cpay/w2c-crypto-pay/internal/paymentreconcilerv2pg"
)

var (
	ErrInvalidConfiguration = errors.New("invalid M55 startup gate configuration")
	ErrCapabilityRejected   = errors.New("M55 startup capability rejected")
	ErrClosed               = errors.New("M55 startup capabilities closed")
)

const (
	DispatcherApplicationName = "w2cpay-m55-dispatcher"
	ReconcilerApplicationName = "w2cpay-m55-reconciler"
	PromoterApplicationName   = "w2cpay-m55-primary-promoter"
	// ParserSeedDSN contains no credential or deployment endpoint. Callers may
	// parse this exact constant once solely to obtain pgx's private provenance
	// markers, then pass it to NewConfigTemplate. Real DSNs are forbidden.
	ParserSeedDSN = "postgres://w2cpay_template@127.0.0.1:1/w2cpay_template?sslmode=disable"
)

type Inputs struct {
	Template   *ConfigTemplate
	Dispatcher ConnectionSpec
	Reconciler ConnectionSpec
	Promoter   ConnectionSpec
}

// ConfigTemplate is an owned copy of one caller-created pgxpool configuration.
// Open never parses a DSN or consults process environment; all three slots are
// derived from this same template and every effective public field is replaced
// and validated by the gate.
type ConfigTemplate struct{ config *pgxpool.Config }

func NewConfigTemplate(config *pgxpool.Config) (*ConfigTemplate, error) {
	if config == nil || config.ConnConfig == nil || config.ConnString() != ParserSeedDSN {
		return nil, ErrInvalidConfiguration
	}
	owned := config.Copy()
	cc := owned.ConnConfig
	cc.Host, cc.Port, cc.Database, cc.User, cc.Password = "127.0.0.1", 1, "w2cpay_template", "w2cpay_template", ""
	cc.TLSConfig, cc.ConnectTimeout, cc.DialFunc, cc.LookupFunc = nil, 0, nil, nil
	cc.BuildFrontend, cc.BuildContextWatcherHandler, cc.RuntimeParams = nil, nil, map[string]string{}
	cc.KerberosSrvName, cc.KerberosSpn, cc.Fallbacks, cc.SSLNegotiation = "", "", nil, ""
	cc.ValidateConnect, cc.AfterConnect, cc.OnNotice, cc.OnNotification, cc.OnPgError = nil, nil, nil, nil, nil
	cc.Tracer, cc.StatementCacheCapacity, cc.DescriptionCacheCapacity, cc.DefaultQueryExecMode = nil, 0, 0, 0
	owned.BeforeConnect, owned.AfterConnect, owned.BeforeAcquire, owned.PrepareConn, owned.AfterRelease, owned.BeforeClose, owned.ShouldPing = nil, nil, nil, nil, nil, nil, nil
	owned.MaxConnLifetime, owned.MaxConnLifetimeJitter, owned.MaxConnIdleTime, owned.MaxConns, owned.MinConns, owned.MinIdleConns, owned.HealthCheckPeriod = 0, 0, 0, 0, 0, 0, 0
	return &ConfigTemplate{config: owned}, nil
}

type ConnectionSpec struct {
	Host              string
	Port              uint16
	Database          string
	User              string
	Secret            *SecretLease
	Trust             *TrustBundle
	TLSServerName     string
	ConnectTimeout    time.Duration
	MinConns          int32
	MaxConns          int32
	MaxConnLifetime   time.Duration
	MaxConnIdleTime   time.Duration
	HealthCheckPeriod time.Duration
}

type secretState struct {
	mu       sync.Mutex
	value    []byte
	consumed bool
}
type SecretLease struct{ state *secretState }

func NewSecretLease(value []byte) (*SecretLease, error) {
	if len(value) < 16 || len(value) > 1024 || allZero(value) {
		return nil, ErrInvalidConfiguration
	}
	owned := append([]byte(nil), value...)
	return &SecretLease{state: &secretState{value: owned}}, nil
}
func (s *SecretLease) take() ([]byte, error) {
	if s == nil || s.state == nil {
		return nil, ErrInvalidConfiguration
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.consumed {
		return nil, ErrInvalidConfiguration
	}
	s.state.consumed = true
	value := s.state.value
	s.state.value = nil
	return value, nil
}

type TrustBundle struct{ roots *x509.CertPool }

func NewTrustBundlePEM(pem []byte) (*TrustBundle, error) {
	roots := x509.NewCertPool()
	owned := append([]byte(nil), pem...)
	defer clear(owned)
	if len(owned) == 0 || !roots.AppendCertsFromPEM(owned) {
		return nil, ErrInvalidConfiguration
	}
	return &TrustBundle{roots: roots}, nil
}

type Expected struct {
	Database         string
	DatabaseOID      uint32
	SystemIdentifier int64
	TimelineID       int32
	ClusterIdentity  [16]byte
	DeploymentEpoch  int64
	CatalogVersion   int32
	CatalogDigest    [32]byte
	ACLDigest        [32]byte
}

type poolKind uint8

const (
	dispatcherKind poolKind = iota + 1
	reconcilerKind
	promoterKind
)

type cohortOwner struct {
	mu         sync.RWMutex
	closed     bool
	pools      [3]*pgxpool.Pool
	closeOnce  sync.Once
	closeDone  chan struct{}
	closePools func([3]*pgxpool.Pool)
}

func (o *cohortOwner) withPool(kind poolKind, build func(*pgxpool.Pool) error) error {
	if o == nil || kind < dispatcherKind || kind > promoterKind {
		return ErrInvalidConfiguration
	}
	o.mu.RLock()
	defer o.mu.RUnlock()
	if o.closed || o.pools[kind-1] == nil {
		return ErrClosed
	}
	return build(o.pools[kind-1])
}

type DispatcherCapability struct{ owner *cohortOwner }
type ReconcilerCapability struct{ owner *cohortOwner }
type PromoterCapability struct{ owner *cohortOwner }

type Capabilities struct {
	Dispatcher DispatcherCapability
	Reconciler ReconcilerCapability
	Promoter   PromoterCapability
	epoch      int64
	owner      *cohortOwner
}

func (c *Capabilities) Epoch() (int64, error) {
	if c == nil || c.owner == nil {
		return 0, ErrInvalidConfiguration
	}
	c.owner.mu.RLock()
	defer c.owner.mu.RUnlock()
	if c.owner.closed {
		return 0, ErrClosed
	}
	return c.epoch, nil
}

func (c *Capabilities) Close(ctx context.Context) error {
	if c == nil || c.owner == nil || ctx == nil {
		return ErrInvalidConfiguration
	}
	o := c.owner
	o.closeOnce.Do(func() {
		o.mu.Lock()
		o.closed = true
		pools := o.pools
		o.pools = [3]*pgxpool.Pool{}
		o.closeDone = make(chan struct{})
		closePools := o.closePools
		if closePools == nil {
			closePools = func(pools [3]*pgxpool.Pool) {
				for _, pool := range pools {
					if pool != nil {
						pool.Close()
					}
				}
			}
		}
		done := o.closeDone
		o.mu.Unlock()
		go func() {
			defer close(done)
			closePools(pools)
		}()
	})
	o.mu.RLock()
	done := o.closeDone
	o.mu.RUnlock()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c DispatcherCapability) NewRepository() (*paymentreconcilerjournalpg.Repository, error) {
	var repository *paymentreconcilerjournalpg.Repository
	err := c.owner.withPool(dispatcherKind, func(pool *pgxpool.Pool) error {
		var err error
		repository, err = paymentreconcilerjournalpg.New(pool)
		return err
	})
	return repository, err
}

func (c ReconcilerCapability) NewRepository() (*paymentreconcilerv2pg.Repository, error) {
	var repository *paymentreconcilerv2pg.Repository
	err := c.owner.withPool(reconcilerKind, func(pool *pgxpool.Pool) error {
		resolver, err := paymentreconcilerv2pg.NewLockedResolver(pool)
		if err != nil {
			return ErrCapabilityRejected
		}
		repository, err = paymentreconcilerv2pg.NewRepository(pool, resolver)
		return err
	})
	return repository, err
}

func (c PromoterCapability) NewRepository() (*paymentreconcilerjournalpg.PromotionRepository, error) {
	var repository *paymentreconcilerjournalpg.PromotionRepository
	err := c.owner.withPool(promoterKind, func(pool *pgxpool.Pool) error {
		var err error
		repository, err = paymentreconcilerjournalpg.NewPromotion(pool)
		return err
	})
	return repository, err
}

type slot struct {
	kind       poolKind
	login      string
	capability string
	app        string
	config     *pgxpool.Config
}

func validateInputs(inputs Inputs, expected Expected) ([3]slot, error) {
	var slots [3]slot
	if !validExpected(expected) || inputs.Template == nil || inputs.Template.config == nil || inputs.Template.config.ConnConfig == nil {
		return slots, ErrInvalidConfiguration
	}
	specs := []ConnectionSpec{inputs.Dispatcher, inputs.Reconciler, inputs.Promoter}
	apps := []string{DispatcherApplicationName, ReconcilerApplicationName, PromoterApplicationName}
	logins := []string{"w2cpay_m55_dispatcher_login", "w2cpay_m55_reconciler_login", "w2cpay_m55_primary_promoter_login"}
	caps := []string{"w2cpay_m55_request_dispatcher", "w2cpay_m55_reconciler", "w2cpay_m55_primary_promoter"}
	for i, spec := range specs {
		if !validSpec(spec, expected, logins[i]) {
			return [3]slot{}, ErrInvalidConfiguration
		}
		slots[i] = slot{kind: poolKind(i + 1), login: logins[i], capability: caps[i], app: apps[i]}
	}
	for i := 0; i < len(slots); i++ {
		for j := i + 1; j < len(slots); j++ {
			if specs[i].Secret == specs[j].Secret {
				return [3]slot{}, ErrInvalidConfiguration
			}
		}
	}
	return slots, nil
}

func validSpec(s ConnectionSpec, expected Expected, login string) bool {
	if s.Secret == nil || s.Secret.state == nil {
		return false
	}
	if s.Host == "" || s.Host != strings.TrimSpace(s.Host) || strings.ContainsAny(s.Host, ",/\\\x00?#@") || !validHost(s.Host) || s.Port == 0 || s.Database != expected.Database || s.User != login || s.Trust == nil || s.Trust.roots == nil || s.TLSServerName != s.Host || s.ConnectTimeout <= 0 || s.ConnectTimeout > 30*time.Second || s.MaxConns <= 0 || s.MinConns < 0 || s.MinConns > s.MaxConns || s.MaxConnLifetime <= 0 || s.MaxConnIdleTime <= 0 || s.HealthCheckPeriod <= 0 {
		return false
	}
	return true
}

func validExpected(e Expected) bool {
	if strings.TrimSpace(e.Database) == "" || e.DatabaseOID == 0 || e.SystemIdentifier <= 0 || e.TimelineID <= 0 || e.DeploymentEpoch <= 0 || e.CatalogVersion <= 0 || allZero(e.ClusterIdentity[:]) || allZero(e.CatalogDigest[:]) || allZero(e.ACLDigest[:]) {
		return false
	}
	return true
}

func allZero(b []byte) bool {
	var aggregate byte
	for _, value := range b {
		aggregate |= value
	}
	return aggregate == 0
}

func preserveContext(ctx context.Context, err error) error {
	if errors.Is(err, context.Canceled) || (ctx != nil && errors.Is(ctx.Err(), context.Canceled)) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) || (ctx != nil && errors.Is(ctx.Err(), context.DeadlineExceeded)) {
		return context.DeadlineExceeded
	}
	return ErrCapabilityRejected
}

func validHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return host == ip.String()
	}
	if len(host) > 253 || host != strings.ToLower(host) {
		return false
	}
	if strings.Contains(host, ".") {
		digitsAndDots := true
		for _, r := range host {
			if (r < '0' || r > '9') && r != '.' {
				digitsAndDots = false
				break
			}
		}
		if digitsAndDots {
			return false
		}
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' {
				return false
			}
		}
	}
	return true
}
