package main

import (
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/w2cpay/w2c-crypto-pay/internal/metrics"
)

// poolStatReader adapts a *pgxpool.Pool to the metrics package's pgx-decoupled
// PoolStat snapshot. Keeping this adapter in cmd/api (rather than in the metrics
// package) is deliberate: it confines the pgx dependency to the wiring layer so
// the metrics package remains dependency-free and can never be tempted to query
// the database. The returned closure is invoked by the registry at scrape time,
// reading a fresh, cheap in-memory snapshot on each call.
func poolStatReader(pool *pgxpool.Pool) func() metrics.PoolStat {
	return func() metrics.PoolStat {
		s := pool.Stat()
		return metrics.PoolStat{
			AcquiredConns:        s.AcquiredConns(),
			IdleConns:            s.IdleConns(),
			TotalConns:           s.TotalConns(),
			MaxConns:             s.MaxConns(),
			ConstructingConns:    s.ConstructingConns(),
			AcquireCount:         s.AcquireCount(),
			EmptyAcquireCount:    s.EmptyAcquireCount(),
			CanceledAcquireCount: s.CanceledAcquireCount(),
		}
	}
}
