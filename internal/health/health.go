// Package health exposes minimal liveness and dependency health endpoints.
package health

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

const (
	StatusOK          = "ok"
	StatusUnavailable = "unavailable"
)

type Check func(context.Context) error

type Service struct {
	Database Check
	Redis    Check
	Timeout  time.Duration
	now      func() time.Time
}

type Component struct {
	Status    string `json:"status"`
	LatencyMS int64  `json:"latency_ms"`
}

type Response struct {
	Status     string               `json:"status"`
	CheckedAt  time.Time            `json:"checked_at"`
	Components map[string]Component `json:"components,omitempty"`
}

func New(database, redis Check, timeout time.Duration) *Service {
	return &Service{
		Database: database,
		Redis:    redis,
		Timeout:  timeout,
		now:      time.Now,
	}
}

func (s *Service) Register(router gin.IRouter) {
	router.GET("/health", s.live)
	router.GET("/health/live", s.live)
	router.GET("/health/ready", s.ready)
	router.GET("/health/database", s.database)
	router.GET("/health/redis", s.redis)
}

func (s *Service) live(c *gin.Context) {
	c.JSON(http.StatusOK, Response{
		Status:    StatusOK,
		CheckedAt: s.now().UTC(),
	})
}

func (s *Service) ready(c *gin.Context) {
	checks := map[string]Check{
		"database": s.Database,
		"redis":    s.Redis,
	}
	components, healthy := s.runChecks(c.Request.Context(), checks)
	writeResponse(c, components, healthy, s.now)
}

func (s *Service) database(c *gin.Context) {
	components, healthy := s.runChecks(c.Request.Context(), map[string]Check{"database": s.Database})
	writeResponse(c, components, healthy, s.now)
}

func (s *Service) redis(c *gin.Context) {
	components, healthy := s.runChecks(c.Request.Context(), map[string]Check{"redis": s.Redis})
	writeResponse(c, components, healthy, s.now)
}

func (s *Service) runChecks(parent context.Context, checks map[string]Check) (map[string]Component, bool) {
	results := make(map[string]Component, len(checks))
	var mutex sync.Mutex
	var wait sync.WaitGroup

	for name, check := range checks {
		name, check := name, check
		wait.Add(1)
		go func() {
			defer wait.Done()
			started := time.Now()
			status := StatusUnavailable
			if check != nil {
				ctx, cancel := context.WithTimeout(parent, s.Timeout)
				err := check(ctx)
				cancel()
				if err == nil {
					status = StatusOK
				}
			}
			elapsed := time.Since(started).Milliseconds()
			mutex.Lock()
			results[name] = Component{Status: status, LatencyMS: elapsed}
			mutex.Unlock()
		}()
	}
	wait.Wait()

	healthy := true
	for _, result := range results {
		if result.Status != StatusOK {
			healthy = false
			break
		}
	}
	return results, healthy
}

func writeResponse(c *gin.Context, components map[string]Component, healthy bool, now func() time.Time) {
	status := StatusOK
	code := http.StatusOK
	if !healthy {
		status = StatusUnavailable
		code = http.StatusServiceUnavailable
	}
	c.JSON(code, Response{
		Status:     status,
		CheckedAt:  now().UTC(),
		Components: components,
	})
}
