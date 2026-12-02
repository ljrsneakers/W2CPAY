package runtime

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

func TestRunHeartbeatStopsWithContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var checks atomic.Int32
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	done := make(chan error, 1)
	go func() {
		done <- RunHeartbeat(ctx, logger, "worker", 5*time.Millisecond, time.Second, func(context.Context) error {
			if checks.Add(1) >= 2 {
				cancel()
			}
			return nil
		})
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("RunHeartbeat() error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("RunHeartbeat did not stop after cancellation")
	}
	if checks.Load() < 2 {
		t.Fatalf("expected repeated heartbeat, got %d checks", checks.Load())
	}
}
