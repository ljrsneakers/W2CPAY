// Package runtime provides signal-aware process lifecycle helpers.
package runtime

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// SignalContext is canceled on SIGINT or SIGTERM.
func SignalContext(parent context.Context) (context.Context, context.CancelFunc) {
	return signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
}

// RunHeartbeat keeps a worker-like process alive and emits a bounded
// dependency heartbeat until the context is canceled.
func RunHeartbeat(
	ctx context.Context,
	logger *slog.Logger,
	component string,
	interval time.Duration,
	timeout time.Duration,
	check func(context.Context) error,
) error {
	if check == nil {
		return errors.New("heartbeat check is required")
	}

	runCheck := func() {
		checkCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := check(checkCtx); err != nil {
			logger.Error("dependency heartbeat failed",
				slog.String("channel", component),
				slog.String("error", err.Error()),
			)
			return
		}
		logger.Info("process heartbeat", slog.String("channel", component))
	}

	runCheck()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			runCheck()
		}
	}
}
