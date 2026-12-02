package main

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/checkouttoken"
	"github.com/w2cpay/w2c-crypto-pay/internal/platform/config"
)

func TestNewPaymentIntentRuntimeBuildsAndCloses(t *testing.T) {
	root := make([]byte, checkouttoken.RootKeySize)
	for index := range root {
		root[index] = byte(index + 1)
	}
	runtime, err := newPaymentIntentRuntime(
		&pgxpool.Pool{},
		config.PaymentIntentConfig{
			CheckoutBaseURL: "https://pay.example.com/gateway",
			RequestTimeout:  10 * time.Second,
			ClaimLease:      30 * time.Second,
		},
		root,
	)
	if err != nil {
		t.Fatalf("newPaymentIntentRuntime(): %v", err)
	}
	if runtime.handler == nil || runtime.tokens == nil {
		t.Fatal("payment intent runtime is incomplete")
	}
	if err := runtime.Close(); err != nil {
		t.Fatalf("Close(): %v", err)
	}
	if runtime.handler != nil || runtime.tokens != nil {
		t.Fatal("Close() retained runtime capabilities")
	}
	if err := runtime.Close(); err != nil {
		t.Fatalf("second Close(): %v", err)
	}
}

func TestPaymentIntentRuntimeCloseIsConcurrentSafe(t *testing.T) {
	root := make([]byte, checkouttoken.RootKeySize)
	for index := range root {
		root[index] = byte(index + 1)
	}
	runtime, err := newPaymentIntentRuntime(
		&pgxpool.Pool{},
		config.PaymentIntentConfig{
			CheckoutBaseURL: "https://pay.example.com/gateway",
			RequestTimeout:  10 * time.Second,
			ClaimLease:      30 * time.Second,
		},
		root,
	)
	if err != nil {
		t.Fatalf("newPaymentIntentRuntime(): %v", err)
	}

	const closerCount = 64
	start := make(chan struct{})
	results := make(chan error, closerCount)
	var closers sync.WaitGroup
	closers.Add(closerCount)
	for range closerCount {
		go func() {
			defer closers.Done()
			<-start
			results <- runtime.Close()
		}()
	}

	close(start)
	closers.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Errorf("Close(): %v", err)
		}
	}
	if runtime.handler != nil || runtime.tokens != nil {
		t.Fatal("concurrent Close() retained runtime capabilities")
	}
}

func TestNewPaymentIntentRuntimeRejectsInvalidConfiguration(t *testing.T) {
	validRoot := make([]byte, checkouttoken.RootKeySize)
	validConfig := config.PaymentIntentConfig{
		CheckoutBaseURL: "https://pay.example.com",
		RequestTimeout:  10 * time.Second,
		ClaimLease:      30 * time.Second,
	}
	tests := []struct {
		name   string
		pool   *pgxpool.Pool
		config config.PaymentIntentConfig
		root   []byte
	}{
		{
			name:   "nil pool",
			config: validConfig,
			root:   validRoot,
		},
		{
			name:   "short root key",
			pool:   &pgxpool.Pool{},
			config: validConfig,
			root:   validRoot[:checkouttoken.RootKeySize-1],
		},
		{
			name: "unsafe checkout URL",
			pool: &pgxpool.Pool{},
			config: config.PaymentIntentConfig{
				CheckoutBaseURL: "http://pay.example.com",
				RequestTimeout:  10 * time.Second,
				ClaimLease:      30 * time.Second,
			},
			root: validRoot,
		},
		{
			name: "invalid request timeout",
			pool: &pgxpool.Pool{},
			config: config.PaymentIntentConfig{
				CheckoutBaseURL: "https://pay.example.com",
				RequestTimeout:  50 * time.Millisecond,
				ClaimLease:      30 * time.Second,
			},
			root: validRoot,
		},
		{
			name: "invalid claim lease",
			pool: &pgxpool.Pool{},
			config: config.PaymentIntentConfig{
				CheckoutBaseURL: "https://pay.example.com",
				RequestTimeout:  10 * time.Second,
				ClaimLease:      4 * time.Second,
			},
			root: validRoot,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			runtime, err := newPaymentIntentRuntime(
				test.pool,
				test.config,
				test.root,
			)
			if runtime != nil ||
				!errors.Is(err, ErrInvalidPaymentIntentRuntime) {
				t.Fatalf("runtime=%v error=%v", runtime, err)
			}
		})
	}
}
