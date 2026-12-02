package config

import (
	"strings"
	"testing"
	"time"
)

func validPaymentIntentConfig() PaymentIntentConfig {
	return PaymentIntentConfig{
		CheckoutBaseURL: "https://pay.example.com/gateway",
		RequestTimeout:  10 * time.Second,
		ClaimLease:      30 * time.Second,
	}
}

func TestValidatePaymentIntentConfig(t *testing.T) {
	for _, environment := range []string{
		"development",
		"test",
		"staging",
		"production",
	} {
		if err := validatePaymentIntentConfig(
			validPaymentIntentConfig(),
			environment,
		); err != nil {
			t.Fatalf("environment=%s error=%v", environment, err)
		}
	}
}

func TestValidatePaymentIntentConfigRejectsUnsafeValues(t *testing.T) {
	tests := []struct {
		name        string
		environment string
		mutate      func(*PaymentIntentConfig)
	}{
		{
			name: "short timeout",
			mutate: func(config *PaymentIntentConfig) {
				config.RequestTimeout = 99 * time.Millisecond
			},
		},
		{
			name: "long timeout",
			mutate: func(config *PaymentIntentConfig) {
				config.RequestTimeout = 31 * time.Second
			},
		},
		{
			name: "short lease",
			mutate: func(config *PaymentIntentConfig) {
				config.ClaimLease = 4 * time.Second
			},
		},
		{
			name: "long lease",
			mutate: func(config *PaymentIntentConfig) {
				config.ClaimLease = 121 * time.Second
			},
		},
		{
			name: "insufficient fence margin",
			mutate: func(config *PaymentIntentConfig) {
				config.ClaimLease = 11 * time.Second
			},
		},
		{
			name: "plain http",
			mutate: func(config *PaymentIntentConfig) {
				config.CheckoutBaseURL = "http://pay.example.com"
			},
		},
		{
			name: "credentials",
			mutate: func(config *PaymentIntentConfig) {
				config.CheckoutBaseURL =
					"https://user:password@pay.example.com"
			},
		},
		{
			name: "query",
			mutate: func(config *PaymentIntentConfig) {
				config.CheckoutBaseURL =
					"https://pay.example.com?mode=checkout"
			},
		},
		{
			name: "fragment",
			mutate: func(config *PaymentIntentConfig) {
				config.CheckoutBaseURL = "https://pay.example.com/#checkout"
			},
		},
		{
			name: "dot segment",
			mutate: func(config *PaymentIntentConfig) {
				config.CheckoutBaseURL =
					"https://pay.example.com/one/../admin"
			},
		},
		{
			name: "encoded path",
			mutate: func(config *PaymentIntentConfig) {
				config.CheckoutBaseURL =
					"https://pay.example.com/%2e%2e/admin"
			},
		},
		{
			name:        "production localhost",
			environment: "production",
			mutate: func(config *PaymentIntentConfig) {
				config.CheckoutBaseURL = "https://localhost"
			},
		},
		{
			name:        "production private ip",
			environment: "staging",
			mutate: func(config *PaymentIntentConfig) {
				config.CheckoutBaseURL = "https://10.0.0.1"
			},
		},
		{
			name: "upper hostname",
			mutate: func(config *PaymentIntentConfig) {
				config.CheckoutBaseURL = "https://PAY.example.com"
			},
		},
		{
			name: "invalid port",
			mutate: func(config *PaymentIntentConfig) {
				config.CheckoutBaseURL = "https://pay.example.com:99999"
			},
		},
		{
			name: "whitespace",
			mutate: func(config *PaymentIntentConfig) {
				config.CheckoutBaseURL = " https://pay.example.com"
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := validPaymentIntentConfig()
			test.mutate(&config)
			environment := test.environment
			if environment == "" {
				environment = "development"
			}
			err := validatePaymentIntentConfig(config, environment)
			if err == nil ||
				!strings.Contains(err.Error(), "W2CPAY_") {
				t.Fatalf("error=%v config=%#v", err, config)
			}
		})
	}
}
