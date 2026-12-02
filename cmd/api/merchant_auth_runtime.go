package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	goredis "github.com/redis/go-redis/v9"
	"github.com/w2cpay/w2c-crypto-pay/internal/merchantauth"
)

const (
	merchantAPIProbePermission = "payment_intent.create"
	merchantAPIProbeBody       = "{}"
	merchantAPIProbeSuccess    = `{"success":true,"data":{"authenticated":true}}`
	merchantAPIInvalidRequest  = `{"success":false,"error":{"code":"INVALID_AUTH_REQUEST","message":"invalid authentication request"}}`
	merchantAPIDependencyError = `{"success":false,"error":{"code":"AUTH_DEPENDENCY_UNAVAILABLE","message":"authentication temporarily unavailable"}}`
)

var ErrInvalidMerchantAuthRuntime = errors.New(
	"invalid merchant API authentication runtime",
)

type merchantAuthRuntime struct {
	handlers      MerchantAuthHTTPHandlers
	authenticator *merchantauth.HTTPAuthenticator
}

func newMerchantAuthRuntime(
	pool *pgxpool.Pool,
	redisClient goredis.Cmdable,
	secrets merchantauth.SecretMAC,
	operationTimeout time.Duration,
) (*merchantAuthRuntime, error) {
	if pool == nil ||
		redisClient == nil ||
		secrets == nil ||
		operationTimeout < 100*time.Millisecond ||
		operationTimeout > 15*time.Second {
		return nil, ErrInvalidMerchantAuthRuntime
	}

	repository, err := merchantauth.NewPostgresRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: repository: %w",
			ErrInvalidMerchantAuthRuntime,
			err,
		)
	}
	cache, err := merchantauth.NewRedisNonceReplayCache(redisClient)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: nonce cache: %w",
			ErrInvalidMerchantAuthRuntime,
			err,
		)
	}
	authenticator, err := merchantauth.NewAuthenticator(
		repository,
		secrets,
		cache,
		merchantauth.AuthenticatorOptions{},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: authenticator: %w",
			ErrInvalidMerchantAuthRuntime,
			err,
		)
	}
	httpAuthenticator, err := merchantauth.NewHTTPAuthenticator(
		authenticator,
		AdminClientIPContextResolver{},
		merchantauth.HTTPOptions{
			MaxBodyBytes:     16 << 10,
			OperationTimeout: operationTimeout,
		},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: HTTP authenticator: %w",
			ErrInvalidMerchantAuthRuntime,
			err,
		)
	}
	probe, err := httpAuthenticator.Protect(
		merchantauth.HTTPRoutePolicy{
			Method:             http.MethodPost,
			ExactPath:          MerchantAPIAuthProbePath,
			AllowQuery:         false,
			RequiredPermission: merchantAPIProbePermission,
		},
		http.HandlerFunc(serveMerchantAPIAuthProbe),
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: probe: %w",
			ErrInvalidMerchantAuthRuntime,
			err,
		)
	}
	return &merchantAuthRuntime{
		handlers:      MerchantAuthHTTPHandlers{Probe: probe},
		authenticator: httpAuthenticator,
	}, nil
}

func serveMerchantAPIAuthProbe(
	writer http.ResponseWriter,
	request *http.Request,
) {
	if writer == nil || request == nil || request.Body == nil {
		writeMerchantAPIProbeError(
			writer,
			http.StatusServiceUnavailable,
			merchantAPIDependencyError,
		)
		return
	}
	authenticated, ok := merchantauth.AuthenticatedRequestFromContext(
		request.Context(),
	)
	if !ok ||
		authenticated.Principal.APIKeyID == "" ||
		authenticated.Principal.MerchantID == "" ||
		authenticated.Principal.StoreID == "" {
		writeMerchantAPIProbeError(
			writer,
			http.StatusServiceUnavailable,
			merchantAPIDependencyError,
		)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, 3))
	if err != nil || !bytes.Equal(raw, []byte(merchantAPIProbeBody)) {
		for index := range raw {
			raw[index] = 0
		}
		writeMerchantAPIProbeError(
			writer,
			http.StatusBadRequest,
			merchantAPIInvalidRequest,
		)
		return
	}
	for index := range raw {
		raw[index] = 0
	}
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
	writer.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(writer, merchantAPIProbeSuccess)
}

func writeMerchantAPIProbeError(
	writer http.ResponseWriter,
	status int,
	body string,
) {
	if writer == nil {
		return
	}
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("Content-Type", "application/json; charset=utf-8")
	header.Set("Pragma", "no-cache")
	header.Set("X-Content-Type-Options", "nosniff")
	writer.WriteHeader(status)
	_, _ = io.WriteString(writer, body)
}
