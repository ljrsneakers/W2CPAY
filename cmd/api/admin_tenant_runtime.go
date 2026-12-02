package main

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/auth"
	"github.com/w2cpay/w2c-crypto-pay/internal/tenant"
)

var ErrInvalidAdminTenantRuntime = errors.New(
	"invalid administrator tenant runtime",
)

type adminTenantRuntime struct {
	handlers      AdminTenantHTTPHandlers
	writeBoundary *tenant.AdminWriteHTTPHandler
}

func newAdminTenantRuntime(
	pool *pgxpool.Pool,
	authenticate gin.HandlerFunc,
	browser *auth.BrowserSecurity,
	operationTimeout time.Duration,
	apiKeySecrets tenant.AdminAPIKeySecretIssuer,
) (*adminTenantRuntime, error) {
	if pool == nil ||
		authenticate == nil ||
		browser == nil ||
		apiKeySecrets == nil {
		return nil, ErrInvalidAdminTenantRuntime
	}

	readRepository, err := tenant.NewPostgresRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read repository: %w",
			ErrInvalidAdminTenantRuntime,
			err,
		)
	}
	readService, err := tenant.NewService(readRepository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read service: %w",
			ErrInvalidAdminTenantRuntime,
			err,
		)
	}
	readHandler, err := tenant.NewAdminReadHTTPHandler(
		readService,
		AdminRequestPrincipalContextResolver{},
		tenant.AdminReadHTTPOptions{
			OperationTimeout: operationTimeout,
		},
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: read HTTP handler: %w",
			ErrInvalidAdminTenantRuntime,
			err,
		)
	}

	writeRepository, err := tenant.NewPostgresAdminWriteRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: write repository: %w",
			ErrInvalidAdminTenantRuntime,
			err,
		)
	}
	writeService, err := tenant.NewAdminWriteService(writeRepository)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: write service: %w",
			ErrInvalidAdminTenantRuntime,
			err,
		)
	}
	writeOptions := tenant.DefaultAdminWriteHTTPOptions()
	writeOptions.OperationTimeout = operationTimeout
	writeHandler, err := tenant.NewAdminWriteHTTPHandler(
		writeService,
		AdminRequestPrincipalContextResolver{},
		AdminClientIPContextResolver{},
		browser,
		writeOptions,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: write HTTP handler: %w",
			ErrInvalidAdminTenantRuntime,
			err,
		)
	}
	apiKeyWriteRepository, err :=
		tenant.NewPostgresAdminAPIKeyWriteRepository(pool)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: API key write repository: %w",
			ErrInvalidAdminTenantRuntime,
			err,
		)
	}
	apiKeyWriteService, err := tenant.NewAdminAPIKeyWriteService(
		apiKeyWriteRepository,
		apiKeySecrets,
		tenant.DefaultAdminAPIKeyWriteServiceOptions(),
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: API key write service: %w",
			ErrInvalidAdminTenantRuntime,
			err,
		)
	}
	apiKeyWriteHandler, err := tenant.NewAdminAPIKeyWriteHTTPHandler(
		apiKeyWriteService,
		writeHandler,
	)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: API key write HTTP handler: %w",
			ErrInvalidAdminTenantRuntime,
			err,
		)
	}
	return &adminTenantRuntime{
		writeBoundary: writeHandler,
		handlers: AdminTenantHTTPHandlers{
			Authenticate:  authenticate,
			ListMerchants: http.HandlerFunc(readHandler.ListMerchants),
			CreateMerchant: http.HandlerFunc(
				writeHandler.CreateMerchant,
			),
			UpdateMerchant: http.HandlerFunc(
				writeHandler.UpdateMerchant,
			),
			ActivateMerchant: http.HandlerFunc(
				writeHandler.ActivateMerchant,
			),
			GetMerchant: http.HandlerFunc(readHandler.GetMerchant),
			ListStores:  http.HandlerFunc(readHandler.ListStores),
			CreateStore: http.HandlerFunc(writeHandler.CreateStore),
			UpdateStore: http.HandlerFunc(writeHandler.UpdateStore),
			ActivateStore: http.HandlerFunc(
				writeHandler.ActivateStore,
			),
			GetStore:    http.HandlerFunc(readHandler.GetStore),
			ListAPIKeys: http.HandlerFunc(readHandler.ListAPIKeys),
			CreateAPIKey: http.HandlerFunc(
				apiKeyWriteHandler.CreateAPIKey,
			),
			GetAPIKey: http.HandlerFunc(readHandler.GetAPIKey),
			RevokeAPIKey: http.HandlerFunc(
				apiKeyWriteHandler.RevokeAPIKey,
			),
		},
	}, nil
}
