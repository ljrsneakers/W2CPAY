package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/tenant"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookchallenge"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookendpoint"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhookendpointpg"
	"github.com/w2cpay/w2c-crypto-pay/internal/webhooksecret"
)

var errInvalidAdminWebhookEndpointRuntime = errors.New("invalid administrator webhook endpoint runtime")

type adminWebhookEndpointRuntime struct {
	handlers   AdminWebhookEndpointHTTPHandlers
	secrets    *webhooksecret.Manager
	challenges *webhookchallenge.Manager
}

func (r *adminWebhookEndpointRuntime) Close() {
	if r == nil {
		return
	}
	if r.secrets != nil {
		r.secrets.Wipe()
	}
	if r.challenges != nil {
		r.challenges.Wipe()
	}
}
func newAdminWebhookEndpointRuntime(pool *pgxpool.Pool, authenticate gin.HandlerFunc, boundary *tenant.AdminWriteHTTPHandler, key []byte, timeout time.Duration) (*adminWebhookEndpointRuntime, error) {
	if pool == nil || authenticate == nil || boundary == nil || len(key) != 32 || timeout <= 0 {
		return nil, errInvalidAdminWebhookEndpointRuntime
	}
	repo, e := webhookendpointpg.New(pool)
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	e = repo.CheckBoundary(ctx)
	cancel()
	if e != nil {
		return nil, fmt.Errorf("%w: database boundary: %w", errInvalidAdminWebhookEndpointRuntime, e)
	}
	secrets, e := webhooksecret.New(key, 1)
	if e != nil {
		return nil, e
	}
	challenges, e := webhookchallenge.New(key, 1)
	if e != nil {
		secrets.Wipe()
		return nil, e
	}
	domain, e := webhookendpoint.New(repo, secrets, webhookendpoint.DefaultOptions())
	if e != nil {
		secrets.Wipe()
		challenges.Wipe()
		return nil, e
	}
	support, e := tenant.NewPostgresAdminWebhookEndpointSupport(pool)
	if e != nil {
		secrets.Wipe()
		challenges.Wipe()
		return nil, e
	}
	ops, e := tenant.NewAdminWebhookEndpointService(domain, support, challenges)
	if e != nil {
		secrets.Wipe()
		challenges.Wipe()
		return nil, e
	}
	h, e := tenant.NewAdminWebhookEndpointHTTPHandler(ops, boundary)
	if e != nil {
		secrets.Wipe()
		challenges.Wipe()
		return nil, e
	}
	// 只读处理器复用同一个 ops（*tenant.AdminWebhookEndpointService 同时实现
	// AdminWebhookEndpointReader），并使用与其它管理端读接口一致的
	// 主体解析器与操作超时。不引入任何新的数据依赖。
	readHandler, e := tenant.NewAdminWebhookEndpointReadHTTPHandler(ops, AdminRequestPrincipalContextResolver{}, tenant.AdminReadHTTPOptions{OperationTimeout: timeout})
	if e != nil {
		secrets.Wipe()
		challenges.Wipe()
		return nil, e
	}
	return &adminWebhookEndpointRuntime{secrets: secrets, challenges: challenges, handlers: AdminWebhookEndpointHTTPHandlers{Authenticate: authenticate, Create: http.HandlerFunc(h.Create), RequestVerification: http.HandlerFunc(h.RequestVerification), Activate: http.HandlerFunc(h.Activate), RotateSecret: http.HandlerFunc(h.RotateSecret), Disable: http.HandlerFunc(h.Disable), GetWebhookEndpoint: http.HandlerFunc(readHandler.GetWebhookEndpoint)}}, nil
}
