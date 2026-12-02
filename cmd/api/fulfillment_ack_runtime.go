package main

import (
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/w2cpay/w2c-crypto-pay/internal/fulfillmentack"
	"github.com/w2cpay/w2c-crypto-pay/internal/fulfillmentackpg"
)

func newFulfillmentAckRuntime(pool *pgxpool.Pool, timeout time.Duration) (http.Handler, error) {
	repository, err := fulfillmentackpg.New(pool)
	if err != nil {
		return nil, err
	}
	service, err := fulfillmentack.NewService(repository)
	if err != nil {
		return nil, err
	}
	handler, err := fulfillmentack.NewHTTPHandler(service, timeout)
	if err != nil {
		return nil, err
	}
	if handler == nil {
		return nil, errors.New("nil fulfillment acknowledgement handler")
	}
	return handler, nil
}
