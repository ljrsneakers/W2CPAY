package health

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestLiveDoesNotProbeDependencies(t *testing.T) {
	gin.SetMode(gin.TestMode)
	called := false
	service := New(func(context.Context) error {
		called = true
		return errors.New("down")
	}, nil, time.Second)
	router := gin.New()
	service.Register(router)

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/health/live", nil))

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d", response.Code)
	}
	if called {
		t.Fatal("liveness probed a dependency")
	}
}

func TestReadyReportsUnavailableWithoutLeakingError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	service := New(
		func(context.Context) error { return errors.New("password=do-not-leak") },
		func(context.Context) error { return nil },
		time.Second,
	)
	router := gin.New()
	service.Register(router)

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/health/ready", nil))

	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body)
	}
	body := response.Body.String()
	if !strings.Contains(body, `"database":{"status":"unavailable"`) {
		t.Fatalf("unexpected body: %s", body)
	}
	if strings.Contains(body, "do-not-leak") {
		t.Fatalf("dependency error leaked: %s", body)
	}
}

func TestDatabaseEndpointIsIndependentOfRedis(t *testing.T) {
	gin.SetMode(gin.TestMode)
	service := New(
		func(context.Context) error { return nil },
		func(context.Context) error { return errors.New("down") },
		time.Second,
	)
	router := gin.New()
	service.Register(router)

	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/health/database", nil))
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body)
	}
}
