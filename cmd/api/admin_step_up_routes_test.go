package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

type adminStepUpRouteHandler struct {
	body string
}

func (handler *adminStepUpRouteHandler) ServeHTTP(
	writer http.ResponseWriter,
	request *http.Request,
) {
	address, err := (AdminClientIPContextResolver{}).
		ResolveAdminClientIP(request)
	if err != nil {
		http.Error(writer, "missing client IP", http.StatusServiceUnavailable)
		return
	}
	writer.Header().Set("X-Resolved-IP", address.String())
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write([]byte(handler.body))
}

func TestRegisterAdminStepUpRoutesMountsOnlyProtectedPOSTEndpoints(
	t *testing.T,
) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	authenticated := 0
	authenticate := func(context *gin.Context) {
		authenticated++
		context.Next()
	}
	if err := RegisterAdminStepUpRoutes(router, AdminStepUpHTTPHandlers{
		Authenticate: authenticate,
		Challenge:    &adminStepUpRouteHandler{body: "challenge"},
		Verify:       &adminStepUpRouteHandler{body: "verify"},
	}); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		path string
		body string
	}{
		{path: AdminStepUpChallengePath, body: "challenge"},
		{path: AdminStepUpVerifyPath, body: "verify"},
	} {
		request := httptest.NewRequest(http.MethodPost, test.path, nil)
		request.RemoteAddr = "192.0.2.201:54433"
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK ||
			recorder.Body.String() != test.body ||
			recorder.Header().Get("X-Resolved-IP") != "192.0.2.201" {
			t.Fatalf(
				"path=%s status=%d body=%q ip=%q",
				test.path,
				recorder.Code,
				recorder.Body.String(),
				recorder.Header().Get("X-Resolved-IP"),
			)
		}
	}
	if authenticated != 2 {
		t.Fatalf("authentication calls=%d; want 2", authenticated)
	}

	for _, path := range []string{
		AdminStepUpChallengePath,
		AdminStepUpVerifyPath,
	} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusNotFound {
			t.Fatalf("GET %s status=%d", path, recorder.Code)
		}
	}
}

func TestRegisterAdminStepUpRoutesRejectsInvalidConfiguration(
	t *testing.T,
) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	handler := &adminStepUpRouteHandler{}
	authenticate := func(context *gin.Context) { context.Next() }
	var typedNil *adminStepUpRouteHandler

	tests := []AdminStepUpHTTPHandlers{
		{Authenticate: nil, Challenge: handler, Verify: handler},
		{Authenticate: authenticate, Challenge: nil, Verify: handler},
		{Authenticate: authenticate, Challenge: typedNil, Verify: handler},
		{Authenticate: authenticate, Challenge: handler, Verify: nil},
		{Authenticate: authenticate, Challenge: handler, Verify: typedNil},
	}
	for index, handlers := range tests {
		if err := RegisterAdminStepUpRoutes(router, handlers); err != ErrInvalidAdminStepUpRoutes {
			t.Fatalf("case %d error=%v", index, err)
		}
	}
	if err := RegisterAdminStepUpRoutes(nil, AdminStepUpHTTPHandlers{
		Authenticate: authenticate,
		Challenge:    handler,
		Verify:       handler,
	}); err != ErrInvalidAdminStepUpRoutes {
		t.Fatalf("nil router error=%v", err)
	}
}
