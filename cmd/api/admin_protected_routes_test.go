package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestRegisterAdminProtectedRoutesRunsAuthenticationBeforeMe(
	t *testing.T,
) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	var sequence []string
	authenticate := func(context *gin.Context) {
		sequence = append(sequence, "authenticate")
		context.Next()
	}
	me := http.HandlerFunc(func(
		writer http.ResponseWriter,
		request *http.Request,
	) {
		sequence = append(sequence, "me")
		writer.WriteHeader(http.StatusOK)
	})

	if err := RegisterAdminProtectedRoutes(
		router,
		AdminProtectedHTTPHandlers{
			Authenticate: authenticate,
			Me:           me,
		},
	); err != nil {
		t.Fatalf("register protected routes: %v", err)
	}

	response := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, AdminMePath, nil)
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d", response.Code)
	}
	if !reflect.DeepEqual(
		sequence,
		[]string{"authenticate", "me"},
	) {
		t.Fatalf("handler sequence = %#v", sequence)
	}
}

func TestRegisterAdminProtectedRoutesRejectsInvalidComposition(
	t *testing.T,
) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	valid := AdminProtectedHTTPHandlers{
		Authenticate: func(context *gin.Context) { context.Next() },
		Me:           http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
	}

	testCases := []struct {
		name     string
		router   gin.IRoutes
		handlers AdminProtectedHTTPHandlers
	}{
		{name: "nil router", handlers: valid},
		{
			name:   "nil authentication",
			router: router,
			handlers: AdminProtectedHTTPHandlers{
				Me: valid.Me,
			},
		},
		{
			name:   "nil me",
			router: router,
			handlers: AdminProtectedHTTPHandlers{
				Authenticate: valid.Authenticate,
			},
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			if err := RegisterAdminProtectedRoutes(
				testCase.router,
				testCase.handlers,
			); !errors.Is(err, ErrInvalidAdminProtectedRoutes) {
				t.Fatalf("error = %v", err)
			}
		})
	}
}
