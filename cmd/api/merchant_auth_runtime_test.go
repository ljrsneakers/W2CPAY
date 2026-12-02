package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestNewMerchantAuthRuntimeRejectsMissingDependencies(t *testing.T) {
	runtime, err := newMerchantAuthRuntime(
		nil,
		nil,
		nil,
		time.Second,
	)
	if runtime != nil || err == nil {
		t.Fatalf("runtime = %#v, error = %v", runtime, err)
	}
}

func TestMerchantAPIAuthProbeFailsClosedWithoutAuthenticatedContext(
	t *testing.T,
) {
	request := httptest.NewRequest(
		http.MethodPost,
		MerchantAPIAuthProbePath,
		strings.NewReader(merchantAPIProbeBody),
	)
	recorder := httptest.NewRecorder()
	serveMerchantAPIAuthProbe(recorder, request)

	if recorder.Code != http.StatusServiceUnavailable ||
		recorder.Body.String() != merchantAPIDependencyError {
		t.Fatalf(
			"status = %d, body = %s",
			recorder.Code,
			recorder.Body.String(),
		)
	}
	for name, expected := range map[string]string{
		"Cache-Control":          "no-store",
		"Content-Type":           "application/json; charset=utf-8",
		"Pragma":                 "no-cache",
		"X-Content-Type-Options": "nosniff",
	} {
		if actual := recorder.Header().Get(name); actual != expected {
			t.Fatalf("%s = %q, want %q", name, actual, expected)
		}
	}
}

func TestMerchantAPIAuthProbeHandlesNilRequestWithoutPanic(t *testing.T) {
	recorder := httptest.NewRecorder()
	serveMerchantAPIAuthProbe(recorder, nil)
	if recorder.Code != http.StatusServiceUnavailable ||
		recorder.Body.String() != merchantAPIDependencyError {
		t.Fatalf(
			"status = %d, body = %s",
			recorder.Code,
			recorder.Body.String(),
		)
	}

	writeMerchantAPIProbeError(nil, http.StatusBadRequest, "ignored")
}
