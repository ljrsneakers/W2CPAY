package merchantauth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPAuthenticatorProtectsRawBodyAndSanitizesContext(t *testing.T) {
	repository := &repositoryStub{
		lookupResult:  validCandidate(),
		consumeResult: validConsumeResult(ConsumeNonceStatusConsumed),
	}
	mac := &macStub{
		realKey:  testRealMACKey,
		dummyKey: testDummyMACKey,
	}
	authenticator := newValidAuthenticator(repository, mac, nil)
	httpAuthenticator, err := NewHTTPAuthenticator(
		authenticator,
		clientIPResolverStub{address: testClientIP},
		HTTPOptions{},
	)
	if err != nil {
		t.Fatal(err)
	}

	rawBody := []byte("{\"probe\":\"raw\"}\n")
	nextCalled := false
	protected, err := httpAuthenticator.Protect(
		HTTPRoutePolicy{
			Method:             http.MethodPost,
			ExactPath:          testPath,
			RequiredPermission: testPermission,
		},
		http.HandlerFunc(func(
			writer http.ResponseWriter,
			request *http.Request,
		) {
			nextCalled = true
			if _, hasDeadline := request.Context().Deadline(); hasDeadline {
				t.Fatal("authentication timeout leaked into business handler")
			}
			body, readErr := io.ReadAll(request.Body)
			if readErr != nil || string(body) != string(rawBody) {
				t.Fatalf("restored body=%q error=%v", body, readErr)
			}
			for _, name := range []string{
				APIKeyHeaderName,
				TimestampHeaderName,
				NonceHeaderName,
				SignatureHeaderName,
				IdempotencyHeaderName,
			} {
				if headerPresent(request.Header, name) {
					t.Fatalf("credential header %s reached handler", name)
				}
			}
			authenticated, ok := AuthenticatedRequestFromContext(
				request.Context(),
			)
			if !ok ||
				authenticated.Principal.APIKeyID != testAPIKeyID ||
				authenticated.Principal.KeyID != testKeyID ||
				authenticated.ClientIP != testClientIP ||
				authenticated.BodySHA256 != sha256.Sum256(rawBody) ||
				authenticated.IdempotencyKeyHash !=
					sha256.Sum256([]byte("idempotency-key-0001")) {
				t.Fatalf(
					"unexpected authenticated context: %#v %t",
					authenticated,
					ok,
				)
			}
			_, _ = writer.Write([]byte(`{"success":true}`))
		}),
	)
	if err != nil {
		t.Fatal(err)
	}

	request := signedHTTPRequest(t, testPath, rawBody, "")
	recorder := httptest.NewRecorder()
	protected.ServeHTTP(recorder, request)
	if !nextCalled ||
		recorder.Code != http.StatusOK ||
		recorder.Body.String() != `{"success":true}` {
		t.Fatalf(
			"called=%t status=%d body=%s",
			nextCalled,
			recorder.Code,
			recorder.Body.String(),
		)
	}
	assertSecurityHeaders(t, recorder)
}

func TestHTTPAuthenticatorStrictHeaderAndRequestFailures(t *testing.T) {
	tests := []struct {
		name       string
		mutate     func(*http.Request)
		maxBody    int64
		wantStatus int
		wantBody   string
		wantLookup int
		wantReal   int
	}{
		{
			name: "duplicate key",
			mutate: func(request *http.Request) {
				request.Header.Add(APIKeyHeaderName, testKeyID)
			},
			wantStatus: http.StatusBadRequest,
			wantBody:   invalidAuthHeadersBody,
		},
		{
			name: "comma folded nonce",
			mutate: func(request *http.Request) {
				request.Header.Set(
					NonceHeaderName,
					request.Header.Get(NonceHeaderName)+",other",
				)
			},
			wantStatus: http.StatusBadRequest,
			wantBody:   invalidAuthHeadersBody,
		},
		{
			name: "31 byte nonce",
			mutate: func(request *http.Request) {
				request.Header.Set(
					NonceHeaderName,
					base64.RawURLEncoding.EncodeToString(
						make([]byte, 31),
					),
				)
			},
			wantStatus: http.StatusBadRequest,
			wantBody:   invalidAuthHeadersBody,
		},
		{
			name: "signature wrong length",
			mutate: func(request *http.Request) {
				request.Header.Set(SignatureHeaderName, "v1=00")
			},
			wantStatus: http.StatusBadRequest,
			wantBody:   invalidAuthHeadersBody,
		},
		{
			name: "query forbidden",
			mutate: func(request *http.Request) {
				request.RequestURI = testPath + "?x=1"
				request.URL.RawQuery = "x=1"
			},
			wantStatus: http.StatusBadRequest,
			wantBody:   invalidAuthRequestBody,
		},
		{
			name: "dot segment",
			mutate: func(request *http.Request) {
				request.RequestURI = "/api/v1/auth/../auth/probe"
			},
			wantStatus: http.StatusBadRequest,
			wantBody:   invalidAuthRequestBody,
		},
		{
			name: "chunked framing",
			mutate: func(request *http.Request) {
				request.TransferEncoding = []string{"chunked"}
				request.ContentLength = -1
			},
			wantStatus: http.StatusBadRequest,
			wantBody:   invalidAuthRequestBody,
		},
		{
			name: "body too large",
			mutate: func(request *http.Request) {
				request.Body = io.NopCloser(
					strings.NewReader("12345"),
				)
				request.ContentLength = 5
			},
			maxBody:    4,
			wantStatus: http.StatusRequestEntityTooLarge,
			wantBody:   requestTooLargeBody,
		},
		{
			name: "uppercase hex runs HMAC then 401",
			mutate: func(request *http.Request) {
				signature := request.Header.Get(SignatureHeaderName)
				request.Header.Set(
					SignatureHeaderName,
					"v1="+strings.ToUpper(
						strings.TrimPrefix(signature, "v1="),
					),
				)
			},
			wantStatus: http.StatusUnauthorized,
			wantBody:   authenticationFailedBody,
			wantLookup: 1,
			wantReal:   1,
		},
		{
			name: "non hex runs HMAC then 401",
			mutate: func(request *http.Request) {
				request.Header.Set(
					SignatureHeaderName,
					"v1="+strings.Repeat("g", signatureHexLength),
				)
			},
			wantStatus: http.StatusUnauthorized,
			wantBody:   authenticationFailedBody,
			wantLookup: 1,
			wantReal:   1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := &repositoryStub{
				lookupResult: validCandidate(),
			}
			mac := &macStub{
				realKey:  testRealMACKey,
				dummyKey: testDummyMACKey,
			}
			authenticator := newValidAuthenticator(
				repository,
				mac,
				nil,
			)
			maxBody := test.maxBody
			if maxBody == 0 {
				maxBody = DefaultMaxBodyBytes
			}
			httpAuthenticator, err := NewHTTPAuthenticator(
				authenticator,
				clientIPResolverStub{address: testClientIP},
				HTTPOptions{MaxBodyBytes: maxBody},
			)
			if err != nil {
				t.Fatal(err)
			}
			nextCalled := false
			protected, err := httpAuthenticator.Protect(
				HTTPRoutePolicy{
					Method:             http.MethodPost,
					ExactPath:          testPath,
					RequiredPermission: testPermission,
				},
				http.HandlerFunc(func(
					http.ResponseWriter,
					*http.Request,
				) {
					nextCalled = true
				}),
			)
			if err != nil {
				t.Fatal(err)
			}
			request := signedHTTPRequest(t, testPath, []byte("{}"), "")
			test.mutate(request)
			recorder := httptest.NewRecorder()
			protected.ServeHTTP(recorder, request)
			if nextCalled ||
				recorder.Code != test.wantStatus ||
				recorder.Body.String() != test.wantBody ||
				repository.lookupCalls != test.wantLookup ||
				mac.realCalls != test.wantReal {
				t.Fatalf(
					"called=%t status=%d body=%s lookup=%d real=%d",
					nextCalled,
					recorder.Code,
					recorder.Body.String(),
					repository.lookupCalls,
					mac.realCalls,
				)
			}
			assertSecurityHeaders(t, recorder)
		})
	}
}

func TestHTTPAuthenticatorReturnsStaticErrorClasses(t *testing.T) {
	tests := []struct {
		name       string
		candidate  CredentialCandidate
		lookupErr  error
		consume    ConsumeNonceResult
		wantStatus int
		wantBody   string
	}{
		{
			name:       "unknown",
			wantStatus: http.StatusUnauthorized,
			wantBody:   authenticationFailedBody,
		},
		{
			name:      "forbidden after consume",
			candidate: validCandidate(),
			consume: validConsumeResult(
				ConsumeNonceStatusForbidden,
			),
			wantStatus: http.StatusForbidden,
			wantBody:   permissionDeniedBody,
		},
		{
			name:       "database",
			lookupErr:  errTestDependency,
			wantStatus: http.StatusServiceUnavailable,
			wantBody:   authDependencyUnavailableBody,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			repository := &repositoryStub{
				lookupResult:  test.candidate,
				lookupErr:     test.lookupErr,
				consumeResult: test.consume,
			}
			httpAuthenticator, err := NewHTTPAuthenticator(
				newValidAuthenticator(
					repository,
					&macStub{
						realKey:  testRealMACKey,
						dummyKey: testDummyMACKey,
					},
					nil,
				),
				clientIPResolverStub{address: testClientIP},
				HTTPOptions{},
			)
			if err != nil {
				t.Fatal(err)
			}
			protected, err := httpAuthenticator.Protect(
				HTTPRoutePolicy{
					Method:             http.MethodPost,
					ExactPath:          testPath,
					RequiredPermission: testPermission,
				},
				http.HandlerFunc(func(
					http.ResponseWriter,
					*http.Request,
				) {
					t.Fatal("unauthenticated request reached handler")
				}),
			)
			if err != nil {
				t.Fatal(err)
			}
			recorder := httptest.NewRecorder()
			protected.ServeHTTP(
				recorder,
				signedHTTPRequest(t, testPath, []byte("{}"), ""),
			)
			if recorder.Code != test.wantStatus ||
				recorder.Body.String() != test.wantBody {
				t.Fatalf(
					"status=%d body=%s",
					recorder.Code,
					recorder.Body.String(),
				)
			}
		})
	}
}

func TestV1SigningGoldenVector(t *testing.T) {
	bodyHash, err := hex.DecodeString(
		"87273c7696ecaca99e2dbc1bc0e518a844911e50c5faae113a4d67e0c7ae04bd",
	)
	if err != nil {
		t.Fatal(err)
	}
	var hash [sha256.Size]byte
	copy(hash[:], bodyHash)
	nonce := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	signingString := buildSigningString(
		http.MethodPost,
		"/api/v1/auth/probe?b=%2F&a=hello+world",
		"1785231600",
		nonce,
		hash,
	)
	wantSigning := "POST\n" +
		"/api/v1/auth/probe?b=%2F&a=hello+world\n" +
		"1785231600\n" +
		nonce + "\n" +
		"87273c7696ecaca99e2dbc1bc0e518a844911e50c5faae113a4d67e0c7ae04bd"
	if string(signingString) != wantSigning {
		t.Fatalf("signing string=%q", signingString)
	}
	secret := []byte(
		"w2c_sk_live_" +
			"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
	)
	signature := computeTestMAC(secret, signingString)
	if hex.EncodeToString(signature) !=
		"504b45231a54a09112d59fb8497789056cf26bf87521bc37f36521969f95cfe3" {
		t.Fatalf("signature=%x", signature)
	}
}

func signedHTTPRequest(
	t *testing.T,
	target string,
	rawBody []byte,
	signatureOverride string,
) *http.Request {
	t.Helper()
	request := httptest.NewRequest(
		http.MethodPost,
		target,
		strings.NewReader(string(rawBody)),
	)
	request.Host = "pay.example.test"
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(APIKeyHeaderName, testKeyID)
	request.Header.Set(TimestampHeaderName, "1785231600")
	nonceBytes := make([]byte, canonicalNonceBytes)
	for index := range nonceBytes {
		nonceBytes[index] = byte(index)
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	request.Header.Set(NonceHeaderName, nonce)
	request.Header.Set(IdempotencyHeaderName, "idempotency-key-0001")
	bodyHash := sha256.Sum256(rawBody)
	signingString := buildSigningString(
		http.MethodPost,
		target,
		"1785231600",
		nonce,
		bodyHash,
	)
	signature := computeTestMAC(testRealMACKey, signingString)
	wipeBytes(signingString)
	value := "v1=" + hex.EncodeToString(signature)
	wipeBytes(signature)
	if signatureOverride != "" {
		value = signatureOverride
	}
	request.Header.Set(SignatureHeaderName, value)
	return request
}

func assertSecurityHeaders(
	t *testing.T,
	recorder *httptest.ResponseRecorder,
) {
	t.Helper()
	header := recorder.Header()
	if header.Get("Cache-Control") != "no-store" ||
		header.Get("Pragma") != "no-cache" ||
		header.Get("X-Content-Type-Options") != "nosniff" ||
		header.Get("Content-Type") !=
			"application/json; charset=utf-8" {
		t.Fatalf("security headers=%v", header)
	}
}
