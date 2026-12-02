package merchantauth

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseRequestEvidencePreservesRawRequestURIAndBody(t *testing.T) {
	target := testPath + "?b=%2F&a=hello+world"
	rawBody := []byte("{\"amount\":\"1.00\"}\n")
	request := signedHTTPRequest(t, target, rawBody, "")
	// A real net/http server represents Content-Length in Request.ContentLength
	// and generally removes it from Header. A manually populated copy must not
	// cause an otherwise unambiguous request to be rejected.
	request.Header.Set("Content-Length", "20")

	recorder := httptest.NewRecorder()
	evidence, parsedBody, err := parseRequestEvidence(
		recorder,
		request,
		HTTPRoutePolicy{
			Method:             http.MethodPost,
			ExactPath:          testPath,
			AllowQuery:         true,
			RequiredPermission: testPermission,
		},
		DefaultMaxBodyBytes,
		clientIPResolverStub{address: testClientIP},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer wipeBytes(evidence.SigningString)
	defer wipeBytes(parsedBody)
	if evidence.RawRequestTarget != target ||
		string(parsedBody) != string(rawBody) ||
		evidence.BodySHA256 != sha256.Sum256(rawBody) ||
		!strings.Contains(
			string(evidence.SigningString),
			"\n"+target+"\n",
		) {
		t.Fatalf("evidence=%#v body=%q", evidence, parsedBody)
	}
	if evidence.NonceHash !=
		sha256.Sum256([]byte(request.Header.Get(NonceHeaderName))) {
		t.Fatal("Nonce hash is not SHA-256 of the canonical Header text")
	}
}

func TestSignatureShapeAndCanonicalityAreSeparated(t *testing.T) {
	canonical := "v1+" // replaced below to keep the exact prefix visible
	canonical = "v1=" + strings.Repeat("0a", sha256.Size)
	parsed, canonicalOK, shapeOK := parseSignature(canonical)
	if !canonicalOK || !shapeOK || allZero(parsed[:]) {
		t.Fatalf(
			"canonical signature parsed=%x canonical=%t shape=%t",
			parsed,
			canonicalOK,
			shapeOK,
		)
	}

	parsed, canonicalOK, shapeOK = parseSignature(
		"v1=" + strings.Repeat("A", signatureHexLength),
	)
	if canonicalOK || !shapeOK || !allZero(parsed[:]) {
		t.Fatalf(
			"uppercase signature parsed=%x canonical=%t shape=%t",
			parsed,
			canonicalOK,
			shapeOK,
		)
	}

	if _, _, shapeOK = parseSignature("v2=" +
		strings.Repeat("0", signatureHexLength)); shapeOK {
		t.Fatal("unsupported signature version passed shape validation")
	}
}

func TestSingleStrictHeaderRejectsEveryAmbiguousRepresentation(t *testing.T) {
	tests := []http.Header{
		{},
		{APIKeyHeaderName: []string{testKeyID, testKeyID}},
		{
			APIKeyHeaderName:                  []string{testKeyID},
			strings.ToLower(APIKeyHeaderName): []string{testKeyID},
		},
		{APIKeyHeaderName: []string{testKeyID + ",other"}},
		{APIKeyHeaderName: []string{" " + testKeyID}},
		{APIKeyHeaderName: []string{testKeyID + "\t"}},
	}
	for index, header := range tests {
		if _, ok := singleStrictHeader(header, APIKeyHeaderName); ok {
			t.Fatalf("ambiguous header %d accepted: %#v", index, header)
		}
	}
}

func TestRawRequestTargetRejectsNormalizationHazards(t *testing.T) {
	targets := []string{
		"",
		"https://example.test" + testPath,
		"//api/v1/auth/probe",
		"/api/v1/auth/../auth/probe",
		"/api/v1/auth/probe#fragment",
		"/api/v1/auth/%zz",
		"/api/v1/auth/probe\\other",
	}
	for _, target := range targets {
		request := httptest.NewRequest(
			http.MethodPost,
			"https://example.test"+testPath,
			strings.NewReader("{}"),
		)
		request.RequestURI = target
		if _, err := validateRawRequestTarget(
			request,
			HTTPRoutePolicy{
				Method:             http.MethodPost,
				ExactPath:          testPath,
				RequiredPermission: testPermission,
			},
		); err == nil {
			t.Fatalf("unsafe target accepted: %q", target)
		}
	}
}
