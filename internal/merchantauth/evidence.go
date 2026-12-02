package merchantauth

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	publicKeyIDPrefix       = "w2c_pk_live_"
	publicKeyIDSuffixLength = 32
	canonicalNonceBytes     = 32
	canonicalNonceLength    = 43
	signaturePrefix         = "v1="
	signatureHexLength      = sha256.Size * 2
	minIdempotencyLength    = 16
	maxIdempotencyLength    = 128
)

func parseRequestEvidence(
	writer http.ResponseWriter,
	request *http.Request,
	policy HTTPRoutePolicy,
	maxBodyBytes int64,
	clientIPResolver ClientIPResolver,
) (RequestEvidence, []byte, error) {
	if writer == nil ||
		request == nil ||
		request.URL == nil ||
		request.Header == nil ||
		clientIPResolver == nil {
		return RequestEvidence{}, nil, ErrInvalidAuthRequest
	}
	if request.Method != policy.Method {
		return RequestEvidence{}, nil, ErrInvalidAuthRequest
	}

	rawRequestTarget, err := validateRawRequestTarget(request, policy)
	if err != nil {
		return RequestEvidence{}, nil, err
	}

	keyID, ok := singleStrictHeader(request.Header, APIKeyHeaderName)
	if !ok || !validPublicKeyID(keyID) {
		return RequestEvidence{}, nil, ErrInvalidAuthHeaders
	}
	timestampText, ok := singleStrictHeader(
		request.Header,
		TimestampHeaderName,
	)
	if !ok {
		return RequestEvidence{}, nil, ErrInvalidAuthHeaders
	}
	timestamp, ok := parseCanonicalTimestamp(timestampText)
	if !ok {
		return RequestEvidence{}, nil, ErrInvalidAuthHeaders
	}
	nonce, ok := singleStrictHeader(request.Header, NonceHeaderName)
	if !ok {
		return RequestEvidence{}, nil, ErrInvalidAuthHeaders
	}
	nonceHash, ok := parseAndHashCanonicalNonce(nonce)
	if !ok {
		return RequestEvidence{}, nil, ErrInvalidAuthHeaders
	}
	signatureText, ok := singleStrictHeader(
		request.Header,
		SignatureHeaderName,
	)
	if !ok {
		return RequestEvidence{}, nil, ErrInvalidAuthHeaders
	}
	signature, signatureCanonical, signatureShapeValid :=
		parseSignature(signatureText)
	if !signatureShapeValid {
		return RequestEvidence{}, nil, ErrInvalidAuthHeaders
	}
	idempotencyKey, ok := singleStrictHeader(
		request.Header,
		IdempotencyHeaderName,
	)
	if !ok || !validIdempotencyKey(idempotencyKey) {
		return RequestEvidence{}, nil, ErrInvalidAuthHeaders
	}
	idempotencyBytes := []byte(idempotencyKey)
	idempotencyHash := sha256.Sum256(idempotencyBytes)
	wipeBytes(idempotencyBytes)

	rawBody, err := readStrictBody(writer, request, maxBodyBytes)
	if err != nil {
		return RequestEvidence{}, nil, err
	}
	bodyHash := sha256.Sum256(rawBody)

	clientIP, err := clientIPResolver.ResolveMerchantClientIP(request)
	clientIP = clientIP.Unmap()
	if err != nil ||
		!clientIP.IsValid() ||
		clientIP.IsUnspecified() ||
		clientIP.Zone() != "" {
		wipeBytes(rawBody)
		return RequestEvidence{}, nil, ErrAuthDependencyUnavailable
	}

	signingString := buildSigningString(
		request.Method,
		rawRequestTarget,
		timestampText,
		nonce,
		bodyHash,
	)
	return RequestEvidence{
		KeyID:              keyID,
		Method:             request.Method,
		RawRequestTarget:   rawRequestTarget,
		TimestampText:      timestampText,
		Timestamp:          timestamp,
		Nonce:              nonce,
		NonceHash:          nonceHash,
		Signature:          signature,
		SignatureCanonical: signatureCanonical,
		IdempotencyKeyHash: idempotencyHash,
		BodySHA256:         bodyHash,
		SigningString:      signingString,
		ClientIP:           clientIP,
	}, rawBody, nil
}

func validateRawRequestTarget(
	request *http.Request,
	policy HTTPRoutePolicy,
) (string, error) {
	target := request.RequestURI
	if !validRawRequestTargetSyntax(target) {
		return "", ErrInvalidAuthRequest
	}

	rawPath := target
	rawQuery := ""
	hasQuery := false
	if separator := strings.IndexByte(target, '?'); separator >= 0 {
		rawPath = target[:separator]
		rawQuery = target[separator+1:]
		hasQuery = true
	}
	if policy.ExactPath != "" && rawPath != policy.ExactPath {
		return "", ErrInvalidAuthRequest
	}
	if hasQuery && !policy.AllowQuery {
		return "", ErrInvalidAuthRequest
	}
	if request.URL.RawQuery != rawQuery ||
		request.URL.ForceQuery != (hasQuery && rawQuery == "") {
		return "", ErrInvalidAuthRequest
	}
	return target, nil
}

func validRawRequestTargetSyntax(target string) bool {
	if len(target) == 0 ||
		len(target) > MaxRawRequestTargetBytes ||
		target[0] != '/' ||
		strings.HasPrefix(target, "//") {
		return false
	}
	for index := 0; index < len(target); index++ {
		character := target[index]
		if character <= 0x20 ||
			character > 0x7e ||
			character == '\\' ||
			character == '#' {
			return false
		}
		if character != '%' {
			continue
		}
		if index+2 >= len(target) ||
			!isHexDigit(target[index+1]) ||
			!isHexDigit(target[index+2]) {
			return false
		}
		decoded := (hexValue(target[index+1]) << 4) |
			hexValue(target[index+2])
		if decoded <= 0x20 || decoded == 0x7f {
			return false
		}
		index += 2
	}
	rawPath := target
	if separator := strings.IndexByte(target, '?'); separator >= 0 {
		rawPath = target[:separator]
	}
	return rawPath != "" &&
		!strings.Contains(rawPath, "//") &&
		!hasDotSegment(rawPath)
}

func hasDotSegment(rawPath string) bool {
	for _, segment := range strings.Split(rawPath, "/") {
		if segment == "." || segment == ".." {
			return true
		}
	}
	return false
}

func readStrictBody(
	writer http.ResponseWriter,
	request *http.Request,
	maxBodyBytes int64,
) ([]byte, error) {
	if maxBodyBytes < 1 ||
		request.ContentLength < 0 ||
		request.ContentLength > maxBodyBytes ||
		len(request.TransferEncoding) != 0 ||
		len(request.Trailer) != 0 ||
		headerPresent(request.Header, "Content-Encoding") ||
		headerPresent(request.Header, "Transfer-Encoding") ||
		headerPresent(request.Header, "Trailer") ||
		headerPresent(request.Header, "Expect") {
		if request.ContentLength > maxBodyBytes {
			return nil, ErrRequestBodyTooLarge
		}
		return nil, ErrInvalidAuthRequest
	}

	contentType, ok := singleStrictHeader(request.Header, "Content-Type")
	if !ok || !validJSONContentType(contentType) {
		return nil, ErrInvalidAuthRequest
	}

	if request.Body == nil || request.Body == http.NoBody {
		if request.ContentLength != 0 {
			return nil, ErrInvalidAuthRequest
		}
		return []byte{}, nil
	}
	limited := http.MaxBytesReader(writer, request.Body, maxBodyBytes)
	rawBody, err := io.ReadAll(limited)
	closeErr := limited.Close()
	if err != nil {
		wipeBytes(rawBody)
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			return nil, ErrRequestBodyTooLarge
		}
		return nil, ErrInvalidAuthRequest
	}
	if closeErr != nil ||
		int64(len(rawBody)) != request.ContentLength ||
		!utf8.Valid(rawBody) {
		wipeBytes(rawBody)
		return nil, ErrInvalidAuthRequest
	}
	return rawBody, nil
}

func validJSONContentType(value string) bool {
	mediaType, parameters, err := mime.ParseMediaType(value)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		return false
	}
	if len(parameters) == 0 {
		return true
	}
	if len(parameters) != 1 {
		return false
	}
	charset, exists := parameters["charset"]
	return exists && strings.EqualFold(charset, "utf-8")
}

func singleStrictHeader(header http.Header, name string) (string, bool) {
	value := ""
	count := 0
	for headerName, values := range header {
		if !strings.EqualFold(headerName, name) {
			continue
		}
		for _, candidate := range values {
			if count == 0 {
				value = candidate
			}
			count++
		}
	}
	if count != 1 ||
		value == "" ||
		strings.Contains(value, ",") ||
		strings.TrimSpace(value) != value {
		return "", false
	}
	for index := 0; index < len(value); index++ {
		if value[index] <= 0x20 || value[index] == 0x7f {
			return "", false
		}
	}
	return value, true
}

func headerPresent(header http.Header, name string) bool {
	for headerName := range header {
		if strings.EqualFold(headerName, name) {
			return true
		}
	}
	return false
}

func validPublicKeyID(value string) bool {
	if len(value) != len(publicKeyIDPrefix)+publicKeyIDSuffixLength ||
		!strings.HasPrefix(value, publicKeyIDPrefix) {
		return false
	}
	for index := len(publicKeyIDPrefix); index < len(value); index++ {
		character := value[index]
		if (character < 'a' || character > 'z') &&
			(character < '2' || character > '7') {
			return false
		}
	}
	return true
}

func parseCanonicalTimestamp(value string) (int64, bool) {
	if len(value) == 0 ||
		(len(value) > 1 && value[0] == '0') {
		return 0, false
	}
	for index := 0; index < len(value); index++ {
		if value[index] < '0' || value[index] > '9' {
			return 0, false
		}
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil ||
		parsed < 1 ||
		strconv.FormatInt(parsed, 10) != value {
		return 0, false
	}
	return parsed, true
}

func parseAndHashCanonicalNonce(
	value string,
) ([sha256.Size]byte, bool) {
	var zero [sha256.Size]byte
	if len(value) != canonicalNonceLength {
		return zero, false
	}
	var decoded [canonicalNonceBytes]byte
	count, err := base64.RawURLEncoding.Decode(decoded[:], []byte(value))
	if err != nil || count != canonicalNonceBytes {
		wipeBytes(decoded[:])
		return zero, false
	}
	var canonical [canonicalNonceLength]byte
	base64.RawURLEncoding.Encode(canonical[:], decoded[:])
	if !bytes.Equal(canonical[:], []byte(value)) {
		wipeBytes(decoded[:])
		wipeBytes(canonical[:])
		return zero, false
	}

	result := sha256.Sum256([]byte(value))
	wipeBytes(decoded[:])
	wipeBytes(canonical[:])
	return result, true
}

func parseSignature(
	value string,
) ([sha256.Size]byte, bool, bool) {
	var parsed [sha256.Size]byte
	if len(value) != len(signaturePrefix)+signatureHexLength ||
		!strings.HasPrefix(value, signaturePrefix) {
		return parsed, false, false
	}
	encoded := value[len(signaturePrefix):]
	for index := 0; index < len(encoded); index++ {
		character := encoded[index]
		if (character < '0' || character > '9') &&
			(character < 'a' || character > 'f') {
			return parsed, false, true
		}
	}
	count, err := hex.Decode(parsed[:], []byte(encoded))
	if err != nil || count != sha256.Size {
		wipeBytes(parsed[:])
		return [sha256.Size]byte{}, false, true
	}
	return parsed, true, true
}

func validIdempotencyKey(value string) bool {
	if len(value) < minIdempotencyLength ||
		len(value) > maxIdempotencyLength {
		return false
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		if character < 0x21 ||
			character > 0x7e ||
			character == ',' {
			return false
		}
	}
	return true
}

func buildSigningString(
	method string,
	rawRequestTarget string,
	timestamp string,
	nonce string,
	bodyHash [sha256.Size]byte,
) []byte {
	var encodedBodyHash [sha256.Size * 2]byte
	hex.Encode(encodedBodyHash[:], bodyHash[:])
	capacity := len(method) + len(rawRequestTarget) +
		len(timestamp) + len(nonce) + len(encodedBodyHash) + 4
	signingString := make([]byte, 0, capacity)
	signingString = append(signingString, method...)
	signingString = append(signingString, '\n')
	signingString = append(signingString, rawRequestTarget...)
	signingString = append(signingString, '\n')
	signingString = append(signingString, timestamp...)
	signingString = append(signingString, '\n')
	signingString = append(signingString, nonce...)
	signingString = append(signingString, '\n')
	signingString = append(signingString, encodedBodyHash[:]...)
	wipeBytes(encodedBodyHash[:])
	return signingString
}

func isHexDigit(value byte) bool {
	return (value >= '0' && value <= '9') ||
		(value >= 'a' && value <= 'f') ||
		(value >= 'A' && value <= 'F')
}

func hexValue(value byte) byte {
	switch {
	case value >= '0' && value <= '9':
		return value - '0'
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10
	default:
		return value - 'A' + 10
	}
}

func wipeBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
