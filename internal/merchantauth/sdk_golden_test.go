package merchantauth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

func TestSDKPaymentIntentGoldenVector(t *testing.T) {
	var vector struct {
		Secret    string `json:"secret_utf8"`
		Method    string `json:"method"`
		Path      string `json:"raw_request_target"`
		Timestamp string `json:"timestamp"`
		Nonce     string `json:"nonce"`
		Body      string `json:"raw_body_utf8"`
		BodySHA   string `json:"body_sha256"`
		Signing   string `json:"signing_string_utf8"`
		Signature string `json:"signature"`
	}
	encoded, err := os.ReadFile("../../docs/examples/golden/api-signatures.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, &vector); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte(vector.Body))
	if hex.EncodeToString(hash[:]) != vector.BodySHA {
		t.Fatal("body hash mismatch")
	}
	signing := buildSigningString(vector.Method, vector.Path, vector.Timestamp, vector.Nonce, hash)
	defer wipeBytes(signing)
	if string(signing) != vector.Signing {
		t.Fatal("signing string mismatch")
	}
	mac := computeTestMAC([]byte(vector.Secret), signing)
	if "v1="+hex.EncodeToString(mac) != vector.Signature {
		t.Fatal("signature mismatch")
	}
}
