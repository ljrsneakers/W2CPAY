package rateproviders

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/w2cpay/w2c-crypto-pay/internal/rates"
)

func decodeMetadata(document []byte, destination any) error {
	evidence, err := rates.NewEvidence(document)
	if err != nil {
		return ErrInvalidConfiguration
	}
	decoder := json.NewDecoder(bytes.NewReader(evidence.JSON()))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return ErrInvalidConfiguration
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ErrInvalidConfiguration
	}
	return nil
}

// canonicalResponse rejects non-object JSON, duplicate keys at any depth,
// invalid UTF-8, excessive nesting, and trailing content before typed parsing.
func canonicalResponse(document []byte) ([]byte, error) {
	evidence, err := rates.NewEvidence(document)
	if err != nil {
		return nil, ErrInvalidResponse
	}
	return evidence.JSON(), nil
}
