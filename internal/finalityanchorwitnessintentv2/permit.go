package finalityanchorwitnessintentv2

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"io"
)

func newDispatchPermitV2(creator *CreatorV2, intent DurableIntentV2) (DispatchPermitV2, error) {
	if creator == nil || creator.store == nil {
		return DispatchPermitV2{}, ErrPermitInvalidV2
	}
	intentSHA, err := intent.SHA256V2()
	if err != nil {
		return DispatchPermitV2{}, ErrPermitInvalidV2
	}
	state := &dispatchPermitStateV2{creator: creator, intentSHA256: intentSHA}
	state.mac = permitMACV2(creator.processSecret, intentSHA)
	return DispatchPermitV2{state: state}, nil
}

func (value DispatchPermitV2) fingerprintV2() (string, error) {
	if value.state == nil || value.state.creator == nil || value.state.creator.store == nil ||
		!validNonzeroDigestV2(value.state.intentSHA256) ||
		!constantStringV2(value.state.mac, permitMACV2(
			value.state.creator.processSecret, value.state.intentSHA256,
		)) {
		return "", ErrPermitInvalidV2
	}
	return value.state.mac, nil
}

// ConsumeV2 atomically spends the process-local gate. It intentionally returns
// no request or endpoint material; physical one-shot dispatch remains a future
// trusted-client integration boundary.
func (value DispatchPermitV2) ConsumeV2() error {
	if _, err := value.fingerprintV2(); err != nil {
		return ErrPermitInvalidV2
	}
	if !value.state.consumed.CompareAndSwap(0, 1) {
		return ErrPermitSpentV2
	}
	return nil
}

func (DispatchPermitV2) MarshalJSON() ([]byte, error)   { return nil, ErrPermitNotSerializableV2 }
func (*DispatchPermitV2) UnmarshalJSON([]byte) error    { return ErrPermitNotSerializableV2 }
func (DispatchPermitV2) MarshalBinary() ([]byte, error) { return nil, ErrPermitNotSerializableV2 }
func (*DispatchPermitV2) UnmarshalBinary([]byte) error  { return ErrPermitNotSerializableV2 }
func (DispatchPermitV2) MarshalText() ([]byte, error)   { return nil, ErrPermitNotSerializableV2 }
func (*DispatchPermitV2) UnmarshalText([]byte) error    { return ErrPermitNotSerializableV2 }

func (DispatchPermitV2) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<redacted-dispatch-permit-v2>")
}

func (CreationResultV2) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<redacted-creation-result-v2>")
}

func (CreatorV2) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<redacted-intent-creator-v2>")
}

func permitMACV2(secret [32]byte, intentSHA string) string {
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte("W2CPAY_FINALITY_ANCHOR_WITNESS_DISPATCH_PERMIT_V2"))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(intentSHA))
	return sha256V2(mac.Sum(nil))
}
