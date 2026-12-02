package finalityanchorwitnessdispatchfencev2

import (
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"io"
)

func newArmedDispatchPermitV2(
	engine *ArmEngineV2,
	fence ArmedFenceV2,
	lifecycle *storeCallbackGateV2,
) (ArmedDispatchPermitV2, error) {
	if engine == nil || engine.store == nil || !lifecycle.exactSynchronousOnceV2() {
		return ArmedDispatchPermitV2{}, ErrPermitInvalidV2
	}
	fenceSHA, err := fence.SHA256V2()
	if err != nil {
		return ArmedDispatchPermitV2{}, ErrPermitInvalidV2
	}
	state := &armedDispatchPermitStateV2{engine: engine, fenceSHA256: fenceSHA, lifecycle: lifecycle}
	state.mac = permitMACV2(engine.processSecret, fenceSHA)
	return ArmedDispatchPermitV2{state: state}, nil
}

func (value ArmedDispatchPermitV2) fingerprintV2() (string, error) {
	if value.state == nil || value.state.engine == nil || value.state.engine.store == nil ||
		!value.state.lifecycle.exactSynchronousOnceV2() ||
		!validNonzeroDigestV2(value.state.fenceSHA256) ||
		!constantStringV2(value.state.mac, permitMACV2(
			value.state.engine.processSecret, value.state.fenceSHA256,
		)) {
		return "", ErrPermitInvalidV2
	}
	return value.state.mac, nil
}

// ConsumePermitForFenceV2 is the first gate called by a conforming
// ArmedEndpointStoreV2 through its constructor-bound trusted engine, before
// any database/endpoint/provider early return. Engine pointer identity prevents
// an unrelated fake ArmEngine from minting a self-consistent permit for an
// already-existing fence. The Store must then exact-load and lock this same
// ARMED fence before callback.
func (engine *ArmEngineV2) ConsumePermitForFenceV2(
	permit ArmedDispatchPermitV2,
	fence ArmedFenceV2,
) error {
	if engine == nil || engine.store == nil || permit.state == nil || permit.state.engine != engine {
		return ErrPermitInvalidV2
	}
	if _, err := permit.fingerprintV2(); err != nil {
		return ErrPermitInvalidV2
	}
	fenceSHA, err := fence.SHA256V2()
	if err != nil || !constantStringV2(permit.state.fenceSHA256, fenceSHA) {
		return ErrPermitInvalidV2
	}
	if !permit.state.consumed.CompareAndSwap(0, 1) {
		return ErrPermitSpentV2
	}
	return nil
}

func (ArmedDispatchPermitV2) MarshalJSON() ([]byte, error)   { return nil, ErrPermitNotSerializableV2 }
func (*ArmedDispatchPermitV2) UnmarshalJSON([]byte) error    { return ErrPermitNotSerializableV2 }
func (ArmedDispatchPermitV2) MarshalBinary() ([]byte, error) { return nil, ErrPermitNotSerializableV2 }
func (*ArmedDispatchPermitV2) UnmarshalBinary([]byte) error  { return ErrPermitNotSerializableV2 }
func (ArmedDispatchPermitV2) MarshalText() ([]byte, error)   { return nil, ErrPermitNotSerializableV2 }
func (*ArmedDispatchPermitV2) UnmarshalText([]byte) error    { return ErrPermitNotSerializableV2 }

func (ArmedDispatchPermitV2) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<redacted-armed-dispatch-permit-v2>")
}

func (ArmResultV2) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<redacted-arm-result-v2>")
}

func (ArmEngineV2) Format(state fmt.State, _ rune) {
	_, _ = io.WriteString(state, "<redacted-arm-engine-v2>")
}

func permitMACV2(secret [32]byte, fenceSHA string) string {
	mac := hmac.New(sha256.New, secret[:])
	_, _ = mac.Write([]byte("W2CPAY_FINALITY_ANCHOR_WITNESS_DISPATCH_ARMED_PERMIT_V2"))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(fenceSHA))
	return sha256V2(mac.Sum(nil))
}
