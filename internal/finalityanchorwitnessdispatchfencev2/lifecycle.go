package finalityanchorwitnessdispatchfencev2

import "sync"

// storeCallbackGateV2 defends the core from Store adapters that call their
// transaction callback zero, multiple, concurrently, or after returning. It
// never authorizes work: only the first synchronous claimant can execute fn.
type storeCallbackGateV2 struct {
	mu          sync.Mutex
	ready       *sync.Cond
	open        bool
	claimed     bool
	attempts    uint32
	inFlight    uint32
	violation   bool
	escaped     bool
	callbackErr error
}

func newStoreCallbackGateV2() *storeCallbackGateV2 {
	gate := &storeCallbackGateV2{open: true}
	gate.ready = sync.NewCond(&gate.mu)
	return gate
}

func (gate *storeCallbackGateV2) invokeV2(fn func() error) (err error, claimed bool) {
	gate.mu.Lock()
	gate.attempts++
	if !gate.open || gate.claimed {
		gate.violation = true
		gate.ready.Broadcast()
		gate.mu.Unlock()
		return ErrStoreInvariantV2, false
	}
	gate.claimed = true
	gate.inFlight++
	gate.mu.Unlock()
	defer func() {
		panicValue := recover()
		gate.mu.Lock()
		gate.callbackErr = err
		gate.inFlight--
		if panicValue != nil {
			gate.violation = true
		}
		gate.ready.Broadcast()
		gate.mu.Unlock()
		if panicValue != nil {
			panic(panicValue)
		}
	}()
	return fn(), true
}

func (gate *storeCallbackGateV2) callbackErrorV2() error {
	if gate == nil {
		return ErrStoreInvariantV2
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	return gate.callbackErr
}

func (gate *storeCallbackGateV2) closeV2() {
	gate.mu.Lock()
	if gate.inFlight != 0 {
		gate.escaped = true
		gate.violation = true
	}
	gate.open = false
	gate.mu.Unlock()
}

func (gate *storeCallbackGateV2) waitV2() {
	gate.mu.Lock()
	for gate.inFlight != 0 {
		gate.ready.Wait()
	}
	gate.mu.Unlock()
}

func (gate *storeCallbackGateV2) exactSynchronousOnceV2() bool {
	if gate == nil {
		return false
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	return !gate.open && gate.attempts == 1 && gate.claimed && gate.inFlight == 0 &&
		!gate.violation && !gate.escaped
}
