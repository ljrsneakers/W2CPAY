// Command unknown_commit_proxy is a one-shot PostgreSQL wire proxy used only
// by the isolated exact-ledger pg V2 candidate. It forwards a complete pgx
// session until the client executes COMMIT, then observes PostgreSQL's durable
// COMMIT completion and idle ReadyForQuery without delivering either response
// to pgx.
package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

const (
	defaultListenAddress = ":15432"
	maximumMessageBytes  = 32 << 20
	acceptTimeout        = 5 * time.Minute
	connectionTimeout    = 90 * time.Second
)

type suppressionGate struct {
	enabled  atomic.Bool
	protocol chan string
}

func newSuppressionGate() *suppressionGate {
	return &suppressionGate{protocol: make(chan string, 1)}
}

func (g *suppressionGate) trigger(protocol string) error {
	if !g.enabled.CompareAndSwap(false, true) {
		return errors.New("more than one COMMIT execution observed")
	}
	g.protocol <- protocol
	return nil
}

func main() {
	log.SetFlags(0)
	upstreamAddress := os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM")
	if upstreamAddress == "" {
		log.Fatal("W2CPAY_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM is required")
	}
	listenAddress := os.Getenv("W2CPAY_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN")
	if listenAddress == "" {
		listenAddress = defaultListenAddress
	}

	listener, err := net.Listen("tcp", listenAddress)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	if tcpListener, ok := listener.(*net.TCPListener); ok {
		if err := tcpListener.SetDeadline(time.Now().Add(acceptTimeout)); err != nil {
			log.Fatalf("set accept deadline: %v", err)
		}
	}
	log.Printf("W2CPAY_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_PROXY_LISTENING address=%s", listenAddress)

	client, err := listener.Accept()
	if err != nil {
		log.Fatalf("accept one pgx client: %v", err)
	}
	defer client.Close()
	upstream, err := net.DialTimeout("tcp", upstreamAddress, 5*time.Second)
	if err != nil {
		log.Fatalf("dial PostgreSQL: %v", err)
	}
	defer upstream.Close()
	deadline := time.Now().Add(connectionTimeout)
	if err := client.SetDeadline(deadline); err != nil {
		log.Fatalf("set client deadline: %v", err)
	}
	if err := upstream.SetDeadline(deadline); err != nil {
		log.Fatalf("set upstream deadline: %v", err)
	}

	gate := newSuppressionGate()
	frontendDone := make(chan error, 1)
	go func() {
		relayErr := relayFrontend(client, upstream, gate)
		if relayErr != nil {
			_ = upstream.Close()
		}
		frontendDone <- relayErr
	}()

	suppressedMessages, suppressedBytes, err := relayBackend(client, upstream, gate)
	if err != nil {
		log.Fatalf("relay PostgreSQL backend: %v", err)
	}
	protocol := <-gate.protocol
	log.Printf("W2CPAY_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_PROXY_COMMIT_EXECUTION_OBSERVED protocol=%s", protocol)
	if err := client.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Fatalf("close pgx client after suppressed acknowledgement: %v", err)
	}
	if err := upstream.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Fatalf("close PostgreSQL after suppressed acknowledgement: %v", err)
	}
	select {
	case relayErr := <-frontendDone:
		if relayErr != nil && !errors.Is(relayErr, io.EOF) && !errors.Is(relayErr, net.ErrClosed) {
			log.Fatalf("frontend relay: %v", relayErr)
		}
	case <-time.After(2 * time.Second):
		log.Fatal("frontend relay did not stop after connection close")
	}
	log.Printf(
		"W2CPAY_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_PROXY_SUPPRESSED_COMMIT_ACK command_complete=true ready_idle=true messages=%d bytes=%d",
		suppressedMessages,
		suppressedBytes,
	)
}

// relayFrontend parses enough of PostgreSQL's frontend protocol to distinguish
// preparation of a COMMIT statement from its actual execution. This matters
// for pgx statement caching: suppressing ParseComplete would prevent COMMIT
// from ever being sent and would not test an ambiguous durable commit.
func relayFrontend(client net.Conn, upstream net.Conn, gate *suppressionGate) error {
	if err := relayStartupMessage(client, upstream); err != nil {
		return err
	}
	tracker := newCommitTracker()
	var header [5]byte
	for {
		if _, err := io.ReadFull(client, header[:]); err != nil {
			return err
		}
		length := binary.BigEndian.Uint32(header[1:])
		if length < 4 || length > maximumMessageBytes {
			return fmt.Errorf("invalid frontend message length %d for type %q", length, header[0])
		}
		body := make([]byte, int(length)-4)
		if _, err := io.ReadFull(client, body); err != nil {
			return fmt.Errorf("read frontend message body: %w", err)
		}
		trigger, protocol, err := tracker.observe(header[0], body)
		if err != nil {
			return err
		}
		if trigger {
			// Enable suppression before forwarding the Query or Execute message,
			// so no byte of the corresponding backend acknowledgement can race
			// through to pgx.
			if err := gate.trigger(protocol); err != nil {
				return err
			}
		}
		if err := writeFull(upstream, header[:]); err != nil {
			return fmt.Errorf("forward frontend header: %w", err)
		}
		if err := writeFull(upstream, body); err != nil {
			return fmt.Errorf("forward frontend body: %w", err)
		}
	}
}

func relayStartupMessage(client net.Conn, upstream net.Conn) error {
	var lengthRaw [4]byte
	if _, err := io.ReadFull(client, lengthRaw[:]); err != nil {
		return fmt.Errorf("read startup length: %w", err)
	}
	length := binary.BigEndian.Uint32(lengthRaw[:])
	if length < 8 || length > maximumMessageBytes {
		return fmt.Errorf("invalid startup message length %d", length)
	}
	body := make([]byte, int(length)-4)
	if _, err := io.ReadFull(client, body); err != nil {
		return fmt.Errorf("read startup body: %w", err)
	}
	if err := writeFull(upstream, lengthRaw[:]); err != nil {
		return fmt.Errorf("forward startup length: %w", err)
	}
	if err := writeFull(upstream, body); err != nil {
		return fmt.Errorf("forward startup body: %w", err)
	}
	return nil
}

func relayBackend(client net.Conn, upstream net.Conn, gate *suppressionGate) (int, int, error) {
	var header [5]byte
	startupReady := false
	sawCommitCommandComplete := false
	suppressedMessages := 0
	suppressedBytes := 0
	for {
		if _, err := io.ReadFull(upstream, header[:]); err != nil {
			return suppressedMessages, suppressedBytes, fmt.Errorf("read backend message header: %w", err)
		}
		length := binary.BigEndian.Uint32(header[1:])
		if length < 4 || length > maximumMessageBytes {
			return suppressedMessages, suppressedBytes, fmt.Errorf(
				"invalid backend message length %d for type %q", length, header[0],
			)
		}
		body := make([]byte, int(length)-4)
		if _, err := io.ReadFull(upstream, body); err != nil {
			return suppressedMessages, suppressedBytes, fmt.Errorf("read backend message body: %w", err)
		}

		if !gate.enabled.Load() {
			if err := writeFull(client, header[:]); err != nil {
				return suppressedMessages, suppressedBytes, fmt.Errorf("forward backend header: %w", err)
			}
			if err := writeFull(client, body); err != nil {
				return suppressedMessages, suppressedBytes, fmt.Errorf("forward backend body: %w", err)
			}
			if !startupReady && header[0] == 'Z' {
				if len(body) != 1 || body[0] != 'I' {
					return suppressedMessages, suppressedBytes, fmt.Errorf(
						"initial ReadyForQuery has unexpected state %q", body,
					)
				}
				startupReady = true
				log.Print("W2CPAY_EXACT_LEDGER_PG_V2_UNKNOWN_COMMIT_PROXY_SESSION_READY")
			}
			continue
		}
		if !startupReady {
			return suppressedMessages, suppressedBytes, errors.New("COMMIT observed before initial ReadyForQuery")
		}

		suppressedMessages++
		suppressedBytes += len(header) + len(body)
		if header[0] == 'C' && string(body) == "COMMIT\x00" {
			sawCommitCommandComplete = true
		}
		if header[0] != 'Z' {
			continue
		}
		if len(body) != 1 || body[0] != 'I' {
			return suppressedMessages, suppressedBytes, fmt.Errorf(
				"post-COMMIT ReadyForQuery has unexpected state %q", body,
			)
		}
		if !sawCommitCommandComplete {
			return suppressedMessages, suppressedBytes, errors.New(
				"ReadyForQuery arrived without a suppressed COMMIT CommandComplete",
			)
		}
		return suppressedMessages, suppressedBytes, nil
	}
}

type commitTracker struct {
	statements map[string]bool
	portals    map[string]bool
}

func newCommitTracker() *commitTracker {
	return &commitTracker{statements: make(map[string]bool), portals: make(map[string]bool)}
}

func (t *commitTracker) observe(messageType byte, body []byte) (bool, string, error) {
	switch messageType {
	case 'Q':
		query, remainder, err := readCString(body)
		if err != nil || len(remainder) != 0 {
			return false, "", errors.New("malformed Query message")
		}
		return isCommitSQL(query), "simple", nil
	case 'P':
		statement, remainder, err := readCString(body)
		if err != nil {
			return false, "", errors.New("malformed Parse statement name")
		}
		query, _, err := readCString(remainder)
		if err != nil {
			return false, "", errors.New("malformed Parse query")
		}
		t.statements[statement] = isCommitSQL(query)
	case 'B':
		portal, remainder, err := readCString(body)
		if err != nil {
			return false, "", errors.New("malformed Bind portal name")
		}
		statement, _, err := readCString(remainder)
		if err != nil {
			return false, "", errors.New("malformed Bind statement name")
		}
		t.portals[portal] = t.statements[statement]
	case 'E':
		portal, remainder, err := readCString(body)
		if err != nil || len(remainder) != 4 {
			return false, "", errors.New("malformed Execute message")
		}
		return t.portals[portal], "extended", nil
	case 'C':
		if len(body) < 2 {
			return false, "", errors.New("malformed Close message")
		}
		name, remainder, err := readCString(body[1:])
		if err != nil || len(remainder) != 0 {
			return false, "", errors.New("malformed Close target")
		}
		switch body[0] {
		case 'S':
			delete(t.statements, name)
		case 'P':
			delete(t.portals, name)
		}
	}
	return false, "", nil
}

func readCString(raw []byte) (string, []byte, error) {
	for index, value := range raw {
		if value == 0 {
			return string(raw[:index]), raw[index+1:], nil
		}
	}
	return "", nil, io.ErrUnexpectedEOF
}

func isCommitSQL(query string) bool {
	query = strings.TrimSpace(query)
	query = strings.TrimSpace(strings.TrimSuffix(query, ";"))
	return strings.EqualFold(query, "commit")
}

func writeFull(destination io.Writer, payload []byte) error {
	for len(payload) > 0 {
		written, err := destination.Write(payload)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		payload = payload[written:]
	}
	return nil
}
