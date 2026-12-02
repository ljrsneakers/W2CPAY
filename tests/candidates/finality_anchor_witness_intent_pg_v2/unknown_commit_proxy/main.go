// Command unknown_commit_proxy is a one-shot PostgreSQL wire proxy used only
// by the isolated Witness intent pg V2 candidate. It forwards one complete pgx
// session until the client executes COMMIT, then observes PostgreSQL's durable
// COMMIT completion and idle ReadyForQuery without delivering either response.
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
	defaultListenAddressV2 = ":15432"
	maximumMessageBytesV2  = 32 << 20
	acceptTimeoutV2        = 5 * time.Minute
	connectionTimeoutV2    = 90 * time.Second
)

type suppressionGateV2 struct {
	enabled  atomic.Bool
	protocol chan string
	outcome  string
	command  string
}

func newSuppressionGateV2(outcome string) *suppressionGateV2 {
	return newSuppressionGateForCommandV2(outcome, "commit")
}

func newSuppressionGateForCommandV2(outcome string, command string) *suppressionGateV2 {
	return &suppressionGateV2{protocol: make(chan string, 1), outcome: outcome, command: command}
}

func (gate *suppressionGateV2) triggerV2(protocol string) error {
	if !gate.enabled.CompareAndSwap(false, true) {
		return errors.New("more than one transaction-end execution observed")
	}
	gate.protocol <- protocol
	return nil
}

func main() {
	log.SetFlags(0)
	upstreamAddress := os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM")
	if upstreamAddress == "" {
		log.Fatal("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM is required")
	}
	listenAddress := os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTEN")
	if listenAddress == "" {
		listenAddress = defaultListenAddressV2
	}
	outcome := os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_OUTCOME")
	if outcome == "" {
		outcome = "commit"
	}
	if outcome != "commit" && outcome != "rollback" {
		log.Fatalf("unsupported expected outcome %q", outcome)
	}
	command := os.Getenv("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_COMMAND")
	if command == "" {
		command = "commit"
	}
	if command != "commit" && command != "rollback" {
		log.Fatalf("unsupported transaction-end command %q", command)
	}
	if command == "rollback" && outcome != "rollback" {
		log.Fatal("ROLLBACK suppression requires rollback outcome")
	}

	listener, err := net.Listen("tcp", listenAddress)
	if err != nil {
		log.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	if tcpListener, ok := listener.(*net.TCPListener); ok {
		if err := tcpListener.SetDeadline(time.Now().Add(acceptTimeoutV2)); err != nil {
			log.Fatalf("set accept deadline: %v", err)
		}
	}
	log.Printf("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_LISTENING address=%s", listenAddress)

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
	deadline := time.Now().Add(connectionTimeoutV2)
	if err := client.SetDeadline(deadline); err != nil {
		log.Fatalf("set client deadline: %v", err)
	}
	if err := upstream.SetDeadline(deadline); err != nil {
		log.Fatalf("set upstream deadline: %v", err)
	}

	gate := newSuppressionGateForCommandV2(outcome, command)
	frontendDone := make(chan error, 1)
	go func() {
		relayErr := relayFrontendV2(client, upstream, gate)
		if relayErr != nil {
			_ = upstream.Close()
		}
		frontendDone <- relayErr
	}()
	suppressedMessages, suppressedBytes, err := relayBackendV2(client, upstream, gate)
	if err != nil {
		log.Fatalf("relay PostgreSQL backend: %v", err)
	}
	protocol := <-gate.protocol
	log.Printf("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_%s_EXECUTION_OBSERVED protocol=%s", strings.ToUpper(command), protocol)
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
	log.Printf("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_SUPPRESSED_%s_ACK outcome=%s messages=%d bytes=%d",
		strings.ToUpper(command), outcome, suppressedMessages, suppressedBytes)
}

func relayFrontendV2(client net.Conn, upstream net.Conn, gate *suppressionGateV2) error {
	if err := relayStartupMessageV2(client, upstream); err != nil {
		return err
	}
	tracker := newTransactionEndTrackerV2(gate.command)
	var header [5]byte
	for {
		if _, err := io.ReadFull(client, header[:]); err != nil {
			return err
		}
		length := binary.BigEndian.Uint32(header[1:])
		if length < 4 || length > maximumMessageBytesV2 {
			return fmt.Errorf("invalid frontend message length %d for type %q", length, header[0])
		}
		body := make([]byte, int(length)-4)
		if _, err := io.ReadFull(client, body); err != nil {
			return fmt.Errorf("read frontend message body: %w", err)
		}
		trigger, protocol, err := tracker.observeV2(header[0], body)
		if err != nil {
			return err
		}
		if trigger {
			// Enable suppression before forwarding the executing Query/Execute so
			// no acknowledgement byte can race through to pgx.
			if err := gate.triggerV2(protocol); err != nil {
				return err
			}
		}
		if err := writeFullV2(upstream, header[:]); err != nil {
			return fmt.Errorf("forward frontend header: %w", err)
		}
		if err := writeFullV2(upstream, body); err != nil {
			return fmt.Errorf("forward frontend body: %w", err)
		}
	}
}

func relayStartupMessageV2(client net.Conn, upstream net.Conn) error {
	var lengthRaw [4]byte
	if _, err := io.ReadFull(client, lengthRaw[:]); err != nil {
		return fmt.Errorf("read startup length: %w", err)
	}
	length := binary.BigEndian.Uint32(lengthRaw[:])
	if length < 8 || length > maximumMessageBytesV2 {
		return fmt.Errorf("invalid startup message length %d", length)
	}
	body := make([]byte, int(length)-4)
	if _, err := io.ReadFull(client, body); err != nil {
		return fmt.Errorf("read startup body: %w", err)
	}
	if err := writeFullV2(upstream, lengthRaw[:]); err != nil {
		return fmt.Errorf("forward startup length: %w", err)
	}
	if err := writeFullV2(upstream, body); err != nil {
		return fmt.Errorf("forward startup body: %w", err)
	}
	return nil
}

func relayBackendV2(
	client net.Conn,
	upstream net.Conn,
	gate *suppressionGateV2,
) (int, int, error) {
	var header [5]byte
	startupReady := false
	sawCommitCommandComplete := false
	sawRollbackCommandComplete := false
	sawErrorResponse := false
	suppressedMessages := 0
	suppressedBytes := 0
	for {
		if _, err := io.ReadFull(upstream, header[:]); err != nil {
			return suppressedMessages, suppressedBytes, fmt.Errorf("read backend message header: %w", err)
		}
		length := binary.BigEndian.Uint32(header[1:])
		if length < 4 || length > maximumMessageBytesV2 {
			return suppressedMessages, suppressedBytes, fmt.Errorf(
				"invalid backend message length %d for type %q", length, header[0],
			)
		}
		body := make([]byte, int(length)-4)
		if _, err := io.ReadFull(upstream, body); err != nil {
			return suppressedMessages, suppressedBytes, fmt.Errorf("read backend message body: %w", err)
		}
		if !gate.enabled.Load() {
			if err := writeFullV2(client, header[:]); err != nil {
				return suppressedMessages, suppressedBytes, fmt.Errorf("forward backend header: %w", err)
			}
			if err := writeFullV2(client, body); err != nil {
				return suppressedMessages, suppressedBytes, fmt.Errorf("forward backend body: %w", err)
			}
			if !startupReady && header[0] == 'Z' {
				if len(body) != 1 || body[0] != 'I' {
					return suppressedMessages, suppressedBytes, fmt.Errorf("initial ReadyForQuery has unexpected state %q", body)
				}
				startupReady = true
				log.Print("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_SESSION_READY")
			}
			continue
		}
		if !startupReady {
			return suppressedMessages, suppressedBytes, errors.New("transaction end observed before initial ReadyForQuery")
		}
		suppressedMessages++
		suppressedBytes += len(header) + len(body)
		if header[0] == 'C' && string(body) == "COMMIT\x00" {
			sawCommitCommandComplete = true
		}
		if header[0] == 'C' && string(body) == "ROLLBACK\x00" {
			sawRollbackCommandComplete = true
		}
		if header[0] == 'E' {
			sawErrorResponse = true
		}
		if header[0] != 'Z' {
			continue
		}
		if len(body) != 1 || body[0] != 'I' {
			return suppressedMessages, suppressedBytes, fmt.Errorf("post-transaction ReadyForQuery has unexpected state %q", body)
		}
		switch {
		case gate.command == "commit" && gate.outcome == "commit":
			if !sawCommitCommandComplete || sawErrorResponse {
				return suppressedMessages, suppressedBytes, errors.New("expected COMMIT CommandComplete without ErrorResponse")
			}
			log.Print("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM_OUTCOME commit command_complete=true error_response=false ready_idle=true")
		case gate.command == "commit" && gate.outcome == "rollback":
			if sawCommitCommandComplete || !sawErrorResponse {
				return suppressedMessages, suppressedBytes, errors.New("expected rollback ErrorResponse without COMMIT CommandComplete")
			}
			log.Print("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM_OUTCOME rollback command_complete=false error_response=true ready_idle=true")
		case gate.command == "rollback" && gate.outcome == "rollback":
			if !sawRollbackCommandComplete || sawCommitCommandComplete || sawErrorResponse {
				return suppressedMessages, suppressedBytes, errors.New("expected ROLLBACK CommandComplete without ErrorResponse")
			}
			log.Print("W2CPAY_WITNESS_INTENT_PG_V2_UNKNOWN_COMMIT_PROXY_UPSTREAM_OUTCOME rollback command_complete=true error_response=false ready_idle=true")
		default:
			return suppressedMessages, suppressedBytes, errors.New("invalid suppression outcome")
		}
		return suppressedMessages, suppressedBytes, nil
	}
}

type commitTrackerV2 struct {
	statements map[string]bool
	portals    map[string]bool
	command    string
}

func newCommitTrackerV2() *commitTrackerV2 {
	return newTransactionEndTrackerV2("commit")
}

func newTransactionEndTrackerV2(command string) *commitTrackerV2 {
	return &commitTrackerV2{statements: make(map[string]bool), portals: make(map[string]bool), command: command}
}

func (tracker *commitTrackerV2) observeV2(messageType byte, body []byte) (bool, string, error) {
	switch messageType {
	case 'Q':
		query, remainder, err := readCStringV2(body)
		if err != nil || len(remainder) != 0 {
			return false, "", errors.New("malformed Query message")
		}
		return isTransactionEndSQLV2(query, tracker.command), "simple", nil
	case 'P':
		statement, remainder, err := readCStringV2(body)
		if err != nil {
			return false, "", errors.New("malformed Parse statement name")
		}
		query, _, err := readCStringV2(remainder)
		if err != nil {
			return false, "", errors.New("malformed Parse query")
		}
		tracker.statements[statement] = isTransactionEndSQLV2(query, tracker.command)
	case 'B':
		portal, remainder, err := readCStringV2(body)
		if err != nil {
			return false, "", errors.New("malformed Bind portal name")
		}
		statement, _, err := readCStringV2(remainder)
		if err != nil {
			return false, "", errors.New("malformed Bind statement name")
		}
		tracker.portals[portal] = tracker.statements[statement]
	case 'E':
		portal, remainder, err := readCStringV2(body)
		if err != nil || len(remainder) != 4 {
			return false, "", errors.New("malformed Execute message")
		}
		return tracker.portals[portal], "extended", nil
	case 'C':
		if len(body) < 2 {
			return false, "", errors.New("malformed Close message")
		}
		name, remainder, err := readCStringV2(body[1:])
		if err != nil || len(remainder) != 0 {
			return false, "", errors.New("malformed Close target")
		}
		switch body[0] {
		case 'S':
			delete(tracker.statements, name)
		case 'P':
			delete(tracker.portals, name)
		}
	}
	return false, "", nil
}

func readCStringV2(raw []byte) (string, []byte, error) {
	for index, value := range raw {
		if value == 0 {
			return string(raw[:index]), raw[index+1:], nil
		}
	}
	return "", nil, io.ErrUnexpectedEOF
}

func isCommitSQLV2(query string) bool {
	return isTransactionEndSQLV2(query, "commit")
}

func isTransactionEndSQLV2(query string, command string) bool {
	query = strings.TrimSpace(query)
	query = strings.TrimSpace(strings.TrimSuffix(query, ";"))
	return strings.EqualFold(query, command)
}

func writeFullV2(destination io.Writer, payload []byte) error {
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
