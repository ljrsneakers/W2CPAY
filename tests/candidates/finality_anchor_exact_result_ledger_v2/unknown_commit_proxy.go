package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"time"
)

const (
	defaultListenAddress = ":15432"
	maximumMessageBytes  = 32 << 20
	acceptTimeout        = 5 * time.Minute
	connectionTimeout    = 90 * time.Second
)

func main() {
	log.SetFlags(0)
	upstreamAddress := os.Getenv("W2CPAY_UNKNOWN_COMMIT_PROXY_UPSTREAM")
	if upstreamAddress == "" {
		log.Fatal("W2CPAY_UNKNOWN_COMMIT_PROXY_UPSTREAM is required")
	}
	listenAddress := os.Getenv("W2CPAY_UNKNOWN_COMMIT_PROXY_LISTEN")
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
	log.Printf("W2CPAY_UNKNOWN_COMMIT_PROXY_LISTENING address=%s", listenAddress)

	client, err := listener.Accept()
	if err != nil {
		log.Fatalf("accept one test client: %v", err)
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

	clientDone := make(chan error, 1)
	go func() {
		_, copyErr := io.Copy(upstream, client)
		clientDone <- copyErr
	}()

	suppressedMessages, suppressedBytes, err := relayUntilPostQueryReady(client, upstream)
	if err != nil {
		log.Fatalf("relay PostgreSQL backend: %v", err)
	}
	if err := client.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Fatalf("close client after suppressed acknowledgement: %v", err)
	}
	if err := upstream.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Fatalf("close upstream after suppressed acknowledgement: %v", err)
	}
	select {
	case <-clientDone:
	case <-time.After(2 * time.Second):
		log.Fatal("client relay did not stop after connection close")
	}
	log.Printf(
		"W2CPAY_UNKNOWN_COMMIT_PROXY_SUPPRESSED_POST_QUERY_READY commit_command_complete=true messages=%d bytes=%d",
		suppressedMessages,
		suppressedBytes,
	)
}

func relayUntilPostQueryReady(client net.Conn, upstream net.Conn) (int, int, error) {
	var header [5]byte
	startupReady := false
	sawCommitCommandComplete := false
	suppressedMessages := 0
	suppressedBytes := 0
	for {
		if _, err := io.ReadFull(upstream, header[:]); err != nil {
			return suppressedMessages, suppressedBytes, fmt.Errorf("read message header: %w", err)
		}
		length := binary.BigEndian.Uint32(header[1:])
		if length < 4 || length > maximumMessageBytes {
			return suppressedMessages, suppressedBytes, fmt.Errorf(
				"invalid backend message length %d for type %q",
				length,
				header[0],
			)
		}
		body := make([]byte, int(length)-4)
		if _, err := io.ReadFull(upstream, body); err != nil {
			return suppressedMessages, suppressedBytes, fmt.Errorf("read message body: %w", err)
		}
		if !startupReady {
			if err := writeFull(client, header[:]); err != nil {
				return suppressedMessages, suppressedBytes, fmt.Errorf("forward startup header: %w", err)
			}
			if err := writeFull(client, body); err != nil {
				return suppressedMessages, suppressedBytes, fmt.Errorf("forward startup body: %w", err)
			}
			if header[0] == 'Z' {
				if len(body) != 1 || body[0] != 'I' {
					return suppressedMessages, suppressedBytes, fmt.Errorf(
						"initial ReadyForQuery has unexpected state %q",
						body,
					)
				}
				startupReady = true
				log.Print("W2CPAY_UNKNOWN_COMMIT_PROXY_SESSION_READY")
			}
			continue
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
				"post-query ReadyForQuery has unexpected state %q",
				body,
			)
		}
		if suppressedMessages < 2 {
			return suppressedMessages, suppressedBytes, errors.New(
				"post-query ReadyForQuery arrived without a suppressed query response",
			)
		}
		if !sawCommitCommandComplete {
			return suppressedMessages, suppressedBytes, errors.New(
				"post-query ReadyForQuery arrived without a suppressed COMMIT CommandComplete",
			)
		}
		return suppressedMessages, suppressedBytes, nil
	}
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
