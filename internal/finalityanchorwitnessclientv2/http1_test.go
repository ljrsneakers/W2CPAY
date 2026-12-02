package finalityanchorwitnessclientv2

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestReadWireResponseStrictV2(t *testing.T) {
	valid := "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: 2\r\nContent-Type: application/json\r\nDate: Mon, 10 Aug 2026 00:00:00 GMT\r\nX-Content-Type-Options: nosniff\r\n\r\n{}"
	response, err := readWireResponseV2(bufio.NewReader(strings.NewReader(valid)), 16<<10)
	if err != nil || response.status != 200 || !bytes.Equal(response.body, []byte("{}")) {
		t.Fatalf("valid response = %#v, %v", response, err)
	}
	empty := "HTTP/1.1 503 Service Unavailable\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: 0\r\nX-Content-Type-Options: nosniff\r\n\r\n"
	response, err = readWireResponseV2(bufio.NewReader(strings.NewReader(empty)), 16<<10)
	if err != nil || response.status != 503 || len(response.body) != 0 {
		t.Fatalf("empty response = %#v, %v", response, err)
	}
}

func TestReadWireResponseRejectsFramingMatrixV2(t *testing.T) {
	base := func(headers, body string) string {
		return "HTTP/1.1 200 OK\r\nCache-Control: no-store\r\nConnection: close\r\n" + headers +
			"X-Content-Type-Options: nosniff\r\n\r\n" + body
	}
	tests := map[string]string{
		"http10":             strings.Replace(base("Content-Length: 2\r\nContent-Type: application/json\r\n", "{}"), "HTTP/1.1", "HTTP/1.0", 1),
		"missing-length":     base("Content-Type: application/json\r\n", "{}"),
		"duplicate-length":   base("Content-Length: 2\r\nContent-Length: 2\r\nContent-Type: application/json\r\n", "{}"),
		"leading-zero":       base("Content-Length: 02\r\nContent-Type: application/json\r\n", "{}"),
		"transfer-encoding":  base("Content-Length: 2\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n", "{}"),
		"content-encoding":   base("Content-Length: 2\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n", "{}"),
		"trailer":            base("Content-Length: 2\r\nContent-Type: application/json\r\nTrailer: Digest\r\n", "{}"),
		"keepalive":          strings.Replace(base("Content-Length: 2\r\nContent-Type: application/json\r\n", "{}"), "Connection: close", "Connection: keep-alive", 1),
		"missing-no-store":   strings.Replace(base("Content-Length: 2\r\nContent-Type: application/json\r\n", "{}"), "Cache-Control: no-store\r\n", "", 1),
		"wrong-content-type": base("Content-Length: 2\r\nContent-Type: text/plain\r\n", "{}"),
		"short-body":         base("Content-Length: 3\r\nContent-Type: application/json\r\n", "{}"),
		"extra-body":         base("Content-Length: 2\r\nContent-Type: application/json\r\n", "{}x"),
		"folded":             base("Content-Length: 2\r\n Content-Type: application/json\r\n", "{}"),
		"unknown-header":     base("Content-Length: 2\r\nContent-Type: application/json\r\nServer: secret\r\n", "{}"),
		"lf-only":            strings.ReplaceAll(base("Content-Length: 2\r\nContent-Type: application/json\r\n", "{}"), "\r\n", "\n"),
	}
	for name, raw := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := readWireResponseV2(bufio.NewReader(strings.NewReader(raw)), 16<<10); err == nil {
				t.Fatal("invalid response accepted")
			}
		})
	}
}

func TestHTTP1ParsingHelpersV2(t *testing.T) {
	if status, err := parseStatusLineV2("HTTP/1.1 404 Not Found"); err != nil || status != 404 {
		t.Fatalf("status=%d err=%v", status, err)
	}
	for _, value := range []string{"HTTP/2 200", "HTTP/1.1 abc", "HTTP/1.1 100 Continue", "HTTP/1.1 600 Bad"} {
		if _, err := parseStatusLineV2(value); err == nil {
			t.Fatalf("bad status accepted: %q", value)
		}
	}
	name, value, err := parseHeaderLineV2("Content-Length: 12")
	if err != nil || name != "content-length" || value != "12" {
		t.Fatalf("header=%q/%q %v", name, value, err)
	}
	for _, value := range []string{"", " Content: x", "Bad Header: x", "Content-Length:\t2", "Content-Length:  2"} {
		if _, _, err := parseHeaderLineV2(value); err == nil {
			t.Fatalf("bad header accepted: %q", value)
		}
	}
	for _, value := range []string{"0", "1", "256"} {
		if !canonicalDecimalV2(value) {
			t.Fatalf("decimal rejected: %q", value)
		}
	}
	for _, value := range []string{"", "00", "01", "+1", "1 "} {
		if canonicalDecimalV2(value) {
			t.Fatalf("decimal accepted: %q", value)
		}
	}
}

type shortWriterV2 struct {
	limit int
	err   error
}

func (writer *shortWriterV2) Write(raw []byte) (int, error) {
	if writer.err != nil {
		return 0, writer.err
	}
	if len(raw) > writer.limit {
		return writer.limit, nil
	}
	return len(raw), nil
}

func TestWriteAllV2(t *testing.T) {
	var target bytes.Buffer
	if err := writeAllV2(&target, []byte("payload")); err != nil || target.String() != "payload" {
		t.Fatalf("write=%q %v", target.String(), err)
	}
	expected := errors.New("write failed")
	if err := writeAllV2(&shortWriterV2{limit: 2, err: expected}, []byte("payload")); !errors.Is(err, expected) {
		t.Fatalf("error=%v", err)
	}
	if err := writeAllV2(&shortWriterV2{limit: 0}, []byte("payload")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short=%v", err)
	}
}
