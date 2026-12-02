package finalityanchorwitnessclientv2

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

var (
	errWireProtocolV2  = errors.New("witness client V2 HTTP/1.1 protocol invalid")
	errWireTruncatedV2 = errors.New("witness client V2 HTTP/1.1 response truncated")
)

type wireResponseV2 struct {
	status  int
	headers map[string]string
	body    []byte
}

type attemptErrorV2 struct {
	requestStarted bool
	cause          error
}

func (failure *attemptErrorV2) Error() string {
	return "witness client V2 wire attempt failed"
}

func (failure *attemptErrorV2) Unwrap() error {
	if failure == nil {
		return nil
	}
	return failure.cause
}

func (client *ClientV2) postOnceV2(ctx context.Context, path string, body []byte) (wireResponseV2, error) {
	if client == nil || ctx == nil || (path != PreparePathV2 && path != FinalizePathV2 && path != ResolvePathV2 && path != AdvanceGenerationPathV3) ||
		len(body) == 0 || len(body) > MaximumDocumentV2 {
		return wireResponseV2{}, failV2(FailureInputV2, PhaseNoneV2, 0, nil)
	}
	connection, err := client.dialTLSV2(ctx)
	if err != nil {
		return wireResponseV2{}, &attemptErrorV2{cause: err}
	}
	defer connection.Close()
	stop := context.AfterFunc(ctx, func() { _ = connection.SetDeadline(time.Now()) })
	defer stop()
	requestHead := "POST " + path + " HTTP/1.1\r\n" +
		"Host: " + client.config.authority + "\r\n" +
		"Accept: application/json\r\n" +
		"Content-Type: application/json\r\n" +
		"Content-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n"
	if err = writeAllV2(connection, []byte(requestHead)); err != nil {
		return wireResponseV2{}, &attemptErrorV2{requestStarted: true, cause: err}
	}
	if err = writeAllV2(connection, body); err != nil {
		return wireResponseV2{}, &attemptErrorV2{requestStarted: true, cause: err}
	}
	response, err := readWireResponseV2(bufio.NewReaderSize(connection, 4096), client.config.maximumResponseHeaders)
	if err != nil {
		return wireResponseV2{}, &attemptErrorV2{requestStarted: true, cause: err}
	}
	return response, nil
}

func writeAllV2(writer io.Writer, raw []byte) error {
	for len(raw) != 0 {
		written, err := writer.Write(raw)
		if written > 0 {
			raw = raw[written:]
		}
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func readWireResponseV2(reader *bufio.Reader, maximumHeaders int) (wireResponseV2, error) {
	remaining := maximumHeaders
	statusLine, err := readLineV2(reader, &remaining)
	if err != nil {
		return wireResponseV2{}, err
	}
	status, err := parseStatusLineV2(statusLine)
	if err != nil {
		return wireResponseV2{}, err
	}
	headers := make(map[string]string)
	for count := 0; ; {
		line, lineErr := readLineV2(reader, &remaining)
		if lineErr != nil {
			return wireResponseV2{}, lineErr
		}
		if line == "" {
			break
		}
		if count >= MaximumHeadersV2 {
			return wireResponseV2{}, errWireProtocolV2
		}
		count++
		name, value, parseErr := parseHeaderLineV2(line)
		if parseErr != nil {
			return wireResponseV2{}, parseErr
		}
		if _, duplicate := headers[name]; duplicate || !allowedResponseHeaderV2(name) {
			return wireResponseV2{}, errWireProtocolV2
		}
		headers[name] = value
	}
	contentLength, err := validateResponseHeadersV2(status, headers)
	if err != nil {
		return wireResponseV2{}, err
	}
	body := make([]byte, contentLength)
	if contentLength != 0 {
		if _, err = io.ReadFull(reader, body); err != nil {
			return wireResponseV2{}, fmt.Errorf("%w: %v", errWireTruncatedV2, err)
		}
	}
	extra, err := reader.ReadByte()
	if err == nil {
		_ = extra
		return wireResponseV2{}, errWireProtocolV2
	}
	if !errors.Is(err, io.EOF) {
		return wireResponseV2{}, fmt.Errorf("%w: %v", errWireTruncatedV2, err)
	}
	return wireResponseV2{status: status, headers: headers, body: body}, nil
}

func readLineV2(reader *bufio.Reader, remaining *int) (string, error) {
	if remaining == nil || *remaining <= 0 {
		return "", errWireProtocolV2
	}
	line := make([]byte, 0, 128)
	for {
		if *remaining <= 0 {
			return "", errWireProtocolV2
		}
		value, err := reader.ReadByte()
		if err != nil {
			return "", fmt.Errorf("%w: %v", errWireTruncatedV2, err)
		}
		(*remaining)--
		line = append(line, value)
		if value == '\n' {
			break
		}
	}
	if len(line) < 2 || line[len(line)-2] != '\r' || bytes.IndexByte(line[:len(line)-2], '\r') >= 0 ||
		bytes.IndexByte(line[:len(line)-2], '\n') >= 0 {
		return "", errWireProtocolV2
	}
	return string(line[:len(line)-2]), nil
}

func parseStatusLineV2(line string) (int, error) {
	const prefix = "HTTP/1.1 "
	if !strings.HasPrefix(line, prefix) || len(line) < len(prefix)+3 {
		return 0, errWireProtocolV2
	}
	codeRaw := line[len(prefix) : len(prefix)+3]
	for _, character := range codeRaw {
		if character < '0' || character > '9' {
			return 0, errWireProtocolV2
		}
	}
	if len(line) > len(prefix)+3 && line[len(prefix)+3] != ' ' {
		return 0, errWireProtocolV2
	}
	for _, character := range line[len(prefix)+3:] {
		if character < 0x20 || character > 0x7e {
			return 0, errWireProtocolV2
		}
	}
	status, err := strconv.Atoi(codeRaw)
	if err != nil || status < 200 || status > 599 {
		return 0, errWireProtocolV2
	}
	return status, nil
}

func parseHeaderLineV2(line string) (string, string, error) {
	if line == "" || line[0] == ' ' || line[0] == '\t' {
		return "", "", errWireProtocolV2
	}
	colon := strings.IndexByte(line, ':')
	if colon <= 0 || colon+2 > len(line) || line[colon+1] != ' ' {
		return "", "", errWireProtocolV2
	}
	name := line[:colon]
	value := line[colon+2:]
	if !validHeaderNameV2(name) || value == "" || strings.TrimSpace(value) != value {
		return "", "", errWireProtocolV2
	}
	for _, character := range value {
		if character < 0x20 || character > 0x7e {
			return "", "", errWireProtocolV2
		}
	}
	return strings.ToLower(name), value, nil
}

func validHeaderNameV2(name string) bool {
	if name == "" {
		return false
	}
	for _, character := range name {
		if !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' ||
			character >= '0' && character <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", character)) {
			return false
		}
	}
	return true
}

func allowedResponseHeaderV2(name string) bool {
	switch name {
	case "cache-control", "connection", "content-length", "content-type", "date", "x-content-type-options":
		return true
	default:
		return false
	}
}

func validateResponseHeadersV2(status int, headers map[string]string) (int, error) {
	if headers["cache-control"] != "no-store" || headers["connection"] != "close" ||
		headers["x-content-type-options"] != "nosniff" {
		return 0, errWireProtocolV2
	}
	lengthRaw, present := headers["content-length"]
	if !present || !canonicalDecimalV2(lengthRaw) {
		return 0, errWireProtocolV2
	}
	length, err := strconv.ParseUint(lengthRaw, 10, 32)
	if err != nil || length > MaximumDocumentV2 {
		return 0, errWireProtocolV2
	}
	if status == 200 {
		if length == 0 || headers["content-type"] != "application/json" {
			return 0, errWireProtocolV2
		}
	} else if length != 0 {
		return 0, errWireProtocolV2
	} else if _, exists := headers["content-type"]; exists {
		return 0, errWireProtocolV2
	}
	return int(length), nil
}

func canonicalDecimalV2(value string) bool {
	if value == "0" {
		return true
	}
	if value == "" || value[0] == '0' {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}
