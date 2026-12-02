package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/w2cpay/w2c-crypto-pay/internal/activationverifier"
	"os"
	"time"
)

func main() {
	var dsnFile, attestation, requestDigest, testDigest string
	flag.StringVar(&dsnFile, "dsn-file", activationverifier.DefaultDSNFile, "private DSN file path")
	flag.StringVar(&attestation, "attestation-id", "", "activation attestation UUID")
	flag.StringVar(&requestDigest, "request-sha256", "", "expected request fingerprint SHA-256")
	flag.StringVar(&testDigest, "test-report-sha256", "", "expected test report SHA-256")
	flag.Parse()
	input, err := activationverifier.ParseInput(attestation, requestDigest, testDigest)
	if err != nil {
		fail()
	}
	dsn, err := activationverifier.ReadPrivateDSN(dsnFile)
	if err != nil {
		fail()
	}
	defer func() {
		for i := range dsn {
			dsn[i] = 0
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := activationverifier.Verify(ctx, dsn, input)
	if err != nil {
		fail()
	}
	document, err := activationverifier.MarshalCanonical(result)
	if err != nil {
		fail()
	}
	if _, err = os.Stdout.Write(append(document, '\n')); err != nil {
		fail()
	}
}
func fail() { fmt.Fprintln(os.Stderr, "activation verification failed"); os.Exit(1) }
