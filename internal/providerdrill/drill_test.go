package providerdrill

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"
)

func TestRunProducesVerifiableNonProductionReport(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	envelope, err := Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !envelope.Report.Passed || envelope.Report.Disclaimer != Disclaimer || len(envelope.Report.Scenarios) != 9 {
		t.Fatalf("report=%+v", envelope.Report)
	}
	for _, scenario := range envelope.Report.Scenarios {
		if !scenario.Passed {
			t.Fatalf("failed scenario %+v", scenario)
		}
		if scenario.Layer == "" {
			t.Fatalf("scenario has no evidence layer: %+v", scenario)
		}
	}
	payload, err := json.Marshal(envelope.Report)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(payload)
	if envelope.SHA256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("digest=%s", envelope.SHA256)
	}
}

func TestRunReportDigestIsDeterministic(t *testing.T) {
	first, err := Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	second, err := Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if first.SHA256 != second.SHA256 {
		t.Fatalf("digest drift %s != %s", first.SHA256, second.SHA256)
	}
}
