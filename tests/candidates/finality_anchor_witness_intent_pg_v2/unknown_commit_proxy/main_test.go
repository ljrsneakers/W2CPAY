package main

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestCommitTrackerV2SuppressesExecutionNotPreparation(t *testing.T) {
	tracker := newCommitTrackerV2()
	parseBody := append(append([]byte("statement-commit"), 0), append([]byte(" COMMIT; "), 0)...)
	parseBody = append(parseBody, 0, 0)
	if trigger, _, err := tracker.observeV2('P', parseBody); err != nil || trigger {
		t.Fatalf("Parse must only remember COMMIT: trigger=%v err=%v", trigger, err)
	}
	bindBody := append(append([]byte("portal-commit"), 0), append([]byte("statement-commit"), 0)...)
	bindBody = append(bindBody, 0, 0, 0, 0, 0, 0)
	if trigger, _, err := tracker.observeV2('B', bindBody); err != nil || trigger {
		t.Fatalf("Bind must only associate COMMIT: trigger=%v err=%v", trigger, err)
	}
	executeBody := append([]byte("portal-commit"), 0)
	rowLimit := make([]byte, 4)
	binary.BigEndian.PutUint32(rowLimit, 0)
	executeBody = append(executeBody, rowLimit...)
	trigger, protocol, err := tracker.observeV2('E', executeBody)
	if err != nil || !trigger || protocol != "extended" {
		t.Fatalf("Execute must trigger suppression: trigger=%v protocol=%q err=%v", trigger, protocol, err)
	}
}

func TestCommitTrackerV2RecognizesOnlyExactSimpleCommit(t *testing.T) {
	for _, test := range []struct {
		query   string
		trigger bool
	}{
		{query: "commit", trigger: true},
		{query: " COMMIT; ", trigger: true},
		{query: "commit and chain", trigger: false},
		{query: "select 'commit'", trigger: false},
	} {
		tracker := newCommitTrackerV2()
		trigger, protocol, err := tracker.observeV2('Q', append([]byte(test.query), 0))
		if err != nil || trigger != test.trigger {
			t.Fatalf("query %q: trigger=%v err=%v", test.query, trigger, err)
		}
		if trigger && protocol != "simple" {
			t.Fatalf("query %q: protocol=%q", test.query, protocol)
		}
	}
}

func TestTransactionEndTrackerV2RecognizesOnlyExactRollback(t *testing.T) {
	tracker := newTransactionEndTrackerV2("rollback")
	for _, test := range []struct {
		query   string
		trigger bool
	}{
		{query: "rollback", trigger: true},
		{query: " ROLLBACK; ", trigger: true},
		{query: "commit", trigger: false},
		{query: "rollback and chain", trigger: false},
	} {
		trigger, protocol, err := tracker.observeV2('Q', append([]byte(test.query), 0))
		if err != nil || trigger != test.trigger {
			t.Fatalf("query %q: trigger=%v err=%v", test.query, trigger, err)
		}
		if trigger && protocol != "simple" {
			t.Fatalf("query %q: protocol=%q", test.query, protocol)
		}
	}
	gate := newSuppressionGateForCommandV2("rollback", "rollback")
	if gate.command != "rollback" || gate.outcome != "rollback" {
		t.Fatalf("rollback gate=%+v", gate)
	}
}

func TestSuppressionGateV2IsOneShot(t *testing.T) {
	gate := newSuppressionGateV2("commit")
	if err := gate.triggerV2("simple"); err != nil {
		t.Fatal(err)
	}
	if err := gate.triggerV2("extended"); err == nil {
		t.Fatal("second COMMIT trigger unexpectedly accepted")
	}
	if protocol := <-gate.protocol; protocol != "simple" {
		t.Fatalf("protocol=%q", protocol)
	}
	if _, _, err := (&commitTrackerV2{}).observeV2('Q', []byte("missing terminator")); err == nil {
		t.Fatal("malformed query unexpectedly accepted")
	}
	if !errors.Is(writeFullV2(zeroWriterV2{}, []byte("x")), errors.ErrUnsupported) {
		t.Fatal("write error was not propagated")
	}
}

type zeroWriterV2 struct{}

func (zeroWriterV2) Write([]byte) (int, error) { return 0, errors.ErrUnsupported }
