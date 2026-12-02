package main

import (
	"encoding/binary"
	"testing"
)

func TestCommitTrackerSuppressesExecutionNotPreparation(t *testing.T) {
	tracker := newCommitTracker()
	parseBody := append(append([]byte("statement-commit"), 0), append([]byte(" COMMIT; "), 0)...)
	parseBody = append(parseBody, 0, 0)
	if trigger, _, err := tracker.observe('P', parseBody); err != nil || trigger {
		t.Fatalf("Parse must only remember COMMIT: trigger=%v err=%v", trigger, err)
	}
	bindBody := append(append([]byte("portal-commit"), 0), append([]byte("statement-commit"), 0)...)
	bindBody = append(bindBody, 0, 0, 0, 0, 0, 0)
	if trigger, _, err := tracker.observe('B', bindBody); err != nil || trigger {
		t.Fatalf("Bind must only associate COMMIT: trigger=%v err=%v", trigger, err)
	}
	executeBody := append([]byte("portal-commit"), 0)
	rowLimit := make([]byte, 4)
	binary.BigEndian.PutUint32(rowLimit, 0)
	executeBody = append(executeBody, rowLimit...)
	trigger, protocol, err := tracker.observe('E', executeBody)
	if err != nil || !trigger || protocol != "extended" {
		t.Fatalf("Execute must trigger suppression: trigger=%v protocol=%q err=%v", trigger, protocol, err)
	}
}

func TestCommitTrackerRecognizesOnlyExactSimpleCommit(t *testing.T) {
	tests := []struct {
		query   string
		trigger bool
	}{
		{query: "commit", trigger: true},
		{query: " COMMIT; ", trigger: true},
		{query: "commit and chain", trigger: false},
		{query: "select 'commit'", trigger: false},
	}
	for _, test := range tests {
		tracker := newCommitTracker()
		body := append([]byte(test.query), 0)
		trigger, protocol, err := tracker.observe('Q', body)
		if err != nil || trigger != test.trigger {
			t.Fatalf("query %q: trigger=%v err=%v", test.query, trigger, err)
		}
		if trigger && protocol != "simple" {
			t.Fatalf("query %q: protocol=%q", test.query, protocol)
		}
	}
}
