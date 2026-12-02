package main

import "testing"

func TestBoundedPolicy(t *testing.T) {
	for _, v := range []int{-1, 0, 9, 7201} {
		if validTimeout(v) {
			t.Fatalf("timeout %d accepted", v)
		}
	}
	for _, v := range []int{10, 900, 7200} {
		if !validTimeout(v) {
			t.Fatalf("timeout %d rejected", v)
		}
	}
	if validLimit("stage-next", 0) || validLimit("stage-next", 25) || !validLimit("stage-next", 24) {
		t.Fatal("stage limit boundary")
	}
	if validLimit("build-next", -1) || validLimit("build-next", 1001) || !validLimit("build-next", 1000) {
		t.Fatal("build limit boundary")
	}
}
