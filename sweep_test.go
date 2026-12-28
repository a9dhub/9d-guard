package main

import (
	"io/fs"
	"testing"
	"time"
)

func TestSweepTiming(t *testing.T) {
	for _, c := range []struct {
		since time.Duration
		free  int
		want  bool
	}{{10 * time.Minute, 90, false}, {31 * time.Minute, 90, true}, {31 * time.Minute, 10, false}, {31 * time.Minute, -1, false}, {5 * time.Hour, 10, true}} {
		if sweepDue(c.since, c.free) != c.want {
			t.Error(c)
		}
	}
	if n := freeMemory(); n < 0 || n > 100 {
		t.Error("free memory", n)
	}
}

// Shows which part of a sweep takes the time: go test -v -run TestSweepParts
func TestSweepParts(t *testing.T) {
	p := defaultPlaces(t.TempDir())
	for name, f := range map[string]func(){
		"threats": func() { checkThreats(p) }, "ports": func() { checkPorts() }, "mac": func() { checkMac() },
		"startup files": func() { eachFile(p.Startup, 2, func(string, fs.FileInfo) {}) }, "agents and skills": func() { inventory(p) },
		"changes": func() { takeSnapshot(p) },
	} {
		start := time.Now()
		f()
		t.Log(name, time.Since(start).Round(time.Millisecond))
	}
}
