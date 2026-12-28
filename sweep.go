package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Quick sweep: the common serious threats, then everything else that is fast.
// It leaves out the full virus list and the parts that need the internet.
func quickSweep(p Places, dir string) Report {
	start := time.Now()
	r := Report{When: start}
	jobs := []func() []Finding{
		func() []Finding { return checkThreats(p) },
		func() []Finding { return checkHermes(p.Home) },
		func() []Finding { return checkTextFiles("Add-ons", "No add-ons found in the usual places", p.Addons) },
		func() []Finding {
			return checkTextFiles("AI memory", "No agent memory found in the usual places", p.Memory)
		},
		checkPorts,
		func() []Finding { return checkSecrets(p) },
		func() []Finding { return checkCustomerData(p) },
		func() []Finding { return checkChanges(loadSnapshot(dir), takeSnapshot(p)) },
	}
	if runtime.GOOS == "darwin" {
		jobs = append(jobs, checkMac)
	}
	got := make([][]Finding, len(jobs))
	var wg sync.WaitGroup
	for i, j := range jobs {
		wg.Add(1)
		go func() { defer wg.Done(); got[i] = j() }()
	}
	wg.Wait()
	for _, f := range got {
		r.Findings = append(r.Findings, f...)
	}
	offerFixes(p, &r)
	r.Took = time.Since(start).Round(time.Millisecond).String()
	return r
}

const (
	sweepEvery = 30 * time.Minute // when the computer is quiet
	sweepLate  = 4 * time.Hour    // even if it never gets quiet
	quietFree  = 40               // percent of memory free
)

func sweepDue(since time.Duration, freePercent int) bool {
	return since >= sweepLate || since >= sweepEvery && freePercent >= quietFree
}

var pressureRe = regexp.MustCompile(`free percentage:\s*(\d+)%`)

// freeMemory gives the percentage of memory free, or -1 if it can't tell.
func freeMemory() int {
	if runtime.GOOS == "darwin" {
		s, _ := run(5*time.Second, "/usr/bin/memory_pressure", "-Q")
		if m := pressureRe.FindStringSubmatch(s); m != nil {
			n, _ := strconv.Atoi(m[1])
			return n
		}
		return -1
	}
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return -1
	}
	v := map[string]int{}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 1 {
			v[f[0]], _ = strconv.Atoi(f[1])
		}
	}
	if v["MemTotal:"] == 0 {
		return -1
	}
	return v["MemAvailable:"] * 100 / v["MemTotal:"]
}

type Settings struct {
	AutoSweepOff bool `json:"autoSweepOff"`
}

func loadSettings(dir string) (s Settings) {
	if b, err := os.ReadFile(filepath.Join(dir, "settings.json")); err == nil {
		json.Unmarshal(b, &s)
	}
	return
}

func loadReport(path string) (r Report, ok bool) {
	b, err := os.ReadFile(path)
	return r, err == nil && json.Unmarshal(b, &r) == nil
}

func worries(r Report) string {
	var s []string
	for _, f := range r.Findings {
		if f.Status == Problem || f.Status == Look {
			s = append(s, f.Area+f.Title+f.Where)
		}
	}
	sort.Strings(s)
	return strings.Join(s, "\n")
}

// maybeSweep runs an automatic sweep in its own process, and only speaks up
// when something is different from last time.
func maybeSweep(self, dir string) {
	if loadSettings(dir).AutoSweepOff {
		return
	}
	file := filepath.Join(dir, "last-sweep.json")
	old, had := loadReport(file)
	since := sweepLate
	if had && !old.When.After(time.Now()) {
		since = time.Since(old.When)
	}
	if since < sweepEvery || !sweepDue(since, freeMemory()) {
		return
	}
	if exec.Command(self, "sweep", "--save", "--quiet").Run() != nil {
		return
	}
	if now, ok := loadReport(file); ok && worries(now) != worries(old) && worries(now) != "" {
		notify("The quick sweep found something new to look at.")
	}
}
