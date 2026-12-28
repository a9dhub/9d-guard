package main

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"time"
)

// Background mode. Between checks this process sleeps. Each look only compares
// file sizes and dates and the list of open ports. The heavy full checkup runs
// as a separate process, so its memory is handed back as soon as it ends.

const fullEvery = 7 * 24 * time.Hour

func quickLook(p Places) (uint64, string) {
	h := fnv.New64a()
	eachFile(p.watched(), 8, func(path string, fi fs.FileInfo) {
		fmt.Fprintln(h, path, fi.Size(), fi.ModTime().UnixNano())
	})
	ports, err := openPorts()
	if err != nil {
		ports = "unknown"
	}
	return h.Sum64(), ports
}

func watch(p Places, dir string, every time.Duration, online bool) error {
	debug.SetGCPercent(20)
	self, err := os.Executable()
	if err != nil {
		return err
	}
	full := func() {
		args := []string{"checkup", "--save", "--quiet"}
		if online {
			args = append(args, "--online")
		}
		c := exec.Command(self, args...)
		c.Stderr = os.Stderr
		if err := c.Run(); err != nil {
			fmt.Fprintln(os.Stderr, "checkup failed:", err)
			notify("The full checkup did not finish.")
		}
		os.WriteFile(filepath.Join(dir, "last-full"), nil, 0o600)
		when := time.Now()
		if !malwareChecked(dir, when) {
			when = when.Add(24*time.Hour - fullEvery) // try again tomorrow
		}
		os.Chtimes(filepath.Join(dir, "last-full"), when, when)
	}
	due := func() bool {
		fi, err := os.Stat(filepath.Join(dir, "last-full"))
		return err != nil || time.Since(fi.ModTime()) > fullEvery
	}
	files, ports := quickLook(p)
	for {
		if due() {
			fmt.Println("Running the full checkup.")
			full()
		}
		maybeSweep(self, dir)
		debug.FreeOSMemory()
		time.Sleep(every)
		f, o := quickLook(p)
		if f != files {
			notify("An add-on, AI memory or startup program has changed. Run a checkup to see what.")
		}
		if o != ports && o != "" {
			notify("A local AI tool may now be open to your network. Run a checkup.")
		}
		files, ports = f, o
	}
}

// malwareChecked says whether the newest saved report is from this run and its
// virus scan really finished.
func malwareChecked(dir string, now time.Time) bool {
	var r Report
	b, err := os.ReadFile(filepath.Join(dir, "last-report.json"))
	if err != nil || json.Unmarshal(b, &r) != nil || now.Sub(r.When) > 24*time.Hour {
		return false
	}
	seen := false
	for _, f := range r.Findings {
		if f.Area == "Malware" {
			seen = true
			if f.Status == NotChecked {
				return false
			}
		}
	}
	return seen
}

// notify only ever shows fixed sentences written in this file, so nothing from
// a scanned file can end up inside the command.
func notify(msg string) {
	fmt.Println(time.Now().Format("15:04"), msg)
	if runtime.GOOS == "darwin" {
		exec.Command("/usr/bin/osascript", "-e", fmt.Sprintf("display notification %q with title %q", msg, "9D Guard")).Run()
	}
}
