package main

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// The quick look for malware. It goes straight to the few places and habits
// behind the most common serious attacks, so it takes seconds. The full
// checkup compares files with the whole virus list.

const threatArea = "Common threats"

var threatRe = []struct {
	re  *regexp.Regexp
	why string
}{
	{regexp.MustCompile(`(?i)display dialog[^\n]{0,400}(password|passcode)[^\n]{0,400}hidden answer|dscl\s+\S+\s+-?authonly`), "Shows a fake box to steal your Mac password"},
	{regexp.MustCompile(`(?is)(login\.keychain|Login Data|Cookies\.binarycookies|\.ssh/id_|wallet\.dat|Local Extension Settings).{0,1000}(curl\b[^\n]{0,200}(-d\b|-F\b|-T\b|--data|--form|--upload)|requests\.post|/dev/tcp/|\bnc\s+\S+\s+\d+)`), "Collects saved passwords, keys or wallets and sends them out"},
	{regexp.MustCompile(`(?i)/dev/tcp/[\w.\-$]+/[\w$]+|\bnc(at)?\s+[^\n|;]*-[a-z]*e[a-z]*\s+(/bin/|/usr/bin/)?(ba|z)?sh\b`), "Gives someone else control of this computer"},
	{regexp.MustCompile(`(?i)stratum\+(tcp|ssl)://|\bxmrig\b`), "Uses this computer to mine crypto for someone"},
	{regexp.MustCompile(`(?i)base64\s+(-d|-D|--decode)[^\n]*\|\s*(sudo\s+)?(ba|z)?sh\b`), "Runs a command that has been scrambled to hide it"},
	{regexp.MustCompile(`X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR`), "Is the harmless file used to test virus scanners"},
}

var (
	getRunRe  = regexp.MustCompile(`(?i)(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b|\$\(\s*(curl|wget)\b`)
	oddPathRe = regexp.MustCompile(`(^|[\s>"'=])(/private)?(/tmp/|/var/tmp/|/Users/Shared/\.)[^\s<"']+`)
	logPathRe = regexp.MustCompile(`(?is)<key>Standard(Out|Error|In)Path</key>\s*<string>[^<]*</string>`) // only where it writes its notes
	doubleRe  = regexp.MustCompile(`(?i)\.(pdf|docx?|xlsx?|jpe?g|png|mp[34]|txt)\s*\.(app|command|sh|scpt|pkg|exe|scr|js|vbs|bat|desktop)$`)
)

const (
	recentDays  = 30
	threatTime  = 8 * time.Second // the whole look stops here and says so
	maxAppsSeen = 8
)

func threatsIn(b []byte) (out []string) {
	for _, t := range threatRe {
		if t.re.Match(b) {
			out = append(out, t.why)
		}
	}
	return
}

func checkThreats(p Places) []Finding {
	end := time.Now().Add(threatTime)
	late := func() bool { return time.Now().After(end) }
	var out []Finding
	bad := func(st Status, title, where, do string) {
		out = append(out, Finding{threatArea, st, title, where, do, ""})
	}
	left := 0
	read := func(path string, size int64) []byte {
		if size > 5*maxFile {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			left++
		}
		return b
	}

	// 1. Programs set to start by themselves.
	starts := 0
	left += eachFile(p.Startup, 2, func(path string, fi fs.FileInfo) {
		starts++
		b := read(path, fi.Size())
		for _, w := range threatsIn(b) {
			bad(Problem, "A program that starts by itself: "+strings.ToLower(w[:1])+w[1:], path, "Move it out of reach, then restart the computer.")
		}
		if getRunRe.Match(b) {
			bad(Problem, "A program that starts by itself downloads and runs something each time", path, "Move it out of reach unless you set it up.")
		} else if oddPathRe.Match(logPathRe.ReplaceAll(b, nil)) {
			bad(Problem, "A program that starts by itself is kept in a temporary or hidden place, as malware often is", path, "Move it out of reach unless you set it up.")
		}
	})

	// 2. Commands run each time Terminal opens, or on a timer.
	shell := func(where string, b []byte) {
		for _, w := range threatsIn(b) {
			bad(Problem, w, where, "Ask someone you trust to look at this file before you use Terminal.")
		}
		if getRunRe.Match(b) {
			bad(Look, "Downloads and runs something every time", where, "Remove that line unless you added it.")
		}
	}
	for _, f := range []string{".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bashrc", ".bash_profile", ".profile"} {
		path := filepath.Join(p.Home, f)
		if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() {
			shell(path, read(path, fi.Size()))
		}
	}
	if home, _ := os.UserHomeDir(); home == p.Home {
		if s, err := run(2*time.Second, "crontab", "-l"); err == nil {
			shell("Timed jobs (crontab)", []byte(s))
		}
	}

	// 3. New downloads: where fake installers and password stealers arrive.
	type app struct {
		path string
		when time.Time
	}
	var apps []app
	fresh := 0
	seen := func(dir string, deep bool) {
		list, err := os.ReadDir(dir)
		if err != nil {
			if !os.IsNotExist(err) {
				left++
			}
			return
		}
		for _, d := range list {
			fi, err := d.Info()
			path := filepath.Join(dir, d.Name())
			if err != nil || time.Since(fi.ModTime()) > recentDays*24*time.Hour {
				continue
			}
			if strings.HasSuffix(strings.ToLower(d.Name()), ".app") && d.IsDir() {
				apps = append(apps, app{path, fi.ModTime()})
			}
			if !deep || late() {
				if late() {
					left++
				}
				continue
			}
			fresh++
			if doubleRe.MatchString(d.Name()) {
				bad(Problem, "A program dressed up as a document or picture", path, "Don't open it. Move it out of reach.")
			}
			if fi.Mode().IsRegular() {
				for _, w := range threatsIn(read(path, fi.Size())) {
					bad(Problem, "A download: "+strings.ToLower(w[:1])+w[1:], path, "Don't open it. Move it out of reach.")
				}
			}
		}
	}
	// Start where trouble has turned up before, in case time runs out.
	before := loadMemory(filepath.Join(p.Home, ".9d-guard")).Places
	dirs := []string{"Downloads", "Desktop"}
	sort.SliceStable(dirs, func(i, j int) bool { return before[dirs[i]] > before[dirs[j]] })
	for _, d := range dirs {
		seen(filepath.Join(p.Home, d), true)
	}
	if runtime.GOOS == "darwin" {
		seen("/Applications", false)
		self, _ := os.Executable()
		sort.Slice(apps, func(i, j int) bool { return apps[i].when.After(apps[j].when) })
		if len(apps) > maxAppsSeen {
			left += len(apps) - maxAppsSeen
			apps = apps[:maxAppsSeen]
		}
		said := make([]maker, len(apps))
		var wg sync.WaitGroup
		for i, a := range apps {
			if strings.HasPrefix(self, a.path+"/") {
				continue
			}
			wg.Add(1)
			go func() { defer wg.Done(); said[i] = whoMade(a.path) }()
		}
		wg.Wait()
		for i, a := range apps {
			switch said[i] {
			case makerUnknown:
				bad(Look, "A new app that doesn't say who made it", a.path, "Only keep it if you know where it came from.")
			case makerNotRead:
				left++
			}
		}
	}

	// 4. What is running right now.
	if s, err := run(3*time.Second, "ps", "-axo", "comm="); err == nil {
		done := map[string]bool{}
		for _, l := range strings.Split(s, "\n") {
			l = strings.TrimSpace(l)
			if done[l] {
				continue
			}
			done[l] = true
			switch {
			case strings.Contains(strings.ToLower(filepath.Base(l)), "xmrig"):
				bad(Problem, "A crypto miner is running", l, "Restart the computer, then run the full checkup.")
			case oddPathRe.MatchString(l):
				bad(Look, "A program is running from a temporary or hidden place", l, "Run the full checkup if you don't recognise it.")
			}
		}
	} else {
		left++
	}

	if len(out) == 0 {
		out = append(out, Finding{threatArea, Good, fmt.Sprintf("No password stealers, fake installers, remote control or crypto miners spotted in %d startup item(s), %d recent download(s) and what's running now", starts, fresh), "", "", ""})
	}
	if left > 0 {
		out = append(out, Finding{threatArea, NotChecked, fmt.Sprintf("%d item(s) could not be looked at in a quick sweep", left), "", "The full checkup looks deeper.", ""})
	}
	return out
}

type maker int

const (
	makerKnown maker = iota
	makerUnknown
	makerNotRead
)

// whoMade reads only the app's label, which is quick. Apple's fuller check
// (spctl) reads the whole app and can take many seconds.
func whoMade(app string) maker {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	b, _ := exec.CommandContext(ctx, "/usr/bin/codesign", "-dv", app).CombinedOutput()
	switch s := string(b); {
	case strings.Contains(s, "not signed at all") || strings.Contains(s, "Signature=adhoc"):
		return makerUnknown
	case ctx.Err() != nil:
		return makerNotRead
	}
	return makerKnown
}

// canSetAside says whether a flagged file is one a person can safely move:
// their own downloads and startup items, never settings files.
func canSetAside(home, path string) bool {
	for _, d := range []string{"Downloads", "Desktop", "Library/LaunchAgents", ".config/autostart", ".config/systemd/user"} {
		if _, err := insideFolder(filepath.Join(home, d), path); err == nil {
			return true
		}
	}
	return false
}
