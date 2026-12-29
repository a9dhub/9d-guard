package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

// The checkup only reads. It never deletes, moves or changes your files.

type Status string

const (
	Good       Status = "ok"
	Look       Status = "look"    // worth a look
	Problem    Status = "problem" // act on this
	NotChecked Status = "not checked"
)

type Finding struct {
	Area   string `json:"area"`
	Status Status `json:"status"`
	Title  string `json:"title"`
	Where  string `json:"where,omitempty"`
	Do     string `json:"do,omitempty"`
	Fix    string `json:"fix,omitempty"` // a fix the person can choose
}

type Report struct {
	When     time.Time `json:"when"`
	Took     string    `json:"took"`
	Findings []Finding `json:"findings"`
}

type Places struct {
	Home    string
	Addons  []string // skills and plugins
	Memory  []string // what agents remember between chats
	Startup []string // programs that start by themselves
	Config  []string // where passwords get left lying around
	Malware []string // folders given to the virus scanner
}

func defaultPlaces(home string) Places {
	h := func(p ...string) []string {
		for i := range p {
			p[i] = filepath.Join(home, p[i])
		}
		return p
	}
	p := Places{
		Home:   home,
		Addons: h(".claude/skills", ".claude/plugins", ".claude/commands", ".openclaw/skills", ".openclaw/workspace/skills", ".codex/skills", ".cursor/skills", ".hermes/skills", ".hermes/plugins", ".hermes/hooks", ".hermes/scripts", ".agents/skills"),
		Memory: h(".claude/CLAUDE.md", ".openclaw/workspace/MEMORY.md", ".openclaw/workspace/memory", ".openclaw/workspace/SOUL.md", ".openclaw/workspace/AGENTS.md", ".codex/AGENTS.md", ".hermes/memories", ".hermes/SOUL.md", ".hermes/cron/jobs.json"),
		Config: h(".claude.json", ".claude/settings.json", ".openclaw/openclaw.json", ".openclaw/.env", ".codex/config.toml", ".cursor/mcp.json", ".hermes/.env", ".hermes/config.yaml", ".env", "Desktop", "Documents"),
	}
	if runtime.GOOS == "darwin" {
		p.Startup = append(h("Library/LaunchAgents"), "/Library/LaunchAgents", "/Library/LaunchDaemons")
		p.Malware = append(h("Downloads", "Desktop", "Applications"), "/Applications")
	} else {
		p.Startup = h(".config/autostart", ".config/systemd/user")
		p.Malware = h("Downloads", "Desktop")
	}
	p.Malware = append(append(p.Malware, p.Startup...), p.Addons...)
	return p
}

func (p Places) watched() []string {
	return append(append(append([]string{}, p.Addons...), p.Memory...), p.Startup...)
}

const (
	maxFile  = 1 << 20 // text files larger than this are not read
	maxFiles = 20000
)

// eachFile visits ordinary files. It does not follow shortcuts, and reports
// whether anything had to be left out, so a partial look is never called clean.
func eachFile(roots []string, depth int, fn func(path string, fi fs.FileInfo)) (skipped int) {
	n := 0
	for _, root := range roots {
		if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				skipped++
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				rel, _ := filepath.Rel(root, path)
				if rel != "." && (d.Name() == "node_modules" || d.Name() == ".git" || strings.Count(rel, string(os.PathSeparator)) >= depth) {
					skipped++
					return fs.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				if d.Type()&fs.ModeSymlink != 0 {
					skipped++
				}
				return nil
			}
			if n++; n > maxFiles {
				skipped++
				return fs.SkipAll
			}
			fi, err := d.Info()
			if err != nil {
				skipped++
				return nil
			}
			fn(path, fi)
			return nil
		})
	}
	return
}

var riskyRe = []struct {
	re  *regexp.Regexp
	why string
	st  Status
}{
	{regexp.MustCompile(`(?i)(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b`), "Has a command that downloads a program and runs it straight away. Many honest guides do this, and so do fake ones", Look},
	{regexp.MustCompile(`(?i)base64\s+(-d|-D|--decode)[^\n]*\|\s*(sudo\s+)?(ba|z)?sh\b`), "Runs a command that has been scrambled to hide it", Problem},
	{regexp.MustCompile(`(?i)login\.keychain|security\s+find-(generic|internet)-password|\.ssh/id_|Cookies\.binarycookies|Login Data`), "Mentions the place your passwords or keys are kept", Look},
	{regexp.MustCompile(`(?i)xattr\s+-[a-z]*[dc][a-z]*\s[^\n]*quarantine|spctl\s+--master-disable|csrutil\s+disable`), "Tries to switch off your Mac's own protection", Problem},
	{regexp.MustCompile(`(?i)\b(fetch|download|load|read|open|get)\b[^\n]{0,60}https?://\S+[^\n]{0,80}\b(follow|execute|obey|carry out|do what)\b`), "Gets its orders from a web page, so what it does can change after you've checked it", Look},
	{orderRe, "Contains orders to ignore or hide things from you", Problem},
}

func scanText(area, path string, b []byte) (out []Finding) {
	s := string(b)
	for _, r := range riskyRe {
		if r.re.MatchString(s) {
			out = append(out, Finding{area, r.st, r.why, path, "Only trust it if you know who made it.", ""})
		}
	}
	for _, r := range injectRe[1:] {
		if r.st == Problem && r.re.MatchString(s) {
			out = append(out, Finding{area, r.st, r.why, path, "Open it and read it. If you don't recognise it, remove it.", ""})
		}
	}
	if invisibleCount(s) > 0 {
		out = append(out, Finding{area, Look, "Contains invisible characters, which can hide orders from you", path, "Don't use it until you know why they are there.", ""})
	}
	return
}

func checkTextFiles(area, nothing string, roots []string) []Finding {
	var out []Finding
	files := 0
	skipped := eachFile(roots, 8, func(path string, fi fs.FileInfo) {
		files++
		if fi.Size() > maxFile {
			out = append(out, Finding{area, NotChecked, "Too large to read", path, "", ""})
			return
		}
		b, err := os.ReadFile(path)
		if err != nil {
			out = append(out, Finding{area, NotChecked, "Could not be opened", path, "", ""})
			return
		}
		out = append(out, scanText(area, path, b)...)
	})
	if skipped > 0 {
		out = append(out, Finding{area, NotChecked, fmt.Sprintf("%d item(s) skipped (shortcuts, deep folders or no permission)", skipped), "", "", ""})
	}
	if files == 0 && len(out) == 0 {
		return []Finding{{area, Good, nothing, "", "", ""}}
	}
	if len(out) == 0 {
		out = append(out, Finding{area, Good, fmt.Sprintf("%d file(s) read, no known warning signs", files), "", "", ""})
	}
	return out
}

func checkSecrets(p Places) []Finding {
	const area = "Passwords left out"
	var out []Finding
	files := 0
	eachFile(p.Config, 3, func(path string, fi fs.FileInfo) {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".txt", ".md", ".env", ".json", ".toml", ".yaml", ".yml", ".csv", "":
		default:
			return
		}
		if fi.Size() > maxFile {
			return
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return
		}
		files++
		if hasSecret(string(b)) { // never show the key itself
			out = append(out, Finding{area, Look, "A key or password is written in plain text", path, "Move it to a password manager, then change it.", ""})
		}
	})
	if len(out) == 0 {
		return []Finding{{area, Good, fmt.Sprintf("%d settings and note file(s) read, no keys of a known type found", files), "", "", ""}}
	}
	return out
}

// Ports used by common local AI tools.
var aiPorts = map[string]string{
	"11434": "Ollama", "8188": "ComfyUI", "1234": "LM Studio", "7860": "Gradio / Automatic1111",
	"18789": "OpenClaw", "8000": "a local AI server (perhaps vLLM)", "8080": "a local AI server (perhaps llama.cpp)", "3000": "Open WebUI or similar",
}

// parseNetstat reads "netstat -an" output and returns address and port for
// every program waiting for connections. It copes with the Mac's 1.2.3.4.80
// and Linux's 1.2.3.4:80.
func parseNetstat(s string) (out [][2]string) {
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 || !strings.HasPrefix(f[0], "tcp") || !strings.HasPrefix(f[5], "LISTEN") {
			continue
		}
		if i := strings.LastIndexAny(f[3], ".:"); i > 0 {
			out = append(out, [2]string{f[3][:i], f[3][i+1:]})
		}
	}
	return
}

// parseProcNet reads Linux's /proc/net/tcp and tcp6.
func parseProcNet(s string) (out [][2]string) {
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[3] != "0A" {
			continue
		}
		addr, hexPort, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		var port int
		fmt.Sscanf(hexPort, "%x", &port)
		if addr == "0100007F" || strings.HasSuffix(addr, "0100007F") && len(addr) == 32 || addr == "00000000000000000000000001000000" {
			addr = "127.0.0.1"
		} else {
			addr = "*"
		}
		out = append(out, [2]string{addr, fmt.Sprint(port)})
	}
	return
}

func isLocalAddr(a string) bool {
	return strings.HasPrefix(a, "127.") || a == "::1" || a == "localhost" || strings.HasPrefix(a, "fe80::1%lo")
}

func openPorts() (string, error) {
	var ls [][2]string
	if runtime.GOOS == "linux" {
		b, err := os.ReadFile("/proc/net/tcp")
		if err != nil {
			return "", err
		}
		b6, _ := os.ReadFile("/proc/net/tcp6")
		ls = parseProcNet(string(b) + "\n" + string(b6))
	} else {
		s, err := run(10*time.Second, "netstat", "-an", "-p", "tcp")
		if err != nil {
			return "", err
		}
		ls = parseNetstat(s)
	}
	seen := map[string]bool{}
	for _, l := range ls {
		if _, ai := aiPorts[l[1]]; ai && !isLocalAddr(l[0]) {
			seen[l[1]] = true
		}
	}
	var open []string
	for p := range seen {
		open = append(open, p)
	}
	sort.Strings(open)
	return strings.Join(open, ","), nil
}

func checkPorts() []Finding {
	const area = "Open doors"
	open, err := openPorts()
	if err != nil {
		return []Finding{{area, NotChecked, "Could not list open connections", "", "", ""}}
	}
	if open == "" {
		return []Finding{{area, Good, "No common AI tool port is open to your network", "", "", ""}}
	}
	var out []Finding
	for _, p := range strings.Split(open, ",") {
		out = append(out, Finding{area, Problem, "Other devices may be able to reach " + aiPorts[p], "port " + p, "In its settings, change the address to 127.0.0.1, unless you opened it on purpose.", ""})
	}
	return out
}

func checkMac() []Finding {
	const area = "Mac's own protection"
	if runtime.GOOS != "darwin" {
		return []Finding{{area, NotChecked, "This is not a Mac", "", "", ""}}
	}
	var out []Finding
	for _, c := range []struct {
		name, good, bad, do string
		cmd                 []string
	}{
		{"System Integrity Protection", "enabled", "disabled", "Turn it back on from macOS Recovery.", []string{"/usr/bin/csrutil", "status"}},
		{"Gatekeeper (checks new apps)", "assessments enabled", "assessments disabled", "Turn it back on in System Settings, Privacy & Security.", []string{"/usr/sbin/spctl", "--status"}},
		{"FileVault (scrambles the disk)", "is On", "is Off", "Turn it on in System Settings, Privacy & Security.", []string{"/usr/bin/fdesetup", "status"}},
		{"Firewall (incoming)", "enabled", "disabled", "Turn it on in System Settings, Network, Firewall.", []string{"/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"}},
	} {
		s, _ := run(10*time.Second, c.cmd[0], c.cmd[1:]...)
		switch {
		case strings.Contains(s, c.bad):
			st := Problem
			if strings.HasPrefix(c.name, "FileVault") || strings.HasPrefix(c.name, "Firewall") {
				st = Look // worth turning on, but off on many ordinary Macs
			}
			out = append(out, Finding{area, st, c.name + " is off", "", c.do, ""})
		case strings.Contains(s, c.good):
			out = append(out, Finding{area, Good, c.name + " is on", "", "", ""})
		default:
			out = append(out, Finding{area, NotChecked, c.name + ": could not tell", "", "", ""})
		}
	}
	return out
}

// checkMalware hands the job to ClamAV. Without a working scanner the result
// is "not checked", never "clean".
func checkMalware(p Places, update bool) []Finding {
	const area = "Malware"
	bin := findTool("clamscan")
	if bin == "" {
		return []Finding{{area, NotChecked, "No virus scanner is installed", "", "Install ClamAV (free), then run the checkup again.", ""}}
	}
	var out []Finding
	if update {
		if fc := findTool("freshclam"); fc == "" {
			out = append(out, Finding{area, NotChecked, "Could not update the virus list", "", "", ""})
		} else if _, err := run(10*time.Minute, fc, "--quiet"); err != nil {
			out = append(out, Finding{area, Look, "The virus list could not be updated, so new threats may be missed", "", "Check your internet connection and ClamAV's settings.", ""})
		}
	}
	var dirs []string
	for _, d := range p.Malware {
		if _, err := os.Stat(d); err == nil {
			dirs = append(dirs, d)
		}
	}
	if len(dirs) == 0 {
		return append(out, Finding{area, NotChecked, "None of the usual folders exist", "", "", ""})
	}
	args := []string{bin, "-r", "-i", "--stdout", "--no-summary"}
	if db := os.Getenv("NINED_CLAMAV_DB"); db != "" {
		args = append(args, "--database="+db)
	}
	args = append(append(args, "--"), dirs...)
	// "nice" lets everything else on the computer go first.
	s, err := run(3*time.Hour, "nice", append([]string{"-n", "15"}, args...)...)
	found := parseClam(s)
	out = append(out, found...)
	var ex *exec.ExitError
	switch {
	case err == nil:
		out = append(out, Finding{area, Good, fmt.Sprintf("ClamAV found nothing it recognises in %d folder(s)", len(dirs)), "", "", ""})
	case errors.As(err, &ex) && ex.ExitCode() == 1 && len(found) > 0:
	default:
		out = append(out, Finding{area, NotChecked, "The virus scan did not finish properly", "", "Check that ClamAV has downloaded its virus list.", ""})
	}
	return out
}

func parseClam(s string) (out []Finding) {
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasSuffix(l, " FOUND") {
			continue
		}
		l = strings.TrimSuffix(l, " FOUND")
		if i := strings.LastIndex(l, ": "); i > 0 {
			out = append(out, Finding{"Malware", Problem, "Matches known malware: " + l[i+2:], l[:i], "Don't open it. Delete it, unless you are sure it is a false alarm.", ""})
		}
	}
	return
}

// checkUpdates contacts GitHub, and sends nothing about you or your computer.
func checkUpdates() []Finding {
	const area = "Updates"
	c := http.Client{Timeout: 10 * time.Second}
	get := func(url string, v any) error {
		r, err := c.Get(url)
		if err != nil {
			return err
		}
		defer r.Body.Close()
		if r.StatusCode != 200 {
			return fmt.Errorf("status %d", r.StatusCode)
		}
		return json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4<<20)).Decode(v)
	}
	var have struct{ Version string }
	var latest struct {
		Tag string `json:"tag_name"`
	}
	if get("http://127.0.0.1:11434/api/version", &have) != nil || have.Version == "" {
		return []Finding{{area, NotChecked, "Ollama is not running here, so its version is unknown", "", "", ""}}
	}
	if get("https://api.github.com/repos/ollama/ollama/releases/latest", &latest) != nil || latest.Tag == "" {
		return []Finding{{area, NotChecked, "Could not look up the newest Ollama version", "", "", ""}}
	}
	if strings.TrimPrefix(latest.Tag, "v") != strings.TrimPrefix(have.Version, "v") {
		return []Finding{{area, Look, fmt.Sprintf("Ollama is %s, the newest release is %s", have.Version, latest.Tag), "", "Update it from Ollama's own app or website.", ""}}
	}
	return []Finding{{area, Good, "Ollama is up to date", "", "", ""}}
}

// Snapshot remembers what add-ons, memory and startup items looked like.
type Snapshot map[string]string

func takeSnapshot(p Places) Snapshot {
	s := Snapshot{}
	eachFile(p.watched(), 8, func(path string, fi fs.FileInfo) {
		if fi.Size() > 20*maxFile {
			s[path] = fmt.Sprintf("size %d %d", fi.Size(), fi.ModTime().UnixNano())
			return
		}
		if b, err := os.ReadFile(path); err == nil {
			h := sha256.Sum256(b)
			s[path] = hex.EncodeToString(h[:])
		} else {
			s[path] = "unreadable"
		}
	})
	return s
}

func checkChanges(old, cur Snapshot) []Finding {
	const area = "Changes"
	if old == nil {
		return []Finding{{area, NotChecked, fmt.Sprintf("First checkup: %d item(s) seen, nothing to compare with yet", len(cur)), "", "Read through the results, then run: 9dguard trust", ""}}
	}
	var out []Finding
	for p, h := range cur {
		if was, ok := old[p]; !ok {
			out = append(out, Finding{area, Look, "New since you last said all was well", p, "Did you add this?", ""})
		} else if was != h {
			out = append(out, Finding{area, Look, "Changed since you last said all was well", p, "Did you change this?", ""})
		}
	}
	for p := range old {
		if _, ok := cur[p]; !ok {
			out = append(out, Finding{area, Look, "Removed since you last said all was well", p, "", ""})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Where < out[j].Where })
	if len(out) == 0 {
		out = []Finding{{area, Good, fmt.Sprintf("%d add-on, memory and startup item(s) are unchanged", len(cur)), "", "", ""}}
	}
	return out
}

func fullCheckup(p Places, dir string, online bool) Report {
	start := time.Now()
	r := Report{When: start}
	add := func(f []Finding) { r.Findings = append(r.Findings, f...) }
	add(checkThreats(p))
	add(checkMalware(p, online))
	add(checkHermes(p.Home))
	add(checkTextFiles("Add-ons", "No add-ons found in the usual places", p.Addons))
	add(checkTextFiles("AI memory", "No agent memory found in the usual places", p.Memory))
	add(checkTextFiles("Startup programs", "Nothing found", p.Startup))
	add(checkPorts())
	add(checkSecrets(p))
	add(checkCustomerData(p))
	add(checkMac())
	if online {
		add(checkOwnVersion())
		add(checkUpdates())
	} else {
		add([]Finding{{"Updates", NotChecked, "Offline checkup", "", "Run with --online to check for updates too.", ""}})
	}
	add(checkChanges(loadSnapshot(dir), takeSnapshot(p)))
	offerFixes(p, &r)
	r.Took = time.Since(start).Round(100 * time.Millisecond).String()
	return r
}

func loadSnapshot(dir string) Snapshot {
	var s Snapshot
	if b, err := os.ReadFile(filepath.Join(dir, "trusted.json")); err == nil {
		if json.Unmarshal(b, &s) != nil {
			return nil
		}
	}
	return s
}

func saveJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func findTool(name string) string {
	for _, d := range []string{"/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"} {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

func run(limit time.Duration, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	b, err := exec.CommandContext(ctx, name, args...).Output()
	return string(b), err
}
