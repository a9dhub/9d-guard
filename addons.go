package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Two jobs: diagnose the agents and skills already here, and look inside one
// before it is installed. Nothing being checked is ever run or unpacked to disk.

type Skill struct {
	Name     string   `json:"name"`
	Agent    string   `json:"agent"`
	Where    string   `json:"where"`
	Status   Status   `json:"status"`
	Files    int      `json:"files"`
	Can      []string `json:"can"` // what it seems able to do
	Concerns []string `json:"concerns"`
	packages []pkg
}

type Agent struct {
	Name   string `json:"name"`
	Skills int    `json:"skills"`
	Online int    `json:"online"` // connections open now, or -1 if unknown
}

type Inventory struct {
	Agents []Agent `json:"agents"`
	Skills []Skill `json:"skills"`
}

var canRe = []struct {
	re  *regexp.Regexp
	why string
}{
	{regexp.MustCompile(`(?i)\b(curl|wget|requests\.(get|post|put)|urllib|httpx|fetch\(|axios|http\.client)`), "goes online"},
	{regexp.MustCompile(`(?i)\b(subprocess|os\.system|child_process|execSync|eval\(|exec\()`), "runs commands"},
	{regexp.MustCompile(`(?i)\b(api[_ -]?key|access[_ -]?token|password|credentials?)\b`), "uses keys or passwords"},
	{regexp.MustCompile(`(?i)\b(rm -rf?|unlink|rmtree|delete[_ ]files?)\b`), "deletes files"},
	{regexp.MustCompile(`(?i)\b(smtp|send[_ -]?(e?mail|message)|himalaya)\b`), "sends messages"},
}

// tally gathers what is found across the files of one add-on.
type tally struct {
	files    int
	can      map[string]bool
	concerns []string
	status   Status
	packages []pkg
}

func newTally() *tally { return &tally{can: map[string]bool{}, status: Good} }

func (t *tally) add(name string, b []byte) {
	t.files++
	if isProgram(b) {
		t.can["contains a ready-made program (its code can't be read here)"] = true
		t.concern(Look, "Contains a ready-made program: "+name)
		return
	}
	if !utf8.Valid(b) {
		return
	}
	for _, f := range scanText("", name, b) {
		t.concern(f.Status, f.Title+": "+name)
	}
	for _, p := range packagesIn(string(b)) {
		if !slices.Contains(t.packages, p) {
			t.packages = append(t.packages, p)
		}
	}
	for _, c := range canRe {
		if c.re.Match(b) {
			t.can[c.why] = true
		}
	}
}

func (t *tally) concern(s Status, why string) {
	if s == Problem || t.status == Good {
		t.status = s
	}
	if len(t.concerns) < 20 {
		t.concerns = append(t.concerns, why)
	}
}

func (t *tally) abilities() []string {
	out := []string{}
	for c := range t.can {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func isProgram(b []byte) bool {
	for _, m := range []string{"\x7fELF", "MZ", "\xcf\xfa\xed\xfe", "\xce\xfa\xed\xfe", "\xca\xfe\xba\xbe"} {
		if bytes.HasPrefix(b, []byte(m)) && !utf8.Valid(b) {
			return true
		}
	}
	return false
}

func agentOf(home, p string) string {
	rel, _ := filepath.Rel(home, p)
	switch first, _, _ := strings.Cut(filepath.ToSlash(rel), "/"); first {
	case ".hermes":
		return "Hermes"
	case ".openclaw":
		return "OpenClaw"
	case ".claude":
		return "Claude Code"
	case ".codex":
		return "Codex"
	case ".cursor":
		return "Cursor"
	}
	return "Shared"
}

func holdsSkills(dir string, skills map[string]bool) bool {
	if fi, err := os.Stat(dir); err == nil && !fi.IsDir() {
		return len(skills) > 0
	}
	for s := range skills {
		if strings.HasPrefix(s, dir+string(os.PathSeparator)) {
			return true
		}
	}
	return false
}

func inventory(p Places) Inventory {
	inv := Inventory{Agents: []Agent{}, Skills: []Skill{}}
	found := map[string]int{}
	for dir, name := range map[string]string{".hermes": "Hermes", ".openclaw": "OpenClaw", ".claude": "Claude Code", ".codex": "Codex", ".cursor": "Cursor", ".ollama": "Ollama"} {
		if _, err := os.Stat(filepath.Join(p.Home, dir)); err == nil {
			found[name] = 0
		}
	}
	for _, root := range p.Addons {
		tallies := map[string]*tally{}
		// Every folder with a SKILL.md is one skill; anything else is grouped
		// by its top folder.
		skillDirs := map[string]bool{}
		eachFile([]string{root}, 8, func(f string, _ fs.FileInfo) {
			if strings.EqualFold(filepath.Base(f), "SKILL.md") {
				skillDirs[filepath.Dir(f)] = true
			}
		})
		eachFile([]string{root}, 8, func(f string, fi fs.FileInfo) {
			owner := ""
			for d := filepath.Dir(f); len(d) >= len(root); d = filepath.Dir(d) {
				if skillDirs[d] {
					owner = d
					break
				}
			}
			if owner == "" {
				rel, _ := filepath.Rel(root, f)
				top, _, _ := strings.Cut(rel, string(os.PathSeparator))
				if strings.HasPrefix(top, ".") {
					return
				}
				owner = filepath.Join(root, top)
			}
			t := tallies[owner]
			if t == nil {
				t = newTally()
				tallies[owner] = t
			}
			rel, _ := filepath.Rel(owner, f)
			if rel == "." {
				rel = filepath.Base(f)
			}
			b, err := os.ReadFile(f)
			if fi.Size() > 20*maxFile || err != nil {
				t.concern(Look, "Could not be read: "+rel)
				return
			}
			t.add(rel, b)
		})
		for dir, t := range tallies {
			// A shelf that only holds other skills isn't a skill itself.
			if !skillDirs[dir] && t.status == Good && holdsSkills(dir, skillDirs) {
				continue
			}
			a := agentOf(p.Home, dir)
			found[a]++
			inv.Skills = append(inv.Skills, Skill{filepath.Base(dir), a, dir, t.status, t.files, t.abilities(), t.concerns, t.packages})
		}
	}
	online := map[string]int{}
	links, err := traffic()
	for _, l := range links {
		if l.Way == "out" {
			online[l.AI]++
		}
	}
	for n, c := range found {
		if err != nil {
			online[n] = -1
		}
		inv.Agents = append(inv.Agents, Agent{n, c, online[n]})
	}
	sort.Slice(inv.Agents, func(i, j int) bool { return inv.Agents[i].Name < inv.Agents[j].Name })
	rank := map[Status]int{Problem: 0, Look: 1, Good: 2}
	sort.Slice(inv.Skills, func(i, j int) bool {
		a, b := inv.Skills[i], inv.Skills[j]
		if rank[a.Status] != rank[b.Status] {
			return rank[a.Status] < rank[b.Status]
		}
		return a.Where < b.Where
	})
	return inv
}

// lookUpPackages checks, online, what the installed skills would install.
func (inv *Inventory) lookUpPackages(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for i := range inv.Skills {
		s := &inv.Skills[i]
		t := tally{can: map[string]bool{}, status: s.Status, concerns: s.Concerns, packages: s.packages}
		t.checkPackages(ctx)
		s.Status, s.Concerns = t.status, t.concerns
	}
}

const (
	maxDownload = 60 << 20
	maxUnpacked = 300 << 20
)

type DownloadCheck struct {
	Name     string   `json:"name"`
	Status   Status   `json:"status"`
	Files    int      `json:"files"`
	Can      []string `json:"can"`
	Concerns []string `json:"concerns"`
	Malware  string   `json:"malware"`
	Power    string   `json:"power,omitempty"`
}

// checkDownload looks inside one downloaded file while it is still in memory.
func checkDownload(ctx context.Context, name string, b []byte) DownloadCheck {
	t := newTally()
	err := eachInside(name, b, t.add)
	if err != nil {
		t.concern(Look, "Not everything inside could be checked ("+err.Error()+")")
	}
	t.checkPackages(ctx)
	r := DownloadCheck{Name: name, Files: t.files, Can: t.abilities()}
	if t.can["goes online"] && t.can["uses keys or passwords"] {
		r.Power = "It can see keys or passwords and also go online. Only install it if you trust who made it."
	}
	r.Malware = scanBytes(b)
	if strings.HasPrefix(r.Malware, "Matches") {
		t.concern(Problem, r.Malware)
	}
	r.Status, r.Concerns = t.status, t.concerns
	if r.Concerns == nil {
		r.Concerns = []string{}
	}
	return r
}

func eachInside(name string, b []byte, fn func(string, []byte)) error {
	left := int64(maxUnpacked)
	take := func(r io.Reader) ([]byte, error) {
		x, err := io.ReadAll(io.LimitReader(r, left+1))
		if left -= int64(len(x)); left < 0 {
			return nil, errors.New("far too large once unpacked")
		}
		return x, err
	}
	switch {
	case bytes.HasPrefix(b, []byte("PK\x03\x04")):
		z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			return errors.New("damaged zip")
		}
		for i, f := range z.File {
			if i > maxFiles {
				return errors.New("too many files")
			}
			if !f.Mode().IsRegular() {
				continue
			}
			r, err := f.Open()
			if err != nil {
				return errors.New("a file is locked or damaged")
			}
			x, err := take(r)
			r.Close()
			if err != nil {
				return err
			}
			fn(path.Clean(f.Name), x)
		}
		return nil
	case bytes.HasPrefix(b, []byte("\x1f\x8b")):
		g, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return errors.New("damaged archive")
		}
		tr := tar.NewReader(g)
		for i := 0; ; i++ {
			h, err := tr.Next()
			if err == io.EOF {
				return nil
			}
			if err != nil || i > maxFiles {
				return errors.New("damaged, or not a kind that can be opened")
			}
			if h.Typeflag != tar.TypeReg {
				continue
			}
			x, err := take(tr)
			if err != nil {
				return err
			}
			fn(path.Clean(h.Name), x)
		}
	}
	fn(name, b)
	if !isProgram(b) && !utf8.Valid(b) {
		return errors.New("this kind of file can't be opened, only virus-scanned")
	}
	return nil
}

// scanBytes gives one file to ClamAV, from a private temporary folder.
func scanBytes(b []byte) string {
	const none = "The virus scan did not run"
	bin := findTool("clamscan")
	if bin == "" {
		return none + ": ClamAV is not installed"
	}
	dir, err := os.MkdirTemp("", "9d-guard-scan-")
	if err != nil {
		return none
	}
	defer os.RemoveAll(dir)
	f := filepath.Join(dir, "download")
	if os.WriteFile(f, b, 0o600) != nil {
		return none
	}
	args := []string{"--stdout", "--no-summary"}
	if db := os.Getenv("NINED_CLAMAV_DB"); db != "" {
		args = append(args, "--database="+db)
	}
	s, err := run(5*time.Minute, bin, append(args, f)...)
	if fs := parseClam(s); len(fs) > 0 {
		return fs[0].Title
	}
	if err != nil {
		return none + ": check that its virus list has been downloaded"
	}
	return "ClamAV found nothing it recognises"
}

var ghPart = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// downloadLink turns a GitHub page into the address of its files, and names the
// folder the person asked about, if any.
func downloadLink(raw string) (link, folder string, err error) {
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
		return "", "", errors.New("that is not a normal web address")
	}
	if h := strings.ToLower(u.Hostname()); h != "github.com" && h != "www.github.com" {
		return u.String(), "", nil
	}
	p := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(p) < 2 || !ghPart.MatchString(p[0]) || !ghPart.MatchString(p[1]) {
		return u.String(), "", nil
	}
	repo := p[0] + "/" + strings.TrimSuffix(p[1], ".git")
	switch {
	case len(p) == 2:
		return "https://codeload.github.com/" + repo + "/tar.gz/HEAD", "", nil
	case len(p) >= 4 && p[2] == "tree" && ghPart.MatchString(p[3]):
		return "https://codeload.github.com/" + repo + "/tar.gz/" + p[3], strings.Join(p[4:], "/"), nil
	case len(p) >= 5 && p[2] == "blob":
		return "https://raw.githubusercontent.com/" + repo + "/" + strings.Join(p[3:], "/"), "", nil
	}
	return u.String(), "", nil
}

func fetchDownload(ctx context.Context, raw string) (string, []byte, error) {
	link, folder, err := downloadLink(raw)
	if err != nil {
		return "", nil, err
	}
	b, err := safeGet(ctx, link, maxDownload, 3*time.Minute)
	if err != nil {
		return "", nil, err
	}
	if folder != "" {
		if b, err = onlyFolder(b, folder); err != nil {
			return "", nil, err
		}
	}
	return raw, b, nil
}

// onlyFolder keeps one folder of a GitHub download, as a new archive.
func onlyFolder(b []byte, folder string) ([]byte, error) {
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	n := 0
	err := eachInside("x", b, func(name string, x []byte) {
		_, rest, _ := strings.Cut(name, "/")
		if rel, ok := strings.CutPrefix(rest, folder+"/"); ok {
			if w, err := z.Create(rel); err == nil {
				w.Write(x)
				n++
			}
		}
	})
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, fmt.Errorf("the folder %q was not found there", folder)
	}
	if err := z.Close(); err != nil { // finishes the archive, so it comes first
		return nil, err
	}
	return out.Bytes(), nil
}
