package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Skills often install packages from npm or PyPI. A made-up or brand-new name
// is a common way to slip something bad in, so those are pointed out. Only the
// package's name is sent, to the public site it would come from.

type pkg struct{ site, name string }

var (
	npmRe  = regexp.MustCompile(`(?m)\b(?:npx|npm\s+(?:install|i|exec)|pnpm\s+(?:add|dlx)|bunx|yarn\s+add)\s+([^\n;&|` + "`" + `"')#<>]+)`)
	pipRe  = regexp.MustCompile(`(?m)\b(?:pip3?\s+install|uvx|uv\s+(?:pip\s+install|add|tool\s+install)|pipx\s+(?:install|run))\s+([^\n;&|` + "`" + `"')#<>]+)`)
	nameRe = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[a-zA-Z0-9][a-zA-Z0-9._-]*$`)
)

func packagesIn(s string) (out []pkg) {
	seen := map[pkg]bool{}
	pull := func(site string, re *regexp.Regexp) {
		for _, m := range re.FindAllStringSubmatch(s, -1) {
			skip := false
			for i, w := range strings.Fields(m[1]) {
				if skip {
					skip = false
					continue
				}
				if strings.HasPrefix(w, "-") {
					// These are followed by a value, not a package.
					skip = w == "-r" || w == "--requirement" || w == "--index-url" || w == "-i" && site == "PyPI" || w == "--prefix" || w == "--python" || w == "-p" && site == "PyPI"
					continue
				}
				w = strings.TrimRight(w, ".,:")
				if j := strings.LastIndex(w, "@"); j > 0 {
					w = w[:j]
				}
				if j := strings.IndexAny(w, "[=~!"); j > 0 {
					w = w[:j]
				}
				p := pkg{site, w}
				if nameRe.MatchString(w) && len(w) > 1 && len(w) < 100 && !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
				// npx and friends run one package; what follows is its input.
				first := strings.Fields(m[0])[0]
				if i >= 0 && (first == "npx" || first == "uvx" || first == "bunx" || strings.Contains(m[0], " run ") || strings.Contains(m[0], " dlx ") || strings.Contains(m[0], " exec ")) {
					break
				}
			}
		}
	}
	pull("npm", npmRe)
	pull("PyPI", pipRe)
	return
}

var errNoPackage = errors.New("not found")

// packageBorn gives the date a package first appeared.
var packageBorn = func(ctx context.Context, p pkg) (time.Time, error) {
	link := "https://registry.npmjs.org/" + strings.Replace(url.PathEscape(p.name), "%40", "@", 1)
	if p.site == "PyPI" {
		link = "https://pypi.org/pypi/" + url.PathEscape(p.name) + "/json"
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", link, nil)
	if err != nil {
		return time.Time{}, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return time.Time{}, errNoPackage
	}
	if resp.StatusCode != 200 {
		return time.Time{}, fmt.Errorf("error %d", resp.StatusCode)
	}
	var v struct {
		Time     map[string]string
		Releases map[string][]struct {
			At string `json:"upload_time_iso_8601"`
		}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 60<<20)).Decode(&v); err != nil {
		return time.Time{}, err
	}
	var dates []string
	if c := v.Time["created"]; c != "" {
		dates = append(dates, c)
	}
	for _, r := range v.Releases {
		for _, f := range r {
			dates = append(dates, f.At)
		}
	}
	if len(dates) == 0 {
		return time.Time{}, errors.New("no date")
	}
	sort.Strings(dates)
	return time.Parse(time.RFC3339, dates[0])
}

// checkPackages adds a concern for each package that is missing or very new.
func (t *tally) checkPackages(ctx context.Context) {
	if len(t.packages) > 25 {
		t.concern(Look, fmt.Sprintf("Installs %d packages; only the first 25 were looked up", len(t.packages)))
		t.packages = t.packages[:25]
	}
	type ans struct {
		born time.Time
		err  error
	}
	got := make([]ans, len(t.packages))
	done := make(chan int)
	gate := make(chan bool, 5)
	for i, p := range t.packages {
		go func() {
			gate <- true
			b, err := packageBorn(ctx, p)
			<-gate
			got[i] = ans{b, err}
			done <- i
		}()
	}
	for range t.packages {
		<-done
	}
	for i, p := range t.packages {
		switch a := got[i]; {
		case errors.Is(a.err, errNoPackage):
			t.concern(Problem, fmt.Sprintf("Installs %q, which does not exist on %s. A stranger could create it at any time", p.name, p.site))
		case a.err != nil:
			t.concern(Look, fmt.Sprintf("Installs %q from %s, which could not be looked up", p.name, p.site))
		case time.Since(a.born) < 60*24*time.Hour:
			t.concern(Look, fmt.Sprintf("Installs %q from %s, which is only %d days old", p.name, p.site, int(time.Since(a.born).Hours()/24)))
		}
	}
}
