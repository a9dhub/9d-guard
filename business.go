package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Policy is one small file of rules a business can use on every computer. The
// same app works without one.
//
// It sets how 9D Guard behaves; it isn't a lock against the person using the
// computer, who could change the file.
type Policy struct {
	Business           string            `json:"business"`
	Contact            string            `json:"contact"` // who staff should ask
	AllowSites         []string          `json:"allowSites"`
	BlockSites         []string          `json:"blockSites"`
	OnlyListedSites    bool              `json:"onlyListedSites"`
	OnlyApprovedSkills bool              `json:"onlyApprovedSkills"`
	ApprovedSkills     map[string]string `json:"approvedSkills"` // fingerprint: name
}

func policyFile(dir string) string { return filepath.Join(dir, "business.json") }

func readPolicy(b []byte) (Policy, error) {
	p := Policy{}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return p, errors.New("this is not a 9D Guard business file")
	}
	for _, l := range []*[]string{&p.AllowSites, &p.BlockSites} {
		out := []string{}
		for _, s := range *l {
			s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
			if s == "" {
				continue
			}
			if !hostRe.MatchString(s) {
				return p, fmt.Errorf("%q is not a site name. Use the form example.com", s)
			}
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
		*l = out
	}
	if p.ApprovedSkills == nil {
		p.ApprovedSkills = map[string]string{}
	}
	return p, nil
}

func loadPolicy(dir string) (Policy, error) {
	b, err := os.ReadFile(policyFile(dir))
	if errors.Is(err, os.ErrNotExist) {
		return readPolicy([]byte("{}"))
	}
	if err != nil {
		return Policy{}, err
	}
	return readPolicy(b)
}

// fingerprint changes if any file in the skill is changed, added or removed.
func fingerprint(where string) string {
	h := sha256.New()
	skipped := eachFile([]string{where}, 8, func(path string, _ fs.FileInfo) {
		rel, _ := filepath.Rel(where, path)
		b, err := os.ReadFile(path)
		s := sha256.Sum256(b)
		fmt.Fprintf(h, "%q %x %v\n", rel, s, err != nil)
	})
	fmt.Fprintln(h, skipped)
	return hex.EncodeToString(h.Sum(nil))
}

func (p Policy) mark(inv *Inventory) {
	if !p.OnlyApprovedSkills {
		return
	}
	for i := range inv.Skills {
		s := &inv.Skills[i]
		if _, ok := p.ApprovedSkills[fingerprint(s.Where)]; !ok {
			if s.Status == Good {
				s.Status = Look
			}
			s.Concerns = append(s.Concerns, "Not on your business's approved list, or changed since it was approved")
		}
	}
}

var (
	cardRe = regexp.MustCompile(`\b[3-6]\d{3}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,7}\b|\b3[47]\d{2}[ -]?\d{6}[ -]?\d{5}\b`)
	ibanRe = regexp.MustCompile(`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b`)
	mailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+`)
)

func luhn(s string) bool {
	sum, n := 0, 0
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] < '0' || s[i] > '9' {
			continue
		}
		d := int(s[i] - '0')
		if n%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		n++
	}
	return n >= 13 && n <= 19 && sum%10 == 0
}

func ibanOK(s string) bool {
	s = strings.ReplaceAll(s, " ", "")
	if len(s) < 15 || len(s) > 34 {
		return false
	}
	var d strings.Builder
	for _, c := range s[4:] + s[:4] {
		if c >= 'A' {
			fmt.Fprint(&d, c-'A'+10)
		} else {
			d.WriteRune(c)
		}
	}
	n, ok := new(big.Int).SetString(d.String(), 10)
	return ok && new(big.Int).Mod(n, big.NewInt(97)).Int64() == 1
}

func hasPayment(s string) bool {
	return slices.ContainsFunc(cardRe.FindAllString(s, -1), luhn) || slices.ContainsFunc(ibanRe.FindAllString(s, -1), ibanOK)
}

// customerData says what kind of customer details a text holds, never the
// details themselves.
func customerData(s string) (out []string) {
	if hasPayment(s) {
		out = append(out, "payment card or bank account numbers")
	}
	seen := map[string]bool{}
	for _, m := range mailRe.FindAllString(s, -1) {
		seen[strings.ToLower(m)] = true
	}
	if len(seen) >= 20 {
		out = append(out, fmt.Sprintf("a list of %d email addresses", len(seen)))
	}
	return
}

func checkCustomerData(p Places) []Finding {
	const area = "Customer details"
	var out []Finding
	files := 0
	eachFile(append(append(append([]string{}, p.Memory...), p.Addons...), p.Config...), 3, func(path string, fi fs.FileInfo) {
		switch strings.ToLower(filepath.Ext(path)) {
		case ".txt", ".md", ".csv", ".json", ".tsv", ".yaml", ".yml":
		default:
			return
		}
		b, err := os.ReadFile(path)
		if fi.Size() > 5*maxFile || err != nil {
			return
		}
		files++
		if k := customerData(string(b)); len(k) > 0 {
			out = append(out, Finding{area, Look, "Contains " + strings.Join(k, " and "), path, "Keep it out of folders your AI can read.", ""})
		}
	})
	if len(out) == 0 {
		return []Finding{{area, Good, fmt.Sprintf("%d text file(s) read, no card numbers, bank accounts or customer lists found. Excel, Word and PDF files are not read yet", files), "", "", ""}}
	}
	return out
}

var reportPage = template.Must(template.New("r").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><title>AI safety report</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:900px;margin:40px auto;padding:0 20px;color:#16130c}table{width:100%;border-collapse:collapse;margin:8px 0 28px}td,th{text-align:left;vertical-align:top;border-top:1px solid #ccc;padding:7px 12px 7px 0;overflow-wrap:anywhere}h2{margin-top:32px}</style>
<h1>AI safety report{{with .P.Business}} for {{.}}{{end}}</h1><p>Made by 9D Guard on {{.Now}}, on the computer {{.Computer}}. It lists known warning signs. It is not proof that a computer is safe, or that any law has been followed.</p>
<h2>Rules in force</h2><table><tr><td>Only listed sites allowed<td>{{if .P.OnlyListedSites}}Yes{{else}}No, new sites are asked about{{end}}<tr><td>Only approved skills<td>{{if .P.OnlyApprovedSkills}}Yes{{else}}No{{end}}<tr><td>Always allowed<td>{{range .P.AllowSites}}{{.}} {{else}}None{{end}}<tr><td>Always blocked<td>{{range .P.BlockSites}}{{.}} {{else}}None{{end}}</table>
<h2>Checks</h2><p>{{if .R.Findings}}From {{.When}}{{else}}No checkup has been run yet.{{end}}</p><table>{{range .R.Findings}}<tr><td>{{.Status}}<td>{{.Area}}<td>{{.Title}}{{with .Where}}<br><small>{{.}}</small>{{end}}{{end}}</table>
<h2>Skills</h2><table>{{range .I.Skills}}<tr><td>{{.Status}}<td>{{.Name}} ({{.Agent}})<td>{{range .Concerns}}{{.}}<br>{{end}}{{else}}<tr><td>None found{{end}}</table>
<h2>Latest decisions</h2><table>{{range .Log}}<tr><td>{{.Time.Format "2 Jan 2006 15:04"}}<td>{{.Event}}<td>{{.Action.Kind}} {{.Action.To}}{{else}}<tr><td>None yet{{end}}</table></html>`))

func businessReport(p Places, dir string, pol Policy) (string, error) {
	r, _ := loadReport(filepath.Join(dir, "last-report.json"))
	if s, ok := loadReport(filepath.Join(dir, "last-sweep.json")); ok && s.When.After(r.When) {
		r = s
	}
	inv := inventory(p)
	pol.mark(&inv)
	var log []LogEntry
	if b, err := os.ReadFile(filepath.Join(dir, "diary.jsonl")); err == nil {
		lines := strings.Split(strings.TrimSpace(string(b)), "\n")
		for i := len(lines) - 1; i >= 0 && len(log) < 200; i-- {
			var e LogEntry
			if json.Unmarshal([]byte(lines[i]), &e) == nil {
				log = append(log, e)
			}
		}
	}
	host, _ := os.Hostname()
	var b bytes.Buffer
	err := reportPage.Execute(&b, map[string]any{"P": pol, "R": r, "When": r.When.Format("2 January 2006, 15:04"), "I": inv, "Log": log, "Now": time.Now().Format("2 January 2006, 15:04"), "Computer": host})
	return b.String(), err
}
