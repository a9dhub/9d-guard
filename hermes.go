package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Checks made for Hermes Agent, based on its published documentation.

var (
	yoloRe  = regexp.MustCompile(`(?m)^\s*(export\s+)?HERMES_YOLO_MODE\s*=\s*["']?(1|true|yes|on)\b|^\s*alias\s+[^\n]*hermes[^\n]*--yolo`)
	blockRe = regexp.MustCompile(`(?m)^(\w[\w-]*):[ \t]*(.*)$`)
	modeRe  = regexp.MustCompile(`(?m)^\s+mode:\s*["']?(\w+)`)
	itemRe  = regexp.MustCompile(`(?m)^\s*-\s*\S`)
)

// yamlTop returns the text of one top-level section, without needing a full
// YAML reader for two settings.
func yamlTop(doc, key string) (string, bool) {
	m := blockRe.FindAllStringSubmatchIndex(doc, -1)
	for i, x := range m {
		if doc[x[2]:x[3]] == key {
			end := len(doc)
			if i+1 < len(m) {
				end = m[i+1][0]
			}
			return doc[x[4]:end], true
		}
	}
	return "", false
}

func checkHermes(home string) []Finding {
	const area = "Hermes"
	dir := filepath.Join(home, ".hermes")
	if _, err := os.Stat(dir); err != nil {
		return []Finding{{area, NotChecked, "Hermes was not found on this computer", "", "", ""}}
	}
	var out []Finding
	cfg := filepath.Join(dir, "config.yaml")
	b, err := os.ReadFile(cfg)
	if err != nil {
		out = append(out, Finding{area, NotChecked, "Its settings could not be read", cfg, "", ""})
	}
	yolo := false
	if s, ok := yamlTop(string(b), "approvals"); ok {
		if m := modeRe.FindStringSubmatch(s); m != nil {
			// YAML reads a bare "off" as false.
			yolo = strings.EqualFold(m[1], "off") || strings.EqualFold(m[1], "false")
		}
	}
	where := cfg
	for _, f := range []string{".hermes/.env", ".zshrc", ".zprofile", ".bashrc", ".bash_profile"} {
		if e, err := os.ReadFile(filepath.Join(home, f)); err == nil && yoloRe.Match(e) {
			yolo, where = true, filepath.Join(home, f)
		}
	}
	if yolo {
		out = append(out, Finding{area, Problem, "Hermes says yes to everything (\"YOLO\" mode is on)", where, "Run: hermes config set approvals.mode manual, and remove any --yolo shortcut.", ""})
	} else if err == nil {
		out = append(out, Finding{area, Good, "Hermes still asks before risky commands", "", "", ""})
	}
	if s, ok := yamlTop(string(b), "command_allowlist"); ok && (itemRe.MatchString(s) || strings.Contains(s, "[") && !strings.Contains(strings.ReplaceAll(s, " ", ""), "[]")) {
		out = append(out, Finding{area, Look, "Some commands are set to \"always allow\"", cfg, "Read the command_allowlist section and remove what you don't need.", ""})
	}
	return out
}
