package main

import (
	"errors"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Traffic shows which programs are talking to the internet right now, in and
// out. Looking doesn't block anything; the Firewall does that.

type Link struct {
	Program string `json:"program"`
	PID     int    `json:"pid"`
	AI      string `json:"ai,omitempty"` // which AI tool it belongs to
	Way     string `json:"way"`          // "out", "in" or "open door"
	Remote  string `json:"remote"`
	Port    string `json:"port"`
}

var aiNames = map[string]string{
	"hermes": "Hermes", "hermes-agent": "Hermes", "openclaw": "OpenClaw", "ollama": "Ollama", "claude": "Claude Code",
	"codex": "Codex", "opencode": "OpenCode", "llama-server": "llama.cpp", "comfyui": "ComfyUI", "lm studio": "LM Studio", "lms": "LM Studio",
}

type proc struct {
	parent int
	cmd    string
}

func parsePS(s string) map[int]proc {
	out := map[int]proc{}
	for _, l := range strings.Split(s, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		pid, e1 := strconv.Atoi(f[0])
		pp, e2 := strconv.Atoi(f[1])
		if e1 == nil && e2 == nil {
			out[pid] = proc{pp, strings.Join(f[2:], " ")}
		}
	}
	return out
}

// whichAI looks at the program, the script it runs, and whatever started it.
func whichAI(ps map[int]proc, pid int) string {
	for i := 0; i < 30 && pid > 1; i++ {
		p, ok := ps[pid]
		if !ok {
			return ""
		}
		if strings.Contains(p.cmd, "/LM Studio.app/") {
			return "LM Studio"
		}
		for j, w := range strings.Fields(p.cmd) {
			if j > 1 {
				break
			}
			low := strings.ToLower(w)
			if n := aiNames[strings.TrimSuffix(filepath.Base(low), ".py")]; n != "" {
				return n
			}
			if j == 1 && strings.Contains(low, "/comfyui/") {
				return "ComfyUI"
			}
		}
		pid = p.parent
	}
	return ""
}

// parseLsof reads "lsof -F pcnT" output.
func parseLsof(s string) (out []Link) {
	var pid int
	var name, addr, state string
	flush := func() {
		if addr == "" {
			return
		}
		local, remote, linked := strings.Cut(addr, "->")
		l := Link{Program: name, PID: pid}
		switch {
		case linked && state == "ESTABLISHED":
			l.Way = "out"
			l.Remote, l.Port, _ = net.SplitHostPort(remote)
			_, lp, _ := net.SplitHostPort(local)
			l.Program += "\x00" + lp // kept until we know who is listening
		case !linked && state == "LISTEN":
			l.Way = "open door"
			i := strings.LastIndex(local, ":")
			if i < 0 {
				break
			}
			l.Remote, l.Port = strings.Trim(local[:i], "[]"), local[i+1:]
		}
		if l.Way != "" && l.Port != "" {
			out = append(out, l)
		}
		addr, state = "", ""
	}
	for _, line := range strings.Split(s, "\n") {
		if line == "" {
			continue
		}
		switch v := line[1:]; line[0] {
		case 'p':
			flush()
			pid, _ = strconv.Atoi(v)
		case 'c':
			name = v
		case 'f':
			flush()
		case 'n':
			addr = v
		case 'T':
			if st, ok := strings.CutPrefix(v, "ST="); ok {
				state = st
			}
		}
	}
	flush()
	return
}

func traffic() ([]Link, error) {
	lsof := findTool("lsof")
	if lsof == "" {
		lsof = "/usr/sbin/lsof"
	}
	raw, err := run(20*time.Second, lsof, "-nP", "-iTCP", "-F", "pcnT")
	if raw == "" && err != nil {
		return nil, errors.New("could not list connections")
	}
	psOut, err := run(10*time.Second, "ps", "-axo", "pid=,ppid=,command=")
	if err != nil {
		return nil, errors.New("could not list programs")
	}
	return sortLinks(parseLsof(raw), parsePS(psOut)), nil
}

func sortLinks(links []Link, ps map[int]proc) []Link {
	doors := map[string]bool{}
	for _, l := range links {
		if l.Way == "open door" {
			doors[strconv.Itoa(l.PID)+":"+l.Port] = true
		}
	}
	seen := map[Link]bool{}
	out := []Link{}
	for _, l := range links {
		name, lp, _ := strings.Cut(l.Program, "\x00")
		l.Program = name
		if l.Way == "out" && doors[strconv.Itoa(l.PID)+":"+lp] {
			l.Way, l.Port = "in", lp
		}
		if isLocalAddr(l.Remote) {
			continue // stays on this computer
		}
		l.AI = whichAI(ps, l.PID)
		if !seen[l] {
			seen[l] = true
			out = append(out, l)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if (out[i].AI != "") != (out[j].AI != "") {
			return out[i].AI != ""
		}
		if out[i].AI != out[j].AI {
			return out[i].AI < out[j].AI
		}
		return out[i].Program < out[j].Program
	})
	return out
}
