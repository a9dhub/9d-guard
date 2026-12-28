package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// What the AI helper knows about this computer, so it is quicker and its advice
// fits. The fixed checks write this, never the AI and never a skill or web page,
// so nobody can plant a false memory. It holds names and counts, not the insides
// of files, and nothing in it can lower a warning.

type Remembered struct {
	Since   time.Time         `json:"since"`
	Updated time.Time         `json:"updated"`
	Sweeps  int               `json:"sweeps"`
	Agents  []string          `json:"agents"`
	Skills  int               `json:"skills"`
	Usual   map[string]int    `json:"usual"`  // a warning, and how many sweeps have seen it
	Places  map[string]int    `json:"places"` // folders where trouble has turned up
	Sites   map[string]int    `json:"sites"`  // sites the person has said yes to
	Fixed   []string          `json:"fixed"`
	Answers map[string]answer `json:"answers"` // by fingerprint; the text itself isn't kept
}

type answer struct {
	When    time.Time `json:"when"`
	Opinion *Opinion  `json:"opinion,omitempty"`
	Report  *AIReport `json:"report,omitempty"`
}

const (
	maxAnswers = 500
	answerLife = 30 * 24 * time.Hour
)

var memoryMu sync.Mutex

func memoryFile(dir string) string { return filepath.Join(dir, "helper-memory.json") }

func loadMemory(dir string) Remembered {
	m := Remembered{}
	if b, err := os.ReadFile(memoryFile(dir)); err == nil && json.Unmarshal(b, &m) != nil {
		m = Remembered{} // damaged: start again
	}
	if m.Usual == nil {
		m.Usual = map[string]int{}
	}
	if m.Places == nil {
		m.Places = map[string]int{}
	}
	if m.Sites == nil {
		m.Sites = map[string]int{}
	}
	if m.Answers == nil {
		m.Answers = map[string]answer{}
	}
	return m
}

func changeMemory(dir string, fn func(*Remembered)) error {
	if dir == "" {
		return nil
	}
	memoryMu.Lock()
	defer memoryMu.Unlock()
	m := loadMemory(dir)
	if m.Since.IsZero() {
		m.Since = time.Now()
	}
	fn(&m)
	m.Updated = time.Now()
	return saveJSON(memoryFile(dir), m)
}

func warningKey(f Finding) string { return f.Area + ": " + f.Title + " | " + filepath.Base(f.Where) }

// learn takes in the result of a sweep or checkup.
func learn(dir string, p Places, r Report) error {
	inv := inventory(p)
	return changeMemory(dir, func(m *Remembered) {
		m.Sweeps++
		m.Skills = len(inv.Skills)
		m.Agents = nil
		for _, a := range inv.Agents {
			m.Agents = append(m.Agents, a.Name)
		}
		now := map[string]int{}
		for _, f := range r.Findings {
			if f.Status == Problem || f.Status == Look {
				k := warningKey(f)
				now[k] = m.Usual[k] + 1
				if rel, err := filepath.Rel(p.Home, f.Where); err == nil && m.Usual[k] == 0 && f.Where != "" && !strings.HasPrefix(rel, "..") {
					top, _, _ := strings.Cut(rel, string(os.PathSeparator))
					m.Places[top]++ // counted once for each new warning
				}
			}
		}
		m.Usual = now
	})
}

func rememberFix(dir, what string) {
	changeMemory(dir, func(m *Remembered) {
		m.Fixed = append(m.Fixed, time.Now().Format("2 Jan")+": "+what)
		if len(m.Fixed) > 20 {
			m.Fixed = m.Fixed[len(m.Fixed)-20:]
		}
	})
}

func forgetAll(dir string) error {
	memoryMu.Lock()
	defer memoryMu.Unlock()
	if err := os.Remove(memoryFile(dir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func answerKey(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%d:%s", len(p), p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func recall(dir, key string) (answer, bool) {
	if dir == "" {
		return answer{}, false
	}
	memoryMu.Lock()
	defer memoryMu.Unlock()
	a, ok := loadMemory(dir).Answers[key]
	return a, ok && time.Since(a.When) < answerLife
}

func keepAnswer(dir, key string, a answer) {
	a.When = time.Now()
	changeMemory(dir, func(m *Remembered) {
		m.Answers[key] = a
		if len(m.Answers) > maxAnswers {
			keys := make([]string, 0, len(m.Answers))
			for k := range m.Answers {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool { return m.Answers[keys[i]].When.Before(m.Answers[keys[j]].When) })
			for _, k := range keys[:len(keys)-maxAnswers] {
				delete(m.Answers, k)
			}
		}
	})
}

// facts is the short background given to the helper when it explains problems.
func (m Remembered) facts() string {
	if m.Sweeps == 0 {
		return ""
	}
	s := fmt.Sprintf("Agents on this computer: %s. Skills: %d.", strings.Join(m.Agents, ", "), m.Skills)
	if n := len(m.Fixed); n > 0 {
		s += fmt.Sprintf(" Problems the person has already fixed: %d.", n)
	}
	return s
}
