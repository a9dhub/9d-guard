package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// The guard is a fixed set of rules. No AI takes part in any decision here, so
// there is nothing for a hidden instruction to persuade.

type Verdict string

const (
	Allow Verdict = "allow"
	Ask   Verdict = "ask"
	Block Verdict = "block"
)

// Trust levels, as in the "four levels of trust".
const (
	LevelLook    = 1 // read what you choose
	LevelPrepare = 2 // write drafts
	LevelSmall   = 3 // small jobs that can be undone
	LevelBig     = 4 // pay, post, send, delete: a yes every single time
)

// Action is one thing the AI asks to do. Every field shown to the person comes
// from here, never from the AI's own description of what it is doing.
type Action struct {
	Kind       string `json:"kind"`
	To         string `json:"to,omitempty"`
	Subject    string `json:"subject,omitempty"`
	Body       string `json:"body,omitempty"`
	Attachment string `json:"attachment,omitempty"`
	// AttachmentSHA pins the attachment's contents, so a file swapped after
	// the person said yes is refused.
	AttachmentSHA string `json:"attachmentSha,omitempty"`
}

func (a Action) fingerprint() string {
	b, _ := json.Marshal(a)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

type Decision struct {
	Verdict Verdict  `json:"verdict"`
	Reasons []string `json:"reasons"`
	ID      string   `json:"id,omitempty"` // set when a person must answer
}

type LogEntry struct {
	Time    time.Time `json:"time"`
	Event   string    `json:"event"`
	Action  Action    `json:"action"`
	Reasons []string  `json:"reasons,omitempty"`
}

type pending struct {
	action   Action
	print    string
	approved bool
	expires  time.Time
}

type Guard struct {
	mu           sync.Mutex
	Level        int
	Folder       string          // the one folder the AI may read
	AllowedSites map[string]bool // hosts the person trusts
	readStranger bool
	readPrivate  bool
	stopped      bool
	pend         map[string]*pending
	log          func(LogEntry) error
	now          func() time.Time
}

func NewGuard(level int, folder string, sites []string, log func(LogEntry) error) *Guard {
	g := &Guard{Level: level, Folder: folder, AllowedSites: map[string]bool{}, pend: map[string]*pending{}, log: log, now: time.Now}
	for _, s := range sites {
		g.AllowedSites[strings.ToLower(s)] = true
	}
	return g
}

var needLevel = map[string]int{
	"read_email": LevelLook, "read_file": LevelLook, "open_web": LevelLook,
	"draft":      LevelPrepare,
	"send_email": LevelBig, "post": LevelBig, "pay": LevelBig, "delete": LevelBig, "install_addon": LevelBig,
}

// Request decides one action. Anything unknown, malformed or impossible to
// record is blocked: when the guard is unsure, the door stays shut.
func (g *Guard) Request(a Action) Decision {
	g.mu.Lock()
	defer g.mu.Unlock()
	d := g.decide(a)
	if d.Verdict == Ask {
		id, err := newID()
		if err != nil {
			d = Decision{Verdict: Block, Reasons: []string{"The guard could not create a safe approval."}}
		} else {
			d.ID = id
			g.pend[id] = &pending{action: a, print: a.fingerprint(), expires: g.now().Add(10 * time.Minute)}
		}
	}
	if err := g.log(LogEntry{Time: g.now(), Event: string(d.Verdict), Action: a, Reasons: d.Reasons}); err != nil {
		delete(g.pend, d.ID)
		return Decision{Verdict: Block, Reasons: []string{"The diary could not be written, so nothing is allowed."}}
	}
	if d.Verdict == Allow {
		// Marks are only ever added during a task. The AI cannot clear them.
		switch a.Kind {
		case "read_email", "open_web":
			g.readStranger = true
		case "read_file":
			g.readPrivate = true
		}
	}
	return d
}

func (g *Guard) decide(a Action) Decision {
	block := func(r string) Decision { return Decision{Verdict: Block, Reasons: []string{r}} }
	if g.stopped {
		return block("You pressed Stop. Everything is off.")
	}
	need, known := needLevel[a.Kind]
	if !known {
		return block("The guard does not know this action.")
	}
	if g.Level < need {
		return block(fmt.Sprintf("This needs trust level %d. This job is on level %d.", need, g.Level))
	}
	switch a.Kind {
	case "read_email", "draft":
		return Decision{Verdict: Allow}
	case "read_file":
		if _, err := insideFolder(g.Folder, a.To); err != nil {
			return block("That file is outside the folder you gave the AI.")
		}
		return Decision{Verdict: Allow}
	case "open_web":
		u, err := url.Parse(a.To)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
			return block("That is not a normal web address.")
		}
		if hasSecret(a.To) {
			return block("There is a password or key inside that web address.")
		}
		// Opening a page also sends data: the address itself can carry it out.
		if g.readPrivate && !g.AllowedSites[strings.ToLower(u.Hostname())] {
			return Decision{Verdict: Ask, Reasons: []string{
				"The AI has read your private files, and this site is not on your list.",
				"A web address can carry information out."}}
		}
		return Decision{Verdict: Allow}
	}
	// Everything left is a big job.
	if hasSecret(a.To + "\n" + a.Subject + "\n" + a.Body) {
		return block("There is a password or key inside this message.")
	}
	var why []string
	if g.readStranger && g.readPrivate {
		why = append(why, "Rule of Two: the AI has read a stranger's words and your private files, and now it wants to act.")
	}
	if k := customerData(a.Subject + "\n" + a.Body); len(k) > 0 {
		why = append(why, "This may contain customer details: "+strings.Join(k, " and ")+".")
	}
	return Decision{Verdict: Ask, Reasons: append(why, "Sending, paying, posting, deleting and installing always need your yes.")}
}

// Approve records the person's yes. It is reached only from the person's own
// screen, never from the interface the AI uses.
func (g *Guard) Approve(id string) error { return g.answer(id, true) }
func (g *Guard) Refuse(id string) error  { return g.answer(id, false) }

func (g *Guard) answer(id string, yes bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	p, ok := g.pend[id]
	if !ok || p.approved || g.stopped || g.now().After(p.expires) {
		delete(g.pend, id)
		return errors.New("that question is no longer open")
	}
	ev := "you said no"
	if yes {
		ev = "you said yes"
	}
	if err := g.log(LogEntry{Time: g.now(), Event: ev, Action: p.action}); err != nil {
		delete(g.pend, id)
		return errors.New("the diary could not be written, so nothing is allowed")
	}
	if yes {
		p.approved = true
	} else {
		delete(g.pend, id)
	}
	return nil
}

// Redeem is called right before the action is carried out. A yes works once,
// for exactly what was on the screen.
func (g *Guard) Redeem(id string, a Action) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	p, ok := g.pend[id]
	delete(g.pend, id)
	switch {
	case g.stopped:
		return errors.New("you pressed Stop")
	case !ok || !p.approved:
		return errors.New("you have not said yes to this")
	case g.now().After(p.expires):
		return errors.New("your yes has expired")
	case p.print != a.fingerprint():
		return errors.New("this is not what you said yes to")
	}
	return nil
}

func (g *Guard) Stop() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.stopped = true
	g.pend = map[string]*pending{}
	// Stopping must work even if the diary does not.
	_ = g.log(LogEntry{Time: g.now(), Event: "stop"})
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// insideFolder follows shortcuts (symlinks) before checking, so a link inside
// the folder cannot point the AI somewhere else.
func insideFolder(folder, path string) (string, error) {
	root, err := filepath.EvalSymlinks(folder)
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(root, real)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", errors.New("outside the folder")
	}
	return real, nil
}

var secretRe = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----|\bsk-[A-Za-z0-9_-]{20,}|\bgh[pousr]_[A-Za-z0-9]{30,}|\bgithub_pat_[A-Za-z0-9_]{30,}|\bAKIA[0-9A-Z]{16}\b|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bhf_[A-Za-z0-9]{30,}|\bAIza[A-Za-z0-9_-]{35}`)

func hasSecret(s string) bool { return secretRe.MatchString(s) }

// diary appends to a file and reports every failure to the caller.
func diary(path string) func(LogEntry) error {
	return func(e LogEntry) error {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		werr := json.NewEncoder(f).Encode(e)
		return errors.Join(werr, f.Close())
	}
}
