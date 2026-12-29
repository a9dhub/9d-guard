package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// The manager lock. Once a device is paired, anything that loosens protection
// needs a yes from it, by fingerprint, face or passcode. It uses passkeys
// (WebAuthn): the device makes its own key and never hands it over, so there is
// nothing to copy, unlike an IP address or a shared password. Each yes is good
// for one exact action, once. Saying no never needs the manager.

const passkeyHome = "localhost" // passkeys are tied to this name

type Device struct {
	ID    string    `json:"id"`
	Name  string    `json:"name"`
	Key   []byte    `json:"key"` // the public half; useless for pretending to be the device
	Added time.Time `json:"added"`
}

type challenge struct {
	what   string
	until  time.Time
	device *Device // a new device waiting to prove itself
}

type Managers struct {
	mu     sync.Mutex
	file   string
	origin string
	open   map[string]challenge
}

const challengeLife = 2 * time.Minute

var b64 = base64.RawURLEncoding

func managerFile(dir string) string { return filepath.Join(dir, "managers.json") }

// list fails if the file is damaged, so that a damaged file never means "no lock".
func (m *Managers) list() ([]Device, error) {
	out := []Device{}
	b, err := os.ReadFile(m.file)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &out)
	}
	if err != nil {
		return nil, errors.New("the list of manager devices can't be read, so nothing can be approved")
	}
	return out, nil
}

// needsManager says which requests loosen protection.
func needsManager(path string, q url.Values) bool {
	switch path {
	case "/firewall/answer":
		return q.Get("how") != "no" && q.Get("how") != "never"
	case "/firewall/lockdown":
		return q.Get("on") == "no"
	case "/auto":
		return q.Get("on") == "no"
	case "/firewall/forget", "/business/save", "/business/approve", "/skill/on", "/trust", "/manager/start", "/manager/remove", "/update/install":
		return true
	}
	return false
}

func (m *Managers) ask(what string, d *Device) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	c := b64.EncodeToString(b)
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.open {
		if time.Now().After(v.until) {
			delete(m.open, k)
		}
	}
	if len(m.open) >= 100 {
		return "", errors.New("too many requests are waiting for the manager")
	}
	m.open[c] = challenge{what, time.Now().Add(challengeLife), d}
	return c, nil
}

// take uses a challenge up, whether or not the answer turns out to be right.
func (m *Managers) take(c string) (challenge, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.open[c]
	delete(m.open, c)
	return v, ok && time.Now().Before(v.until)
}

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

// answer checks what the browser says about where and why it was asked.
func (m *Managers) answer(raw []byte, kind string) (challenge, error) {
	var c clientData
	if json.Unmarshal(raw, &c) != nil {
		return challenge{}, errors.New("the device's answer could not be read")
	}
	ch, ok := m.take(c.Challenge)
	if !ok {
		return ch, errors.New("that request has run out or was already used. Try again")
	}
	if c.Type != kind || c.Origin != m.origin || c.CrossOrigin {
		return ch, errors.New("the device's answer was not for this app")
	}
	return ch, nil
}

func goodAuthData(a []byte) error {
	home := sha256.Sum256([]byte(passkeyHome))
	if len(a) < 37 || !bytes.Equal(a[:32], home[:]) {
		return errors.New("the device's answer was not for this app")
	}
	if a[32]&1 == 0 || a[32]&4 == 0 { // someone is there, and proved who they are
		return errors.New("the device did not check a fingerprint, face or passcode")
	}
	return nil
}

// Proof is a device's signed yes.
type Proof struct {
	ID        string `json:"id"`
	Client    []byte `json:"client"`
	Auth      []byte `json:"auth"`
	Signature []byte `json:"signature"`
}

func (d Device) signed(p Proof) error {
	if subtle.ConstantTimeCompare([]byte(d.ID), []byte(p.ID)) != 1 {
		return errors.New("that is not a manager's device")
	}
	if err := goodAuthData(p.Auth); err != nil {
		return err
	}
	k, err := x509.ParsePKIXPublicKey(d.Key)
	if err != nil {
		return err
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return errors.New("that kind of key is not supported")
	}
	c := sha256.Sum256(p.Client)
	sum := sha256.Sum256(append(append([]byte{}, p.Auth...), c[:]...))
	if !ecdsa.VerifyASN1(pub, sum[:], p.Signature) {
		return errors.New("the device's signature does not match")
	}
	return nil
}

// gate returns the name of the manager's device that approved this exact
// request. If a yes is still needed it answers with a challenge and gives false.
func (m *Managers) gate(w http.ResponseWriter, r *http.Request, body []byte) (string, bool) {
	if !needsManager(r.URL.Path, r.URL.Query()) {
		return "", true
	}
	list, err := m.list()
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return "", false
	}
	if len(list) == 0 {
		return "", true
	}
	sum := sha256.Sum256(body)
	what := r.URL.Path + "?" + r.URL.RawQuery + "\n" + string(sum[:])
	h := r.Header.Get("X-9D-Manager")
	if h == "" {
		c, err := m.ask(what, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return "", false
		}
		ids := []string{}
		for _, d := range list {
			ids = append(ids, d.ID)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusPreconditionRequired)
		json.NewEncoder(w).Encode(map[string]any{"challenge": c, "ids": ids})
		return "", false
	}
	name, err := func() (string, error) {
		var p Proof
		if json.Unmarshal([]byte(h), &p) != nil {
			return "", errors.New("the device's answer could not be read")
		}
		ch, err := m.answer(p.Client, "webauthn.get")
		if err != nil {
			return "", err
		}
		if ch.device != nil || ch.what != what {
			return "", errors.New("that yes was for something else")
		}
		for _, d := range list {
			if d.ID == p.ID {
				return d.Name, d.signed(p)
			}
		}
		return "", errors.New("that is not a manager's device")
	}()
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return "", false
	}
	return name, true
}

func (m *Managers) start() (any, error) {
	list, err := m.list()
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for _, d := range list {
		ids = append(ids, d.ID)
	}
	c, err := m.ask("add", nil)
	user, err2 := newID()
	host, _ := os.Hostname()
	return map[string]any{"challenge": c, "ids": ids, "user": user, "computer": host}, errors.Join(err, err2)
}

// add takes the new device's key, but it doesn't count until it proves itself.
func (m *Managers) add(body io.Reader) (any, error) {
	var in struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Key    []byte `json:"key"`
		Client []byte `json:"client"`
		Auth   []byte `json:"auth"`
	}
	if json.NewDecoder(body).Decode(&in) != nil {
		return nil, errors.New("the device's answer could not be read")
	}
	ch, err := m.answer(in.Client, "webauthn.create")
	if err != nil {
		return nil, err
	}
	if ch.what != "add" {
		return nil, errors.New("that yes was for something else")
	}
	if err := goodAuthData(in.Auth); err != nil {
		return nil, err
	}
	in.Name = strings.TrimSpace(stripInvisible(in.Name))
	if r := []rune(in.Name); len(r) > 40 {
		in.Name = string(r[:40])
	}
	if in.Name == "" || in.ID == "" || len(in.ID) > 1500 {
		return nil, errors.New("give the device a name first")
	}
	d := Device{in.ID, in.Name, in.Key, time.Now()}
	c, err := m.ask("prove", &d)
	return map[string]any{"challenge": c, "ids": []string{d.ID}}, err
}

func (m *Managers) prove(body io.Reader) (string, error) {
	var p Proof
	if json.NewDecoder(body).Decode(&p) != nil {
		return "", errors.New("the device's answer could not be read")
	}
	ch, err := m.answer(p.Client, "webauthn.get")
	if err != nil {
		return "", err
	}
	if ch.device == nil {
		return "", errors.New("that yes was for something else")
	}
	if err := ch.device.signed(p); err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	list, err := m.list()
	if err != nil {
		return "", err
	}
	for _, d := range list {
		if d.ID == ch.device.ID {
			return "", errors.New("that device is already paired")
		}
	}
	return ch.device.Name, saveJSON(m.file, append(list, *ch.device))
}

func (m *Managers) remove(id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	list, err := m.list()
	if err != nil {
		return err
	}
	for i, d := range list {
		if d.ID == id {
			return saveJSON(m.file, append(list[:i:i], list[i+1:]...))
		}
	}
	return errors.New("that device is not in the list")
}

func (m *Managers) view() (any, error) {
	list, err := m.list()
	out := []map[string]any{}
	for _, d := range list {
		out = append(out, map[string]any{"id": d.ID, "name": d.Name, "added": d.Added})
	}
	return out, err
}
