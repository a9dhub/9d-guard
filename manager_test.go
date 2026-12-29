package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type pretendDevice struct {
	id  string
	key *ecdsa.PrivateKey
}

func newDevice(id string) pretendDevice {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return pretendDevice{b64.EncodeToString([]byte(id)), k}
}

func auth(home string, flags byte) []byte {
	h := sha256.Sum256([]byte(home))
	return append(h[:], flags, 0, 0, 0, 0)
}

func client(kind, ch, origin string) []byte {
	b, _ := json.Marshal(clientData{Type: kind, Challenge: ch, Origin: origin})
	return b
}

func (d pretendDevice) yes(ch, origin, home string, flags byte) Proof {
	p := Proof{ID: d.id, Client: client("webauthn.get", ch, origin), Auth: auth(home, flags)}
	c := sha256.Sum256(p.Client)
	sum := sha256.Sum256(append(append([]byte{}, p.Auth...), c[:]...))
	p.Signature, _ = ecdsa.SignASN1(rand.Reader, d.key, sum[:])
	return p
}

const origin = "http://localhost:1"

func TestManagerLock(t *testing.T) {
	home := t.TempDir()
	dir := filepath.Join(home, ".9d-guard")
	os.MkdirAll(dir, 0o700)
	log := diary(filepath.Join(dir, "diary.jsonl"))
	fw, err := NewFirewall(siteFile(dir), log)
	if err != nil {
		t.Fatal(err)
	}
	m := &Managers{file: managerFile(dir), origin: origin, open: map[string]challenge{}}
	s := &server{token: "good", host: "localhost:1", p: defaultPlaces(home), dir: dir, fw: fw, ai: NewHelper(dir), mgr: m, log: log}
	h := s.handler()
	send := func(path string, body any, proof *Proof) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		if body == nil {
			b = nil
		}
		r := httptest.NewRequest("POST", "http://localhost:1"+path, bytes.NewReader(b))
		r.Header.Set("X-9D-Token", "good")
		if proof != nil {
			p, _ := json.Marshal(proof)
			r.Header.Set("X-9D-Manager", string(p))
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	chal := func(w *httptest.ResponseRecorder) string {
		var v struct{ Challenge string }
		b, _ := io.ReadAll(w.Body)
		json.Unmarshal(b, &v)
		if v.Challenge == "" {
			t.Fatal("no challenge", w.Code, string(b))
		}
		return v.Challenge
	}
	save := map[string]any{"business": "A"}

	// No devices: everything works as before.
	if w := send("/business/save", save, nil); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	add := func(d pretendDevice, name, ch string) *httptest.ResponseRecorder {
		pub, _ := x509.MarshalPKIXPublicKey(&d.key.PublicKey)
		return send("/manager/add", map[string]any{"id": d.id, "name": name, "key": pub, "client": client("webauthn.create", ch, origin), "auth": auth("localhost", 5)}, nil)
	}
	boss, stranger := newDevice("boss"), newDevice("stranger")
	prove := chal(add(boss, "Boss phone", chal(send("/manager/start", nil, nil))))
	if l, _ := m.list(); len(l) != 0 {
		t.Fatal("counted before it proved itself")
	}
	if w := send("/manager/prove", boss.yes(prove, origin, "localhost", 5), nil); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}

	// Now loosening anything needs the boss, and tightening doesn't.
	for _, p := range []string{"/business/approve", "/trust", "/auto?on=no", "/firewall/lockdown?on=no", "/firewall/answer?id=x&how=always", "/firewall/answer?id=x&how=once", "/firewall/answer?id=x", "/firewall/answer?id=x&how=ONCE", "/firewall/forget?host=x", "/skill/on?id=x", "/manager/start", "/manager/remove?id=" + boss.id, "/update/install"} {
		if w := send(p, nil, nil); w.Code != http.StatusPreconditionRequired {
			t.Error("not locked:", p, w.Code)
		}
	}
	for _, p := range []string{"/firewall/lockdown?on=yes", "/firewall", "/auto?on=yes", "/manager"} {
		if w := send(p, nil, nil); w.Code != 200 {
			t.Error("should be free:", p, w.Code)
		}
	}
	if w := send("/firewall/answer?id=x&how=no", nil, nil); w.Code != http.StatusConflict {
		t.Error("saying no was locked", w.Code)
	}
	save["business"] = "B"
	fresh := func() string { return chal(send("/business/save", save, nil)) }
	bad := map[string]Proof{
		"stranger":        stranger.yes(fresh(), origin, "localhost", 5),
		"other website":   boss.yes(fresh(), "https://evil.example", "localhost", 5),
		"other home":      boss.yes(fresh(), origin, "evil.example", 5),
		"no fingerprint":  boss.yes(fresh(), origin, "localhost", 1),
		"made-up request": boss.yes("AAAA", origin, "localhost", 5),
		"other action":    boss.yes(chal(send("/trust", nil, nil)), origin, "localhost", 5),
	}
	fake := stranger.yes(fresh(), origin, "localhost", 5)
	fake.ID = boss.id
	bad["stolen name"] = fake
	for name, p := range bad {
		if w := send("/business/save", save, &p); w.Code != http.StatusForbidden {
			t.Error("accepted", name, w.Code)
		}
	}
	// A yes for one set of rules is no good for another, and works once.
	p := boss.yes(fresh(), origin, "localhost", 5)
	if w := send("/business/save", map[string]any{"business": "C"}, &p); w.Code != http.StatusForbidden {
		t.Error("used for something else", w.Code)
	}
	p = boss.yes(fresh(), origin, "localhost", 5)
	if w := send("/business/save", save, &p); w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	if w := send("/business/save", save, &p); w.Code != http.StatusForbidden {
		t.Error("used twice", w.Code)
	}
	late := fresh()
	m.mu.Lock()
	c := m.open[late]
	c.until = time.Now().Add(-time.Second)
	m.open[late] = c
	m.mu.Unlock()
	p = boss.yes(late, origin, "localhost", 5)
	if w := send("/business/save", save, &p); w.Code != http.StatusForbidden {
		t.Error("used late", w.Code)
	}
	if pol, _ := loadPolicy(dir); pol.Business != "B" {
		t.Error(pol.Business)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "diary.jsonl")); !bytes.Contains(b, []byte("Boss phone")) {
		t.Error("not in the diary")
	}
	// An add or prove without an approved start gets nowhere.
	if w := add(stranger, "x", "AAAA"); w.Code == 200 {
		t.Error("paired without the boss")
	}
	// A damaged list locks everything; it never means "no lock".
	os.WriteFile(managerFile(dir), []byte("oops"), 0o600)
	if w := send("/business/save", save, nil); w.Code != http.StatusForbidden {
		t.Error("damaged list opened the lock", w.Code)
	}
}

func TestHoldsBothAddresses(t *testing.T) {
	ls, port, err := listenHere()
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range ls {
		defer l.Close()
		t.Log(l.Addr(), port)
	}
}
