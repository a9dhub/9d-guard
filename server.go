package main

import (
	"bytes"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

//go:embed ui.html
var page []byte

type server struct {
	mu    sync.Mutex
	busy  sync.Mutex
	demo  *Demo
	token string
	host  string
	p     Places
	dir   string
	fw    *Firewall
	ai    *Helper
	quit  func()
	mgr   *Managers
	log   func(LogEntry) error
}

func (s *server) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(page)
	})
	post := func(path string, fn func(r *http.Request) (any, error)) {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			// Other web pages, and other programs without this token, can't answer for you.
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-9D-Token")), []byte(s.token)) != 1 {
				http.Error(w, "not allowed", http.StatusForbidden)
				return
			}
			most := int64(2 << 20)
			if path == "/download/file" {
				most = maxDownload
			}
			r.Body = http.MaxBytesReader(w, r.Body, most)
			if needsManager(path, r.URL.Query()) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, "that is too large", http.StatusRequestEntityTooLarge)
					return
				}
				who, ok := s.mgr.gate(w, r, body)
				if !ok {
					return
				}
				if who != "" {
					// No record, no change.
					if err := s.log(LogEntry{Time: time.Now(), Event: "approved by manager", Action: Action{Kind: path, To: r.URL.RawQuery}, Reasons: []string{"Device: " + who}}); err != nil {
						http.Error(w, "the diary can't be written, so nothing was changed", http.StatusForbidden)
						return
					}
				}
				r.Body = io.NopCloser(bytes.NewReader(body))
			}
			v, err := fn(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(v)
		})
	}
	onDemo := func(fn func(d *Demo) error) func(*http.Request) (any, error) {
		return func(*http.Request) (any, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.demo == nil {
				return nil, fmt.Errorf("start the demo first")
			}
			if err := fn(s.demo); err != nil {
				return nil, err
			}
			return s.demo, nil
		}
	}
	post("/demo/start", func(r *http.Request) (any, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.demo != nil {
			os.RemoveAll(s.demo.Dir)
		}
		var err error
		s.demo, err = startDemo(r.URL.Query().Get("guard") != "off")
		return s.demo, err
	})
	post("/demo/yes", onDemo(func(d *Demo) error { return d.Answer(true) }))
	post("/demo/no", onDemo(func(d *Demo) error { return d.Answer(false) }))
	post("/demo/stop", onDemo(func(d *Demo) error { d.Stop(); return nil }))
	post("/demo/checkup", func(*http.Request) (any, error) { return practice() })
	post("/demo/visit", func(*http.Request) (any, error) { go practiceVisit(s.fw); return true, nil })
	post("/alive", func(*http.Request) (any, error) { return true, nil })
	post("/firewall", func(*http.Request) (any, error) { return s.fw.View(), nil })
	post("/firewall/answer", func(r *http.Request) (any, error) {
		q := r.URL.Query()
		return true, s.fw.Answer(q.Get("id"), q.Get("how"))
	})
	post("/firewall/forget", func(r *http.Request) (any, error) { return true, s.fw.Forget(r.URL.Query().Get("host")) })
	post("/firewall/lockdown", func(r *http.Request) (any, error) {
		s.fw.Lockdown(r.URL.Query().Get("on") != "no")
		return s.fw.View(), nil
	})
	post("/traffic", func(*http.Request) (any, error) { return traffic() })
	post("/hermes", func(*http.Request) (any, error) { return true, startHermes(s.dir) })
	post("/quit", func(*http.Request) (any, error) {
		s.fw.Lockdown(true)
		time.AfterFunc(300*time.Millisecond, s.quit)
		return true, nil
	})
	post("/look", func(r *http.Request) (any, error) {
		var in struct{ Text, Link string }
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			return nil, fmt.Errorf("that is too large or could not be read")
		}
		if in.Link != "" {
			var err error
			if in.Text, err = fetchPage(r.Context(), in.Link); err != nil {
				return nil, err
			}
		}
		c := checkInjection(in.Text)
		o, err := s.ai.Judge(r.Context(), in.Text)
		if err != nil {
			c.AINote = err.Error()
		}
		c.addOpinion(o)
		return c, nil
	})
	post("/checkup", func(r *http.Request) (any, error) {
		if !s.busy.TryLock() {
			return nil, fmt.Errorf("a checkup is already running")
		}
		defer s.busy.Unlock()
		rep := fullCheckup(s.p, s.dir, r.URL.Query().Get("online") == "yes")
		learn(s.dir, s.p, rep)
		return rep, saveJSON(filepath.Join(s.dir, "last-report.json"), rep)
	})
	post("/inventory", func(r *http.Request) (any, error) {
		held, err := listHeld(s.dir)
		pol, perr := loadPolicy(s.dir)
		inv := inventory(s.p)
		inv.lookUpPackages(r.Context())
		pol.mark(&inv)
		return map[string]any{"now": inv, "off": held, "business": pol.OnlyApprovedSkills}, errors.Join(err, perr)
	})
	setPolicy := func(p Policy) error {
		if err := saveJSON(policyFile(s.dir), p); err != nil {
			return err
		}
		s.fw.SetPolicy(p)
		return nil
	}
	post("/business", func(*http.Request) (any, error) { return loadPolicy(s.dir) })
	post("/business/save", func(r *http.Request) (any, error) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		p, err := readPolicy(b)
		if err != nil {
			return nil, err
		}
		return p, setPolicy(p)
	})
	post("/business/approve", func(*http.Request) (any, error) {
		p, err := loadPolicy(s.dir)
		if err != nil {
			return nil, err
		}
		for _, k := range inventory(s.p).Skills {
			if k.Status != Problem {
				p.ApprovedSkills[fingerprint(k.Where)] = k.Name
			}
		}
		return p, setPolicy(p)
	})
	post("/business/report", func(*http.Request) (any, error) {
		p, err := loadPolicy(s.dir)
		if err != nil {
			return nil, err
		}
		return businessReport(s.p, s.dir, p)
	})
	post("/fix", func(r *http.Request) (any, error) {
		q := r.URL.Query()
		msg, err := applyFix(s.p, s.dir, q.Get("kind"), q.Get("where"))
		if err == nil {
			rememberFix(s.dir, filepath.Base(q.Get("where")))
		}
		return msg, err
	})
	post("/memory", func(*http.Request) (any, error) {
		m := loadMemory(s.dir)
		return map[string]any{"since": m.Since, "sweeps": m.Sweeps, "agents": m.Agents, "skills": m.Skills, "places": m.Places, "sites": m.Sites, "fixed": m.Fixed, "answers": len(m.Answers)}, nil
	})
	post("/memory/forget", func(*http.Request) (any, error) { return true, forgetAll(s.dir) })
	post("/explain", func(r *http.Request) (any, error) { return s.ai.Explain(r.Context(), quickSweep(s.p, s.dir)) })
	post("/skill/off", func(r *http.Request) (any, error) { return true, turnOff(s.p, s.dir, r.URL.Query().Get("where")) })
	post("/skill/on", func(r *http.Request) (any, error) { return true, turnOn(s.dir, r.URL.Query().Get("id")) })
	post("/download/link", func(r *http.Request) (any, error) {
		name, b, err := fetchDownload(r.Context(), r.URL.Query().Get("link"))
		if err != nil {
			return nil, err
		}
		return checkDownload(r.Context(), name, b), nil
	})
	post("/download/file", func(r *http.Request) (any, error) {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, fmt.Errorf("that file is too large to check here")
		}
		return checkDownload(r.Context(), filepath.Base(r.URL.Query().Get("name")), b), nil
	})
	post("/sweep", func(*http.Request) (any, error) {
		rep := quickSweep(s.p, s.dir)
		learn(s.dir, s.p, rep)
		return rep, saveJSON(filepath.Join(s.dir, "last-sweep.json"), rep)
	})
	post("/home", func(*http.Request) (any, error) {
		sw, _ := loadReport(filepath.Join(s.dir, "last-sweep.json"))
		full, _ := loadReport(filepath.Join(s.dir, "last-report.json"))
		return map[string]any{"sweep": sw, "full": full, "auto": !loadSettings(s.dir).AutoSweepOff, "version": Version}, nil
	})
	post("/auto", func(r *http.Request) (any, error) {
		return true, saveJSON(filepath.Join(s.dir, "settings.json"), Settings{AutoSweepOff: r.URL.Query().Get("on") == "no"})
	})
	post("/trust", func(*http.Request) (any, error) {
		return true, saveJSON(filepath.Join(s.dir, "trusted.json"), takeSnapshot(s.p))
	})
	post("/manager", func(*http.Request) (any, error) { return s.mgr.view() })
	post("/manager/start", func(*http.Request) (any, error) { return s.mgr.start() })
	post("/manager/add", func(r *http.Request) (any, error) { return s.mgr.add(r.Body) })
	post("/manager/prove", func(r *http.Request) (any, error) {
		name, err := s.mgr.prove(r.Body)
		if err == nil {
			err = s.log(LogEntry{Time: time.Now(), Event: "manager device paired", Action: Action{Kind: "manager", To: name}})
		}
		return name, err
	})
	post("/manager/remove", func(r *http.Request) (any, error) { return true, s.mgr.remove(r.URL.Query().Get("id")) })
	post("/update", func(r *http.Request) (any, error) { return findUpdate(r.Context()) })
	post("/update/install", func(r *http.Request) (any, error) {
		if !s.busy.TryLock() {
			return nil, errors.New("wait for the checkup to finish first")
		}
		defer s.busy.Unlock()
		msg, err := updateNow(r.Context(), s.dir)
		if err == nil && msg == "" {
			msg = "Updated. The new version will open by itself in a moment, and you can close this page."
			s.fw.Lockdown(true)
			time.AfterFunc(500*time.Millisecond, s.quit)
		}
		return msg, err
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != s.host { // stops a website pretending to be this address
			http.Error(w, "not allowed", http.StatusForbidden)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func serve(p Places, dir string) error {
	fw, err := NewFirewall(siteFile(dir), diary(filepath.Join(dir, "diary.jsonl")))
	if err != nil {
		return err
	}
	pol, err := loadPolicy(dir)
	if err != nil {
		return err
	}
	fw.SetPolicy(pol)
	proxy, err := fw.listen()
	if err != nil {
		return err
	}
	ls, port, err := listenHere()
	if err != nil {
		return err
	}
	tok, err := newID()
	if err != nil {
		return err
	}
	log := diary(filepath.Join(dir, "diary.jsonl"))
	host := passkeyHome + ":" + port
	s := &server{token: tok, host: host, log: log, mgr: &Managers{file: managerFile(dir), origin: "http://" + host, open: map[string]challenge{}}, p: p, dir: dir, fw: fw, ai: NewHelper(dir)}
	s.quit = func() { os.Remove(sessionFile(dir)); os.Exit(0) }
	url := "http://" + s.host + "/#" + tok
	if err := saveJSON(sessionFile(dir), session{url, proxy}); err != nil {
		return err
	}
	fmt.Println("Open this on this computer only:", url)
	go show(url)
	go func() {
		if err := watch(p, dir, time.Minute, true); err != nil {
			fmt.Fprintln(os.Stderr, "background watch stopped:", err)
		}
	}()
	web := &http.Server{Handler: s.handler(), ReadHeaderTimeout: 5 * time.Second}
	stopped := make(chan error, len(ls))
	for _, l := range ls {
		go func() { stopped <- web.Serve(l) }()
	}
	return <-stopped
}

// listenHere opens a door for this computer only. "localhost" can mean either
// of two addresses, so both are held: otherwise another program could take the
// second one and pretend to be 9D Guard.
func listenHere() ([]net.Listener, string, error) {
	six := false
	if l, err := net.Listen("tcp", "[::1]:0"); err == nil {
		six = true
		l.Close()
	}
	for i := 0; i < 20; i++ {
		a, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return nil, "", err
		}
		_, port, _ := net.SplitHostPort(a.Addr().String())
		if !six {
			return []net.Listener{a}, port, nil
		}
		b, err := net.Listen("tcp", "[::1]:"+port)
		if err == nil {
			return []net.Listener{a, b}, port, nil
		}
		a.Close()
	}
	return nil, "", errors.New("could not open a door on this computer")
}
