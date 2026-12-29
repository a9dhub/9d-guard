package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// session lets a second start find the one already running.
type session struct {
	URL   string `json:"url"`
	Proxy string `json:"proxy"`
}

func sessionFile(dir string) string { return filepath.Join(dir, "session.json") }

func running(dir string) (session, bool) {
	var s session
	b, err := os.ReadFile(sessionFile(dir))
	if err != nil || json.Unmarshal(b, &s) != nil || !strings.HasPrefix(s.URL, "http://"+passkeyHome+":") {
		return s, false
	}
	base, tok, ok := strings.Cut(s.URL, "#")
	if !ok {
		return s, false
	}
	req, err := http.NewRequest("POST", base+"alive", nil)
	if err != nil {
		return s, false
	}
	req.Header.Set("X-9D-Token", tok)
	c := http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	r, err := c.Do(req)
	if err != nil {
		return s, false
	}
	r.Body.Close()
	return s, r.StatusCode == 200
}

// Local AI models the boxed agent may still talk to on this computer.
var modelPorts = []string{"11434", "1234", "8080"}

// macBox is the rule sheet for the Mac's own sandbox. The agent, and anything
// it starts, can reach only 9D Guard's door and local AI models. It also can't
// read or change 9D Guard's own files.
func macBox(proxy, dir string) (string, error) {
	if strings.ContainsAny(dir+proxy, "\"\\\n") {
		return "", errors.New("your home folder's name has a character 9D Guard can't use safely")
	}
	_, port, _ := strings.Cut(proxy, ":")
	var b strings.Builder
	b.WriteString("(version 1)\n(allow default)\n(deny network-outbound)\n")
	for _, p := range append([]string{port}, modelPorts...) {
		fmt.Fprintf(&b, "(allow network-outbound (remote ip \"localhost:%s\"))\n", p)
	}
	// Nothing outside this computer can connect in to the agent.
	b.WriteString("(deny network-inbound)\n(allow network-inbound (local ip \"localhost:*\"))\n")
	fmt.Fprintf(&b, "(deny file-read* file-write* (subpath \"%s\"))\n", dir)
	return b.String(), nil
}

func boxed(proxy, dir string, args []string) (*exec.Cmd, bool, error) {
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, false, err
	}
	locked := false
	if runtime.GOOS == "darwin" {
		rules, err := macBox(proxy, real)
		if err != nil {
			return nil, false, err
		}
		args = append([]string{"/usr/bin/sandbox-exec", "-p", rules}, args...)
		locked = true
	}
	c := exec.Command(args[0], args[1:]...)
	drop := map[string]bool{"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true}
	for _, e := range os.Environ() {
		if k, _, _ := strings.Cut(e, "="); !drop[strings.ToUpper(k)] {
			c.Env = append(c.Env, e)
		}
	}
	for k := range drop {
		v := "http://" + proxy
		if k == "NO_PROXY" {
			v = "localhost,127.0.0.1,::1"
		}
		c.Env = append(c.Env, k+"="+v, strings.ToLower(k)+"="+v)
	}
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	return c, locked, nil
}

func runAgent(p Places, dir string, args []string) error {
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	if len(args) == 0 {
		return errors.New("say what to run, for example: 9dguard run -- hermes")
	}
	s, ok := running(dir)
	if !ok {
		if err := startDetached(); err != nil {
			return err
		}
		for i := 0; i < 50 && !ok; i++ {
			time.Sleep(100 * time.Millisecond)
			s, ok = running(dir)
		}
		if !ok {
			return errors.New("9D Guard did not start, so the AI was not started either")
		}
	}
	c, locked, err := boxed(s.Proxy, dir, args)
	if err != nil {
		return err
	}
	if locked {
		fmt.Println("9D Guard: this AI can only reach the internet by asking you.")
	} else {
		fmt.Println("9D Guard: WARNING. On this system the AI is only asked to use the guard. It could go around it.")
	}
	return c.Run()
}

// startDetached runs the page and firewall as its own process.
func startDetached() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	c := exec.Command(self, "serve")
	detach(c)
	if err := c.Start(); err != nil {
		return err
	}
	return c.Process.Release()
}

func show(url string) {
	if runtime.GOOS == "darwin" {
		exec.Command("/usr/bin/open", url).Run()
	}
}

// openApp is what a double-click does.
func openApp(dir string) error {
	if s, ok := running(dir); ok {
		show(s.URL)
		fmt.Println("Already running:", s.URL)
		return nil
	}
	return startDetached()
}

// startHermes opens Hermes in a Terminal window, inside the box.
func startHermes(dir string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("this button works on a Mac")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if strings.ContainsAny(self, "'\n") {
		return errors.New("move 9D Guard to your Applications folder first")
	}
	file := filepath.Join(dir, "Hermes with 9D Guard.command")
	script := "#!/bin/zsh -l\n'" + self + "' run -- hermes\n"
	if err := os.WriteFile(file, []byte(script), 0o700); err != nil {
		return err
	}
	return exec.Command("/usr/bin/open", "-a", "Terminal", file).Run()
}
