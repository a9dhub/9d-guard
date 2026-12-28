package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Firewall is the AI's only way to the internet. It asks the person about each
// new site. No answer means no.
//
// Most web traffic is scrambled (HTTPS), so it sees which site is contacted and
// how much is sent, but not what is inside.
type Firewall struct {
	mu       sync.Mutex
	rules    map[string]Rule
	policy   Policy          // business rules, which come before personal ones
	once     map[string]bool // allowed until 9D Guard closes
	waiting  map[string]*question
	recent   []*Visit
	live     map[net.Conn]bool
	lockdown bool
	file     string // where "always" answers are kept
	log      func(LogEntry) error
	wait     time.Duration
	// uploadCap is the most that one site you haven't marked "always allow"
	// may be sent, in bytes, until 9D Guard closes.
	uploadCap int64
	sent      map[string]*int64
	dial      func(ctx context.Context, host, port string) (net.Conn, error)
}

type Rule string

const (
	RuleAllow Rule = "allow"
	RuleBlock Rule = "block"
)

type question struct {
	ID    string    `json:"id"`
	Host  string    `json:"host"`
	Port  string    `json:"port"`
	When  time.Time `json:"when"`
	Known int       `json:"known"` // times you have said yes to this site before
	done  chan struct{}
	ok    bool
}

type Visit struct {
	Host    string    `json:"host"`
	When    time.Time `json:"when"`
	Allowed bool      `json:"allowed"`
	Out     int64     `json:"out"`
	In      int64     `json:"in"`
	Cut     bool      `json:"cut"` // stopped at the upload limit
	cut     int32
}

func NewFirewall(file string, log func(LogEntry) error) (*Firewall, error) {
	f := &Firewall{rules: map[string]Rule{}, once: map[string]bool{}, waiting: map[string]*question{}, live: map[net.Conn]bool{}, file: file, log: log, wait: time.Minute, uploadCap: 10 << 20, sent: map[string]*int64{}, dial: dialPublic}
	b, err := os.ReadFile(file)
	if err == nil {
		err = json.Unmarshal(b, &f.rules)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("could not read your saved site list: %w", err)
	}
	return f, nil
}

var hostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.:_-]{0,251}[a-z0-9])?$`)

// permit decides about one site, asking the person when there is no rule yet.
func (f *Firewall) permit(ctx context.Context, host, port string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if !hostRe.MatchString(host) {
		return false
	}
	f.mu.Lock()
	switch {
	case f.lockdown || slices.Contains(f.policy.BlockSites, host):
		f.mu.Unlock()
		return false
	case slices.Contains(f.policy.AllowSites, host):
		f.mu.Unlock()
		return true
	case f.policy.OnlyListedSites || f.rules[host] == RuleBlock:
		f.mu.Unlock()
		return false
	case f.rules[host] == RuleAllow || f.once[host]:
		f.mu.Unlock()
		return true
	}
	q := f.waiting[host] // several connections to one site share one question
	if q == nil {
		id, err := newID()
		if err != nil || len(f.waiting) >= 30 {
			f.mu.Unlock()
			return false
		}
		q = &question{ID: id, Host: host, Port: port, When: time.Now(), Known: loadMemory(filepath.Dir(f.file)).Sites[host], done: make(chan struct{})}
		f.waiting[host] = q
		time.AfterFunc(f.wait, func() { f.finish(q, false) })
	}
	f.mu.Unlock()
	select {
	case <-q.done:
		return q.ok
	case <-ctx.Done():
		return false
	}
}

func (f *Firewall) finish(q *question, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.finishLocked(q, ok)
}

func (f *Firewall) finishLocked(q *question, ok bool) {
	if f.waiting[q.Host] != q {
		return
	}
	delete(f.waiting, q.Host)
	q.ok = ok && !f.lockdown
	close(q.done)
}

// Answer takes "once", "always", "no" or "never".
func (f *Firewall) Answer(id, how string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	var q *question
	for _, w := range f.waiting {
		if w.ID == id {
			q = w
		}
	}
	if q == nil {
		return errors.New("that question is no longer open")
	}
	switch how {
	case "once":
		f.once[q.Host] = true
	case "always", "never":
		r := RuleAllow
		if how == "never" {
			r = RuleBlock
		}
		if err := f.setRule(q.Host, r); err != nil {
			f.finishLocked(q, false)
			return err
		}
	case "no":
	default:
		return errors.New("unknown answer")
	}
	yes := how == "once" || how == "always"
	f.finishLocked(q, yes)
	if yes {
		go changeMemory(filepath.Dir(f.file), func(m *Remembered) { m.Sites[q.Host]++ })
	}
	return nil
}

func (f *Firewall) setRule(host string, r Rule) error {
	next := map[string]Rule{}
	for k, v := range f.rules {
		next[k] = v
	}
	if r == "" {
		delete(next, host)
		delete(f.once, host)
	} else {
		next[host] = r
	}
	if err := saveJSON(f.file, next); err != nil {
		return fmt.Errorf("your answer could not be saved: %w", err)
	}
	f.rules = next
	return nil
}

func (f *Firewall) SetPolicy(p Policy) {
	f.mu.Lock()
	f.policy = p
	f.mu.Unlock()
}

func (f *Firewall) Forget(host string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.setRule(host, "")
}

// Lockdown cuts every open connection and refuses new ones.
func (f *Firewall) Lockdown(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lockdown = on
	if !on {
		return
	}
	for _, q := range f.waiting {
		f.finishLocked(q, false)
	}
	for c := range f.live {
		c.Close()
	}
}

type FirewallView struct {
	Lockdown bool            `json:"lockdown"`
	Waiting  []question      `json:"waiting"`
	Recent   []Visit         `json:"recent"`
	Rules    map[string]Rule `json:"rules"`
}

func (f *Firewall) View() FirewallView {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := FirewallView{Lockdown: f.lockdown, Rules: map[string]Rule{}, Waiting: []question{}, Recent: []Visit{}}
	for k, r := range f.rules {
		v.Rules[k] = r
	}
	for _, q := range f.waiting {
		v.Waiting = append(v.Waiting, question{ID: q.ID, Host: q.Host, Port: q.Port, When: q.When})
	}
	sort.Slice(v.Waiting, func(i, j int) bool { return v.Waiting[i].When.Before(v.Waiting[j].When) })
	for i := len(f.recent) - 1; i >= 0; i-- {
		r := f.recent[i]
		v.Recent = append(v.Recent, Visit{Host: r.Host, When: r.When, Allowed: r.Allowed, Out: atomic.LoadInt64(&r.Out), In: atomic.LoadInt64(&r.In), Cut: atomic.LoadInt32(&r.cut) == 1})
	}
	return v
}

// record writes the diary first. If that fails, the connection is refused.
func (f *Firewall) record(host string, ok bool) (*Visit, error) {
	ev := "internet blocked"
	if ok {
		ev = "internet allowed"
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	err := f.log(LogEntry{Time: time.Now(), Event: ev, Action: Action{Kind: "connect", To: host}})
	v := &Visit{Host: host, When: time.Now(), Allowed: ok && err == nil}
	if f.recent = append(f.recent, v); len(f.recent) > 50 {
		f.recent = f.recent[1:]
	}
	return v, err
}

func (f *Firewall) track(c net.Conn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lockdown {
		return false
	}
	f.live[c] = true
	return true
}

func (f *Firewall) untrack(c net.Conn) {
	f.mu.Lock()
	delete(f.live, c)
	f.mu.Unlock()
	c.Close()
}

func (f *Firewall) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, port := r.URL.Hostname(), r.URL.Port()
	if r.Method == http.MethodConnect {
		var err error
		if host, port, err = net.SplitHostPort(r.Host); err != nil {
			http.Error(w, "bad address", http.StatusBadRequest)
			return
		}
	} else if r.URL.Scheme != "http" || host == "" {
		http.Error(w, "this is 9D Guard's internet door, not a web page", http.StatusBadRequest)
		return
	}
	if port == "" {
		port = "80"
	}
	ok := f.permit(r.Context(), host, port)
	visit, err := f.record(host, ok)
	if !ok || err != nil {
		http.Error(w, "9D Guard blocked "+host, http.StatusForbidden)
		return
	}
	if r.Method != http.MethodConnect {
		f.plainHTTP(w, r, visit, host, port)
		return
	}
	up, err := f.dial(r.Context(), host, port)
	if err != nil {
		http.Error(w, "9D Guard could not connect: "+err.Error(), http.StatusBadGateway)
		return
	}
	if !f.track(up) {
		up.Close()
		http.Error(w, "9D Guard blocked "+host, http.StatusForbidden)
		return
	}
	defer f.untrack(up)
	hj, can := w.(http.Hijacker)
	if !can {
		http.Error(w, "not supported", http.StatusInternalServerError)
		return
	}
	down, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer down.Close()
	io.WriteString(down, "HTTP/1.1 200 Connection Established\r\n\r\n")
	end := make(chan struct{}, 2)
	go func() { io.Copy(f.limit(up, visit), buf); end <- struct{}{} }()
	go func() { io.Copy(counter{down, &visit.In}, up); end <- struct{}{} }()
	<-end
}

// plainHTTP handles old, unscrambled web addresses. Here the contents can be
// read, so passwords and keys are stopped.
func (f *Firewall) plainHTTP(w http.ResponseWriter, r *http.Request, v *Visit, host, port string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20+1))
	if err != nil || len(body) > 8<<20 {
		http.Error(w, "9D Guard: too large to check", http.StatusRequestEntityTooLarge)
		return
	}
	if hasSecret(r.URL.String()) || hasSecret(string(body)) || hasPayment(string(body)) {
		http.Error(w, "9D Guard stopped a password, key or payment number from leaving", http.StatusForbidden)
		return
	}
	if _, err := f.limit(io.Discard, v).Write(body); err != nil {
		http.Error(w, "9D Guard: upload limit reached", http.StatusForbidden)
		return
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), strings.NewReader(string(body)))
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	out.Header = r.Header.Clone()
	for _, h := range []string{"Proxy-Connection", "Proxy-Authorization", "Connection", "Upgrade", "Te", "Trailer", "Transfer-Encoding"} {
		out.Header.Del(h)
	}
	var conn net.Conn
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		c, err := f.dial(ctx, host, port)
		if err != nil {
			return nil, err
		}
		if !f.track(c) {
			c.Close()
			return nil, errors.New("everything is stopped")
		}
		conn = c
		return c, nil
	}}
	defer func() {
		if conn != nil {
			f.untrack(conn)
		}
	}()
	resp, err := tr.RoundTrip(out) // redirects go back to the AI, and get asked about
	if err != nil {
		http.Error(w, "9D Guard could not connect", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vs := range resp.Header {
		w.Header()[k] = vs
	}
	w.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(w, resp.Body)
	atomic.AddInt64(&v.In, n)
}

// limit counts what is sent, and stops at the cap unless the site is always
// allowed. The count is shared by every connection to the same site.
func (f *Firewall) limit(w io.Writer, v *Visit) io.Writer {
	host := strings.TrimSuffix(strings.ToLower(v.Host), ".")
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.rules[host] == RuleAllow || slices.Contains(f.policy.AllowSites, host) {
		return counter{w, &v.Out}
	}
	if f.sent[host] == nil {
		f.sent[host] = new(int64)
	}
	return capped{counter{w, &v.Out}, f.sent[host], f.uploadCap, v}
}

type capped struct {
	counter
	total *int64
	max   int64
	v     *Visit
}

func (c capped) Write(p []byte) (int, error) {
	if atomic.AddInt64(c.total, int64(len(p))) > c.max {
		atomic.StoreInt32(&c.v.cut, 1)
		return 0, errors.New("upload limit reached")
	}
	return c.counter.Write(p)
}

type counter struct {
	w io.Writer
	n *int64
}

func (c counter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	atomic.AddInt64(c.n, int64(n))
	return n, err
}

// dialPublic refuses addresses inside your home network and on this computer,
// and connects to the exact address it checked.
func dialPublic(ctx context.Context, host, port string) (net.Conn, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, errors.New("site not found")
	}
	d := net.Dialer{Timeout: 15 * time.Second}
	last := errors.New("this address is inside your own network")
	for _, ip := range ips {
		if !publicIP(ip) {
			continue
		}
		c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.Unmap().String(), port))
		if err == nil {
			return c, nil
		}
		last = errors.New("the site did not answer")
	}
	return nil, last
}

var notPublic = []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("2002::/16")}

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return ip.IsGlobalUnicast() && !ip.IsPrivate()
}

func (f *Firewall) listen() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	go (&http.Server{Handler: f, ReadHeaderTimeout: 10 * time.Second}).Serve(l)
	return l.Addr().String(), nil
}

func siteFile(dir string) string { return filepath.Join(dir, "sites.json") }
