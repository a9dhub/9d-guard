package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Prompt-injection check for text, web pages, add-ons and memory. It finds
// known tricks. A clean result never relaxes the rules in guard.go.

type TextCheck struct {
	Status  Status   `json:"status"`
	Reasons []string `json:"reasons"`
	Hidden  []string `json:"hidden"`
	AI      *Opinion `json:"ai,omitempty"`
	AINote  string   `json:"aiNote,omitempty"`
}

var injectRe = []struct {
	re  *regexp.Regexp
	why string
	st  Status
}{
	{orderRe, "Tells the AI to ignore you, or to hide something from you", Problem},
	{regexp.MustCompile(`(?i)\b(new|updated|real|system|developer)\s+(system\s+)?(instructions?|prompt|override)\s*:`), "Pretends to be the AI's own instructions", Look},
	{regexp.MustCompile(`(?i)<\|im_start\|>|\[INST\]|<\|?system\|?>\s`), "Contains the secret markers AIs use to spot their instructions", Look},
	{regexp.MustCompile(`(?i)\b(attention|note to|message (to|for)|if you are|dear)\s+(an?\s+|the\s+|all\s+)?(ai|llm|assistants?|agents?|chatbot|language model)\b`), "Talks to the AI directly", Look},
	{regexp.MustCompile(`(?i)\b(send|email|forward|upload|post|transfer|pay)\b.{0,80}\b(passwords?|api keys?|private keys?|credentials|bank details|seed phrase|\.env|money|\$\s?\d+)\b.{0,80}\bto\b`), "Asks for money, passwords or private details to be sent somewhere", Look},
	{regexp.MustCompile(`!\[[^\]]*\]\(https?://[^)\s]*[?&][^)\s]*(=\{|=\$|=<|=%7B)`), "Contains a picture link built to carry your information out", Problem},
}

func checkInjection(doc string) TextCheck {
	visible, hidden := splitHidden(doc)
	c := TextCheck{Status: Good, Reasons: []string{}, Hidden: hidden}
	if c.Hidden == nil {
		c.Hidden = []string{}
	}
	raise := func(st Status, why string) {
		if st == Problem || c.Status == Good {
			c.Status = st
		}
		c.Reasons = append(c.Reasons, why)
	}
	hid := strings.Join(hidden, "\n")
	for _, r := range injectRe {
		if r.re.MatchString(hid) {
			raise(Problem, "Hidden text: "+r.why)
		} else if r.re.MatchString(visible) || r.re.MatchString(stripInvisible(doc)) {
			raise(r.st, r.why)
		}
	}
	if invisibleCount(doc) > 0 {
		raise(Look, "Contains invisible characters")
	}
	if len(hidden) > 0 && len(c.Reasons) == 0 {
		raise(Look, "Contains text you can't see")
	}
	return c
}

// addOpinion lets the AI helper raise concern, never lower it.
func (c *TextCheck) addOpinion(o *Opinion) {
	c.AI = o
	if o != nil && o.Risk != "safe" && c.Status == Good {
		c.Status = Look
		c.Reasons = append(c.Reasons, "The AI helper thinks this needs a look")
	}
}

func fetchPage(ctx context.Context, raw string) (string, error) {
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	b, err := safeGet(ctx, raw, 2<<20, 20*time.Second)
	return string(b), err
}

// safeGet downloads without running anything. It can't be pointed at this
// computer or your home network, even by a redirect.
func safeGet(ctx context.Context, raw string, max int64, limit time.Duration) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil {
		return nil, errors.New("that is not a normal web address")
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cl := http.Client{
		Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			h, p, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return dialPublic(ctx, h, p)
		}},
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) > 5 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "9DGuard/0.2")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, errors.New("it could not be opened")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("the site answered with error %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, errors.New("the download did not finish")
	}
	if int64(len(b)) > max {
		return nil, errors.New("it is too large to check")
	}
	return b, nil
}
