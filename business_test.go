package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCustomerData(t *testing.T) {
	for _, s := range []string{"card 4242 4242 4242 4242 ok", "3782-822463-10005", "GB82 WEST 1234 5698 7654 32"} {
		if !hasPayment(s) {
			t.Error("missed", s)
		}
	}
	for _, s := range []string{"4242 4242 4242 4241", "order 1234567890123456", "GB82 WEST 1234 5698 7654 33", "2026-12-28 01:30:00"} {
		if hasPayment(s) {
			t.Error("false alarm", s)
		}
	}
	list := ""
	for i := 0; i < 25; i++ {
		list += fmt.Sprintf("c%d@example.com\n", i)
	}
	if len(customerData(list)) != 1 || len(customerData("a@example.com")) != 0 {
		t.Error("email list")
	}
	g, _ := box(t)
	d := g.Request(Action{Kind: "send_email", To: "x", Body: "4242 4242 4242 4242"})
	if d.Verdict != Ask || !strings.Contains(strings.Join(d.Reasons, " "), "customer") {
		t.Error(d)
	}
}

func TestPolicyOnSites(t *testing.T) {
	f, _, _ := fwTest(t)
	f.wait = 20 * time.Millisecond
	p, err := readPolicy([]byte(`{"allowSites":[" Shop.example "],"blockSites":["bad.example"]}`))
	if err != nil {
		t.Fatal(err)
	}
	f.SetPolicy(p)
	f.rules["bad.example"] = RuleAllow // the business rule wins
	ctx := context.Background()
	if !f.permit(ctx, "shop.example", "443") || f.permit(ctx, "bad.example", "443") {
		t.Fatal("policy ignored")
	}
	p.OnlyListedSites = true
	f.SetPolicy(p)
	f.once["other.example"] = true
	if f.permit(ctx, "other.example", "443") || !f.permit(ctx, "shop.example", "443") {
		t.Fatal("only listed sites ignored")
	}
	for _, bad := range []string{"nope", `{"surprise":1}`, `{"allowSites":["https://x/y"]}`} {
		if _, err := readPolicy([]byte(bad)); err == nil {
			t.Error("accepted", bad)
		}
	}
}

func TestApprovedSkills(t *testing.T) {
	h := t.TempDir()
	sk := filepath.Join(h, ".hermes/skills/x")
	os.MkdirAll(sk, 0o700)
	os.WriteFile(filepath.Join(sk, "SKILL.md"), []byte("hello"), 0o600)
	pol := Policy{OnlyApprovedSkills: true, ApprovedSkills: map[string]string{}}
	see := func() Status {
		inv := inventory(defaultPlaces(h))
		pol.mark(&inv)
		return inv.Skills[0].Status
	}
	if see() != Look {
		t.Fatal("unapproved skill passed")
	}
	pol.ApprovedSkills[fingerprint(sk)] = "x"
	if see() != Good {
		t.Fatal("approved skill flagged")
	}
	os.WriteFile(filepath.Join(sk, "SKILL.md"), []byte("hello!"), 0o600)
	if see() != Look {
		t.Fatal("changed skill still approved")
	}
	html, err := businessReport(defaultPlaces(h), h, Policy{Business: "<script>x"})
	if err != nil || strings.Contains(html, "<script>") || !strings.Contains(html, "Rules in force") {
		t.Fatal(err)
	}
}
