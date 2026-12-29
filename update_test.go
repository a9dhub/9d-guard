package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestVersions(t *testing.T) {
	b, err := os.ReadFile("mac/Info.plist")
	if err != nil || !strings.Contains(string(b), "<key>CFBundleShortVersionString</key><string>"+Version+"</string>") {
		t.Error("mac/Info.plist and update.go disagree about the version")
	}
	for _, x := range [][2]string{{"0.3.1", "0.3.0"}, {"v0.10.0", "0.9.9"}, {"1", "0.9"}} {
		if !newer(x[0], x[1]) || newer(x[1], x[0]) {
			t.Error(x)
		}
	}
	if newer("0.3.0", "0.3") || newer("rubbish", "0.1") {
		t.Error("not newer")
	}
}

func TestFindUpdate(t *testing.T) {
	answer := ""
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, answer) }))
	defer s.Close()
	defer func(o string) { releaseInfo = o }(releaseInfo)
	releaseInfo = s.URL
	for a, want := range map[string]bool{
		`{"tag_name":"v99.0.0","assets":[{"name":"9D-Guard-Mac.zip","digest":"sha256:x","browser_download_url":"y"}]}`: true,
		`{"tag_name":"v99.0.0","assets":[]}`:                                                      false,
		`{"tag_name":"v0.0.1","assets":[{"name":"9D-Guard-Mac.zip","browser_download_url":"y"}]}`: false,
	} {
		answer = a
		if u, err := findUpdate(context.Background()); err != nil || u.Newer != want || u.CanDo {
			t.Error(a, u, err)
		}
	}
	answer = "oops"
	if _, err := findUpdate(context.Background()); err == nil {
		t.Error("read rubbish")
	}
}

func TestInstallUpdate(t *testing.T) {
	sum := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	d := t.TempDir()
	app := filepath.Join(d, "Applications", bundleName)
	make := func(at, id, version string) {
		os.MkdirAll(filepath.Join(at, "Contents/MacOS"), 0o755)
		os.WriteFile(filepath.Join(at, "Contents/Info.plist"), []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>`+id+`</string><key>CFBundleExecutable</key><string>x</string><key>CFBundleShortVersionString</key><string>`+version+`</string></dict></plist>`), 0o644)
		b, _ := os.ReadFile("/bin/echo")
		os.WriteFile(filepath.Join(at, "Contents/MacOS/x"), b, 0o755)
	}
	make(app, bundleID, "1.0")
	keep := filepath.Join(d, "keep")
	os.MkdirAll(keep, 0o700)
	version := func() string {
		b, _ := os.ReadFile(filepath.Join(app, "Contents/Info.plist"))
		_, s, _ := strings.Cut(string(b), "ShortVersionString</key><string>")
		s, _, _ = strings.Cut(s, "<")
		return s
	}
	if installUpdate([]byte("not it"), strings.Repeat("0", 64), app, keep, "2.0") == nil || installUpdate([]byte("x"), "", app, keep, "2.0") == nil {
		t.Fatal("installed a download that doesn't match")
	}
	if junk := []byte("not a zip"); installUpdate(junk, sum(junk), app, keep, "2.0") == nil {
		t.Fatal("installed rubbish")
	}
	if runtime.GOOS != "darwin" {
		t.Skip("the swap itself needs a Mac")
	}
	pack := func(id, v string, sign bool) []byte {
		w := t.TempDir()
		a := filepath.Join(w, bundleName)
		make(a, id, v)
		if out, err := exec.Command("/usr/bin/codesign", "--force", "--sign", "-", a).CombinedOutput(); err != nil {
			t.Fatal(string(out))
		}
		if !sign { // changed after it was sealed
			os.WriteFile(filepath.Join(a, "Contents/Info.plist"), []byte("changed"), 0o644)
		}
		z := filepath.Join(w, "a.zip")
		if out, err := exec.Command("/usr/bin/ditto", "-c", "-k", "--keepParent", a, z).CombinedOutput(); err != nil {
			t.Fatal(string(out))
		}
		b, _ := os.ReadFile(z)
		return b
	}
	for name, b := range map[string][]byte{"another app": pack("com.other", "2.0", true), "wrong version": pack(bundleID, "1.5", true), "damaged": pack(bundleID, "2.0", false)} {
		if installUpdate(b, sum(b), app, keep, "2.0") == nil || version() != "1.0" {
			t.Fatal("installed", name)
		}
	}
	b := pack(bundleID, "2.0", true)
	if err := installUpdate(b, sum(b), app, keep, "2.0"); err != nil || version() != "2.0" {
		t.Fatal(err, version())
	}
	if _, err := os.Stat(filepath.Join(keep, "previous-version.app/Contents/Info.plist")); err != nil {
		t.Error("the old version was not kept")
	}
	if l, _ := os.ReadDir(filepath.Dir(app)); len(l) != 1 {
		t.Error("left something behind", l)
	}
}
