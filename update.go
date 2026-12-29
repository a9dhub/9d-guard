package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Version must match mac/Info.plist; a test checks that it does.
const Version = "0.3.0"

const (
	releasePage = "https://github.com/a9dhub/9d-guard/releases/latest"
	bundleName  = "9D Guard.app"
	bundleID    = "com.a9dhub.9d-guard"
	appZip      = "9D-Guard-Mac.zip"
	maxApp      = 200 << 20
)

// A variable only so that tests can use a pretend GitHub.
var releaseInfo = "https://api.github.com/repos/a9dhub/9d-guard/releases/latest"

type Update struct {
	Have   string `json:"have"`
	Latest string `json:"latest"`
	Newer  bool   `json:"newer"`
	CanDo  bool   `json:"canDo"` // this copy can replace itself
	Page   string `json:"page"`
	Notes  string `json:"notes,omitempty"`
	link   string
	sum    string
}

// newer compares versions such as 0.10.1 and 0.9.
func newer(a, b string) bool {
	x, y := strings.Split(strings.TrimPrefix(a, "v"), "."), strings.Split(strings.TrimPrefix(b, "v"), ".")
	for i := 0; i < len(x) || i < len(y); i++ {
		n := [2]int{}
		for j, p := range [][]string{x, y} {
			if i < len(p) {
				v, err := strconv.Atoi(p[i])
				if err != nil {
					return false
				}
				n[j] = v
			}
		}
		if n[0] != n[1] {
			return n[0] > n[1]
		}
	}
	return false
}

func findUpdate(ctx context.Context) (*Update, error) {
	b, err := getAll(ctx, releaseInfo, 4<<20, 15*time.Second)
	if err != nil {
		return nil, errors.New("could not reach GitHub to look for a new version")
	}
	var r struct {
		Tag    string `json:"tag_name"`
		Body   string
		Assets []struct {
			Name   string
			Digest string
			Link   string `json:"browser_download_url"`
		}
	}
	if json.Unmarshal(b, &r) != nil || r.Tag == "" {
		return nil, errors.New("GitHub's answer could not be read")
	}
	u := &Update{Have: Version, Latest: strings.TrimPrefix(r.Tag, "v"), Page: releasePage, Notes: r.Body}
	for _, a := range r.Assets {
		if a.Name == appZip {
			u.link, u.sum = a.Link, strings.TrimPrefix(a.Digest, "sha256:")
		}
	}
	// A release with no app in it is nothing to update to.
	u.Newer = u.link != "" && newer(u.Latest, Version)
	app, err := thisApp()
	u.CanDo = err == nil && canReplace(app) && len(u.sum) == 64
	return u, nil
}

func getAll(ctx context.Context, link string, most int64, wait time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", link, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("error %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, most+1))
	if err == nil && int64(len(b)) > most {
		err = errors.New("too large")
	}
	return b, err
}

// thisApp is the .app this program is running from.
func thisApp() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		return "", err
	}
	i := strings.Index(exe, ".app/Contents/MacOS/")
	if runtime.GOOS != "darwin" || i < 0 {
		return "", errors.New("this copy isn't the Mac app, so download the new one instead")
	}
	return exe[:i+4], nil
}

func canReplace(app string) bool {
	if strings.Contains(app, "/AppTranslocation/") {
		return false // macOS is running it from a temporary read-only copy
	}
	f, err := os.CreateTemp(filepath.Dir(app), ".9d-guard-*")
	if err != nil {
		return false
	}
	f.Close()
	return os.Remove(f.Name()) == nil
}

// installUpdate checks the new app, then swaps it in. The old one is kept in
// dir until the next update.
func installUpdate(b []byte, sum, app, dir, want string) error {
	got := sha256.Sum256(b)
	if sum == "" || !strings.EqualFold(hex.EncodeToString(got[:]), sum) {
		return errors.New("the download doesn't match the one on GitHub, so it was not installed")
	}
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return errors.New("the download is damaged, so it was not installed")
	}
	total := uint64(0)
	for _, f := range z.File {
		total += f.UncompressedSize64
		if !strings.HasPrefix(f.Name, bundleName+"/") || !filepath.IsLocal(filepath.FromSlash(f.Name)) || f.Mode()&os.ModeSymlink != 0 || total > 2*maxApp {
			return errors.New("the download has something unexpected in it, so it was not installed")
		}
	}
	// Next to the app, so that the swap is a single step.
	stage, err := os.MkdirTemp(filepath.Dir(app), ".9d-guard-update-")
	if err != nil {
		return errors.New("9D Guard can't change the folder it is in. Move it to Applications first")
	}
	defer os.RemoveAll(stage)
	file := filepath.Join(stage, appZip)
	if err := os.WriteFile(file, b, 0o600); err != nil {
		return err
	}
	if _, err := run(2*time.Minute, "/usr/bin/ditto", "-x", "-k", file, stage); err != nil {
		return errors.New("the download could not be unpacked, so it was not installed")
	}
	fresh := filepath.Join(stage, bundleName)
	if _, err := run(time.Minute, "/usr/bin/codesign", "--verify", "--strict", fresh); err != nil {
		return errors.New("the new app is damaged, so it was not installed")
	}
	read := func(key string) string {
		s, _ := run(10*time.Second, "/usr/bin/plutil", "-extract", key, "raw", filepath.Join(fresh, "Contents/Info.plist"))
		return strings.TrimSpace(s)
	}
	if read("CFBundleIdentifier") != bundleID || read("CFBundleShortVersionString") != want {
		return errors.New("the download isn't the version it says it is, so it was not installed")
	}
	old := filepath.Join(stage, "old.app")
	if err := os.Rename(app, old); err != nil {
		return errors.New("the old app could not be moved, so nothing was changed")
	}
	if err := os.Rename(fresh, app); err != nil {
		if back := os.Rename(old, app); back != nil {
			return errors.New("the update failed. Download 9D Guard again from " + releasePage)
		}
		return errors.New("the new app could not be put in place, so the old one was put back")
	}
	keep := filepath.Join(dir, "previous-version.app")
	os.RemoveAll(keep)
	run(time.Minute, "/usr/bin/ditto", old, keep)
	return nil
}

func updateNow(ctx context.Context, dir string) (string, error) {
	u, err := findUpdate(ctx)
	if err != nil {
		return "", err
	}
	if !u.Newer {
		return "", errors.New("you already have the newest version")
	}
	app, err := thisApp()
	if err != nil {
		return "", err
	}
	if !u.CanDo {
		return "", errors.New("9D Guard can't replace itself where it is. Move it to Applications, open it from there and try again")
	}
	if !strings.HasPrefix(u.link, "https://github.com/a9dhub/9d-guard/releases/download/") {
		return "", errors.New("the download isn't from 9D Guard's own page, so it was not installed")
	}
	b, err := getAll(ctx, u.link, maxApp, 10*time.Minute)
	if err != nil {
		return "", errors.New("the new version could not be downloaded")
	}
	if err := installUpdate(b, u.sum, app, dir, u.Latest); err != nil {
		return "", err
	}
	// Opens the new version once this one has closed.
	c := exec.Command("/bin/sh", "-c", `sleep 2; exec /usr/bin/open -n "$1"`, "sh", app)
	detach(c)
	if err := c.Start(); err != nil {
		return "The new version is in place. Quit 9D Guard and open it again.", nil
	}
	c.Process.Release()
	return "", nil
}

func checkOwnVersion() []Finding {
	u, err := findUpdate(context.Background())
	switch {
	case err != nil:
		return []Finding{{"Updates", NotChecked, "Could not look for a new version of 9D Guard", "", "", ""}}
	case u.Newer:
		return []Finding{{"Updates", Look, "9D Guard " + u.Latest + " is out. You have " + Version, "", "Press Check for updates at the bottom of the page.", ""}}
	}
	return []Finding{{"Updates", Good, "9D Guard is up to date", "", "", ""}}
}
