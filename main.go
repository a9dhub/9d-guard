package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const usage = `9D Guard (early prototype)

  9dguard open                       open the app page (a double-click on the Mac app does this)
  9dguard run -- hermes              start an AI agent that can only reach the internet by asking you
  9dguard sweep                      quick sweep; everything except the virus scan
  9dguard checkup [--online] [--save]  full checkup; reads only, changes nothing
  9dguard check FILE-OR-LINK         look inside a skill, app or email before you use it
  9dguard skills                     diagnose the agents and skills you already have
  9dguard traffic                    which programs are connected to the internet now
  9dguard trust                      remember today's add-ons, memory and startup items as fine
  9dguard watch [--every 1m]         light background watch, plus a full checkup now and weekly

--online updates ClamAV's virus list and looks up the newest Ollama version.
Background watch does this too; turn it off with: 9dguard watch --online=false
`

func main() {
	if exe, err := os.Executable(); err == nil && len(os.Args) < 2 && strings.Contains(exe, ".app/Contents/MacOS/") {
		os.Args = append(os.Args, "open")
	}
	if len(os.Args) < 2 {
		fmt.Print(usage)
		return
	}
	if err := cli(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "9dguard:", err)
		os.Exit(1)
	}
}

func cli(cmd string, args []string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".9d-guard")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	p := defaultPlaces(home)
	if cmd == "run" {
		return runAgent(p, dir, args)
	}
	fl := flag.NewFlagSet(cmd, flag.ExitOnError)
	online := fl.Bool("online", cmd == "watch", "")
	save := fl.Bool("save", false, "")
	quiet := fl.Bool("quiet", false, "")
	every := fl.Duration("every", time.Minute, "")
	fl.Parse(args)
	switch cmd {
	case "checkup", "sweep":
		file := "last-report.json"
		var r Report
		if cmd == "sweep" {
			file = "last-sweep.json"
			r = quickSweep(p, dir)
		} else {
			r = fullCheckup(p, dir, *online)
		}
		if !*quiet {
			printReport(r)
		}
		if *save {
			learn(dir, p, r)
			if err := saveJSON(filepath.Join(dir, file), r); err != nil {
				return err
			}
		}
		if n := count(r, Problem); *quiet && n > 0 && cmd == "checkup" {
			notify(fmt.Sprintf("Full checkup finished: %d problem(s) to look at.", n))
		}
		return nil
	case "trust":
		s := takeSnapshot(p)
		if err := saveJSON(filepath.Join(dir, "trusted.json"), s); err != nil {
			return err
		}
		fmt.Printf("Remembered %d item(s). You'll be told if any of them change.\n", len(s))
		return nil
	case "watch":
		if *every < time.Second {
			return fmt.Errorf("--every must be at least 1s")
		}
		return watch(p, dir, *every, *online)
	case "version":
		fmt.Println(Version)
		return nil
	case "open":
		return openApp(dir)
	case "serve":
		return serve(p, dir)
	case "check":
		if fl.NArg() != 1 {
			return fmt.Errorf("say which file, for example: 9dguard check email.txt")
		}
		name := fl.Arg(0)
		b, err := os.ReadFile(name)
		if err != nil && strings.Contains(name, ".") && !strings.HasPrefix(name, "/") {
			name, b, err = fetchDownload(context.Background(), name)
		}
		if err != nil {
			return err
		}
		c := checkDownload(context.Background(), name, b)
		if c.Power != "" {
			c.Concerns = append(c.Concerns, c.Power)
		}
		fmt.Printf("[%s] %s, %d file(s)\n", c.Status, c.Name, c.Files)
		for _, x := range append(c.Concerns, c.Malware) {
			fmt.Println("  -", x)
		}
		if len(c.Can) > 0 {
			fmt.Println("  It seems able to:", strings.Join(c.Can, ", "))
		}
		return nil
	case "skills":
		inv := inventory(p)
		for _, a := range inv.Agents {
			fmt.Printf("%s: %d skill(s)\n", a.Name, a.Skills)
		}
		for _, s := range inv.Skills {
			fmt.Printf("[%s] %s (%s) %s\n", s.Status, s.Name, s.Agent, strings.Join(s.Can, ", "))
			for _, c := range s.Concerns {
				fmt.Println("  -", c)
			}
		}
		return nil
	case "traffic":
		ls, err := traffic()
		for _, l := range ls {
			fmt.Printf("%-10s %-12s %-20s %s port %s\n", l.Way, l.AI, l.Program, l.Remote, l.Port)
		}
		return err
	}
	fmt.Print(usage)
	return fmt.Errorf("unknown command %q", cmd)
}

func count(r Report, s Status) (n int) {
	for _, f := range r.Findings {
		if f.Status == s {
			n++
		}
	}
	return
}

func printReport(r Report) {
	for _, f := range r.Findings {
		fmt.Printf("%-12s %-20s %s\n", "["+string(f.Status)+"]", f.Area, f.Title)
		if f.Where != "" {
			fmt.Printf("%34s%s\n", "", f.Where)
		}
		if f.Do != "" {
			fmt.Printf("%34s> %s\n", "", f.Do)
		}
	}
	fmt.Printf("\n%d problem(s), %d to look at, %d not checked. Took %s.\nThis finds known warning signs. It can't prove a computer is clean.\n", count(r, Problem), count(r, Look), count(r, NotChecked), r.Took)
}
