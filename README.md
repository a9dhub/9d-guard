# 9D Guard

Keeps you in control of the AI agents on your own computer, and checks the
skills, packages and prompts you get from other people before your AI uses them.

**Early test version.** Keep your other protection on. It finds known warning
signs, and can't prove a computer is clean.

## What works, and what doesn't yet

| | |
|---|---|
| Check a skill, package, file or link before you install it | Working |
| Diagnose the agents and skills you already have, turn one off, turn it back on | Working |
| Check a prompt, email or web page for hidden orders | Working |
| Quick sweep in seconds for password stealers, fake installers, hidden startup programs, remote control and crypto miners | Working |
| Quick sweep by itself when the computer is quiet | Working |
| Full checkup with a virus scan (needs the free ClamAV) | Working |
| Start Hermes so it must ask before reaching each new site | Working in tests on real Macs, not yet tried with real Hermes |
| Business rules file, approved skills, safety report | Working |
| Manager lock: only devices you pair can say yes, by fingerprint, face or passcode | Beta: tested with a pretend device, not yet with real Touch ID or a phone |
| Update button | Working in tests, from 0.3.0 onwards |
| AI helper that explains problems (needs Ollama, LM Studio or llama.cpp) | Beta: 19 of 20 test messages right with a 7B model, 17 of 20 with a 1.5B one |
| Email guard | Demo, with a pretend AI |
| Guarding a real inbox, managing many computers, rules staff can't change | Coming soon |

## Get it on a Mac

**The easy way**

1. Download `9D-Guard-Mac.zip` from the newest entry on the [Releases page](https://github.com/a9dhub/9d-guard/releases).
2. Double-click the zip, then move **9D Guard** to Applications.
3. Open it. The first time, your Mac will say it can't check the app, because it
   isn't registered with Apple yet. Go to System Settings, Privacy & Security,
   and choose **Open Anyway**. Only do this for a copy from this page.

The app opens as a page in your browser. To close it, use **Quit 9D Guard**.

**Updating:** press **Check for updates** at the bottom of the page. Versions
before 0.3.0 don't have that button, so download the new zip once and let it
replace the old app. Your settings are kept. Older versions stay on the Releases
page.

**With Terminal** (needs [Go](https://go.dev/dl/), builds it from this code)

    git clone https://github.com/a9dhub/9d-guard.git
    cd 9d-guard
    go build -o 9dguard .
    ./9dguard open

Other commands: `sweep`, `checkup`, `skills`, `check FILE-OR-LINK`, `traffic`,
and `run -- hermes`. Run `./9dguard` to list them.

**Virus scan:** `brew install clamav`, then follow Homebrew's note about
`freshclam.conf`. Without it, malware shows as "not checked", never as clean.

## How it stays safe

- **Fixed rules decide, not an AI.** The AI helper can raise a concern or explain
  one. It can't approve, lower a warning, or run a fix.
- **The helper's memory can't be planted.** It learns which agents, trouble spots
  and sites are usual on your computer, and stays on it. Only the fixed checks and
  your own answers write to it. You can see it and clear it on the Home page.
- **The manager lock** uses passkeys. Each paired device makes its own secret key
  and never hands it over, and each yes is good for one exact action, once.
  Saying no never needs the manager.
- **Updates are checked** against the fingerprint GitHub publishes for that
  release before they are installed, and the old version is kept.
- **No answer means no.** If the diary can't be written, connections are refused.
- **On a Mac, the AI runs in a locked box** (Apple's `sandbox-exec`). It can reach
  only 9D Guard's door and local AI models, and can't read 9D Guard's files.
- **What it sends out:** links and sites you ask it to check, the names of
  packages a skill installs (to npm or PyPI), and update checks (ClamAV, GitHub),
  which also run by themselves with the weekly checkup.
  There is no 9D Guard server.

## Known limits

- Only an AI started from 9D Guard is guarded. One that is already running isn't.
- It sees which site is contacted and how much is sent, not what is inside HTTPS.
  Data can still leave through a site you allow.
- The AI can still read your files, and could ask another app already open on
  your Mac to do something for it.
- It is not a live virus scanner, and Excel, Word and PDF files are not searched
  for customer details.
- The manager lock covers 9D Guard's own page. Someone who can change files on the
  computer, or an AI that wasn't started through 9D Guard, could still change its
  settings files.
- **Lost every paired device?** Quit 9D Guard, delete `managers.json` in the hidden
  `.9d-guard` folder in your home folder, and open it again.
- Updates are only as safe as this GitHub account, so keep two-step sign-in on.
- On Linux the box is not locked: the AI is only asked to use the guard.

## Memory use

About 11 to 14 MB in the background, measured on Macs. A full checkup can use about 1 GB while
ClamAV runs, then frees it.
