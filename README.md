# Email Header Analyzer

A tool for IT support / security triage that parses raw email headers and flags common phishing indicators — spoofing, authentication failures, hijacked reply routes, suspicious links, and Microsoft 365 spam/phish confidence scores — in a single readable report.

Built to speed up L1/L2 helpdesk triage of suspicious email reports: paste a header, get a clear pass/fail breakdown instead of manually reading raw header text line by line.

Includes two versions:
- **Python GUI version** (`email_header_analyzer.py`) — recommended. Paste-box interface, no file editing required.
- **PowerShell version** (`Analyze-EmailHeader.ps1`) — console-based, for environments where Python isn't available.

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%2B-5391FE)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey)
![License](https://img.shields.io/badge/License-MIT-green)

---

## Why this exists

Helpdesk teams get "is this phishing?" reports constantly. Manually scanning raw headers for SPF/DKIM/DMARC results, spoofed domains, and mismatched reply-to addresses is slow and error-prone — especially under ticket-queue pressure. This tool automates that first pass so a tech can triage a report in seconds and know whether it needs escalation.

## Features

- **Simulated phishing / security-awareness detection** — flags known markers from Arctic Wolf, KnowBe4, Proofpoint, and Cofense training platforms (plus early-stage Mimecast detection), so training exercises aren't mistaken for real threats.
- **Authentication status** — parses `Authentication-Results` for SPF, DKIM, and DMARC pass/fail.
- **Domain spoofing check** — compares the `From` domain against `Return-Path` to catch mismatches.
- **Reply-To hijacking check** — flags when `Reply-To` silently points replies to a different domain than `From`, a common business-email-compromise tactic.
- **Routing hop analysis** — counts `Received:` hops and extracts the suspected originating IP.
- **Microsoft 365 spam/phish scoring** — pulls SCL (Spam Confidence Level) and PCL (Phish Confidence Level) out of `X-Forefront-Antispam-Report` / `X-Microsoft-Antispam` headers for messages that passed through Defender.
- **URL extraction** *(Python version only)* — pulls all links from the pasted content, flags suspicious TLDs (`.xyz`, `.top`, `.tk`, etc.), and provides both a raw list (ready to paste into a malware sandbox) and a defanged list (safe for ticket notes).
- **Sender IP geolocation** *(Python version only)* — looks up the suspected originating IP's country, region, and ISP via a free public API, skipping private/internal IPs automatically.
- **Simple GUI** *(Python version)* — paste the header, click Analyze, get a color-coded report. No file editing, no command-line arguments.

## Screenshot

*(Add a screenshot of the running app here — drag an image into this spot in the GitHub editor, e.g. `![screenshot](docs/screenshot.png)`)*

## Getting started

### Python GUI version (recommended)

**Requirements:**
- Python 3.10 or later
- `tkinter` (included with standard Python installs on Windows/macOS; on some Linux distros install separately via `sudo apt install python3-tk`)
- Internet access, for the IP geolocation lookup (all other checks work fully offline)

```bash
git clone https://github.com/<your-username>/email-header-analyzer.git
cd email-header-analyzer
python email_header_analyzer.py
```

Paste a raw email header (or a full raw message, if you want URL extraction to find links in the body) into the input box, click **Analyze**, and review the color-coded report below.

### PowerShell version

**Requirements:**
- Windows with PowerShell 5.1+

```powershell
.\Analyze-EmailHeader.ps1
```
Paste the raw header into the `$rawHeaderInput` here-string in the script, save, and run. (Run as a saved `.ps1` file — pasting the full script directly into the console can corrupt multi-line input.)

## How it works

The tool extracts standard headers (`Subject`, `From`, `To`, `Reply-To`, `Return-Path`, `Authentication-Results`) plus Microsoft-specific antispam headers using targeted regular expressions, then runs each through independent checks:

| Check | What it catches |
|---|---|
| Training platform markers | Simulated phishing tests, so they aren't escalated as real incidents |
| SPF / DKIM / DMARC | Basic authentication failures |
| From vs. Return-Path | Envelope spoofing |
| From vs. Reply-To | Reply-hijacking / BEC setups |
| Routing hops | Number of hops and likely originating IP |
| SCL / PCL | Microsoft Defender's own spam/phish confidence scoring |
| Extracted URLs | Suspicious TLDs, links to submit to a sandbox for detonation |
| IP geolocation | Country/region/ISP of the suspected originating IP |

Each result is color-coded (green/yellow/red) so risk is visible at a glance rather than buried in raw header text.

## A note on external data

The Python version's IP geolocation check sends the extracted sender IP to a free public API (ipapi.co) to resolve its location. This is the only feature in either version that transmits any data externally — everything else runs entirely offline against the text you paste in. If you're using this in an environment with restrictions on outbound data, be aware of this before enabling that check.

## Roadmap / possible extensions

- URL and attachment/MIME scanning from full message body (currently limited to whatever is pasted in)
- IP reputation lookup (AbuseIPDB / DNSBL) alongside geolocation
- Confirmed Mimecast simulation-header detection (pending a verified sample)

## License

MIT — feel free to fork, adapt, and use in your own environment.

---

*Originally built as an internal helpdesk triage tool; open-sourced as a portfolio project demonstrating header parsing, phishing-indicator detection, and building simple internal tooling for non-technical end users.*
