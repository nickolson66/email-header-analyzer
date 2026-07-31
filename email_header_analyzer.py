"""
Email Header Analyzer (GUI version)

Paste a raw email header (or a full raw message, if you have body/URLs to
check) into the text box and click "Analyze" to get:
  [0] Simulated phishing / training platform check
  [1] Authentication status (SPF/DKIM/DMARC)
  [2] Domain spoofing check (From vs Return-Path)
  [3] Reply-To hijacking check (From vs Reply-To)
  [4] Routing hops / suspected originating IP
  [5] Microsoft spam/phish confidence (SCL/PCL)
  [6] Extracted URLs, flagged for suspicious TLDs, ready for sandbox submission
  [7] Sender IP geolocation (country/region/city/ISP) via ipapi.co - requires
      internet access on this machine; sends the extracted IP to ipapi.co

Requires Python 3 (tkinter ships with the standard Windows installer).
Run with:  python email_header_analyzer.py
"""

import ipaddress
import json
import re
import threading
import tkinter as tk
import urllib.request
from tkinter import scrolledtext, font


def get_header_value(key, header):
    match = re.search(rf"^{re.escape(key)}:\s*(.*)", header, re.IGNORECASE | re.MULTILINE)
    return match.group(1).strip() if match else "N/A"


def get_email_domain(header_value):
    match = re.search(r"[\w.-]+@([\w.-]+)", header_value)
    return match.group(1) if match else None


# TLDs commonly abused for cheap/disposable phishing infrastructure.
# This is a heuristic lead, not a verdict - plenty of legit sites use these too.
SUSPICIOUS_TLDS = (
    ".xyz", ".top", ".tk", ".click", ".info", ".link",
    ".gq", ".cf", ".ml", ".support", ".zip", ".icu",
)


def extract_urls(text):
    """Find unique URLs in the pasted text, preserving first-seen order."""
    found = re.findall(r"https?://[^\s'\"<>()\[\]]+", text)
    # Strip common trailing punctuation that isn't part of the URL
    cleaned = [u.rstrip(".,;:!?") for u in found]
    return list(dict.fromkeys(cleaned))


def defang_url(url):
    """Make a URL safe to paste into tickets/notes without it being clickable."""
    defanged = url.replace("http://", "hxxp://").replace("https://", "hxxps://")
    return defanged.replace(".", "[.]")


def is_suspicious_domain(url):
    match = re.search(r"https?://([^/]+)", url)
    domain = match.group(1).lower() if match else ""
    return any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS)


def is_private_ip(ip):
    """True for private/reserved ranges (10.x, 192.168.x, etc.) where geolocation is meaningless."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def lookup_ip_geolocation(ip):
    """
    Look up an IP's approximate location via ipapi.co (free, no API key required).
    Makes a live outbound network request - requires internet access on this machine.
    Returns (data_dict, error_message). Exactly one of the two will be non-None/empty.
    """
    try:
        url = f"https://ipapi.co/{ip}/json/"
        req = urllib.request.Request(url, headers={"User-Agent": "EmailHeaderAnalyzer/1.0"})
        with urllib.request.urlopen(req, timeout=6) as response:
            data = json.loads(response.read().decode())
        if data.get("error"):
            return None, data.get("reason", "Lookup service returned an error.")
        return data, None
    except Exception as exc:
        return None, str(exc)


def analyze_header(raw_header):
    """Returns a list of (text, tag) tuples for display in the output box."""
    lines = []

    def add(text, tag="normal"):
        lines.append((text, tag))

    subject = get_header_value("Subject", raw_header)
    from_ = get_header_value("From", raw_header)
    to = get_header_value("To", raw_header)
    reply_to = get_header_value("Reply-To", raw_header)
    return_path = get_header_value("Return-Path", raw_header)
    auth_results = get_header_value("Authentication-Results", raw_header)
    antispam_report = get_header_value("X-Forefront-Antispam-Report", raw_header)
    ms_antispam = get_header_value("X-Microsoft-Antispam", raw_header)

    received_headers = re.findall(
        r"^Received:\s*(.*?)(?=\r?\n[^\s]|\Z)", raw_header, re.IGNORECASE | re.MULTILINE | re.DOTALL
    )

    add("=" * 60, "header")
    add(" [*] EMAIL HEADER ANALYSIS REPORT", "header")
    add("=" * 60, "header")
    add(f"Subject    : {subject}")
    add(f"From       : {from_}")
    add(f"To         : {to}")
    add(f"Reply-To   : {reply_to}")
    add(f"Return-Path: {return_path}")
    add("-" * 60)

    # 0. Simulated Phishing / Training Platform Check
    add("")
    add("[0] SIMULATED PHISHING / TRAINING CHECK", "section")
    training_hits = []
    if re.search(r"^X-ArcticWolf", raw_header, re.IGNORECASE | re.MULTILINE):
        training_hits.append("Arctic Wolf")
    if re.search(r"^X-PHISHTEST", raw_header, re.IGNORECASE | re.MULTILINE) or re.search(
        r"^X-KnowBe4", raw_header, re.IGNORECASE | re.MULTILINE
    ):
        training_hits.append("KnowBe4")
    if re.search(r"^X-PROOFPOINT-.*SIMULATION", raw_header, re.IGNORECASE | re.MULTILINE):
        training_hits.append("Proofpoint")
    if re.search(r"^X-Cofense", raw_header, re.IGNORECASE | re.MULTILINE):
        training_hits.append("Cofense/PhishMe")
    # Mimecast: no single confirmed "simulation" header identified yet, so this
    # flags general Mimecast presence and the known simulation-relay domain as
    # a lead rather than a confirmed marker. Revisit with a real sample.
    if re.search(r"^X-Mimecast", raw_header, re.IGNORECASE | re.MULTILINE):
        training_hits.append("Mimecast (mail routed through Mimecast - not confirmed as a simulation marker)")
    if re.search(r"therelayservice\.com", raw_header, re.IGNORECASE):
        training_hits.append("Mimecast (therelayservice.com simulation-relay domain found)")

    if training_hits:
        add("  [i] Possible security awareness/training platform markers found:", "info")
        for hit in training_hits:
            add(f"      - {hit}", "info")
        add("  [i] This may be a simulated phishing test rather than a real threat.", "info")
    else:
        add("  - No known training/simulation platform markers found.")

    # 1. Authentication Status
    add("")
    add("[1] AUTHENTICATION STATUS", "section")
    if auth_results != "N/A":
        spf_pass = bool(re.search(r"spf=pass", auth_results, re.IGNORECASE))
        dkim_pass = bool(re.search(r"dkim=pass", auth_results, re.IGNORECASE))
        dmarc_pass = bool(re.search(r"dmarc=pass", auth_results, re.IGNORECASE))

        spf_str = "[PASS]" if spf_pass else "[FAIL / MISSING]"
        dkim_str = "[PASS]" if dkim_pass else "[FAIL / MISSING]"
        dmarc_str = "[PASS]" if dmarc_pass else "[FAIL / MISSING]"

        add(f"  - SPF  : {spf_str}", "pass" if spf_pass else "fail")
        add(f"  - DKIM : {dkim_str}", "pass" if dkim_pass else "fail")
        add(f"  - DMARC: {dmarc_str}", "pass" if dmarc_pass else "fail")
    else:
        add("  [!] No Authentication-Results header found.", "warn")

    # 2. Domain Spoofing Check
    add("")
    add("[2] DOMAIN SPOOFING CHECK", "section")
    from_domain = get_email_domain(from_)
    return_domain = get_email_domain(return_path)

    if from_domain and return_domain:
        if from_domain.lower() == return_domain.lower():
            add(f"  [OK] 'From' domain matches 'Return-Path' ({from_domain})", "pass")
        else:
            add("  [!] MISMATCH DETECTED!", "fail")
            add(f"      From Domain       : {from_domain}", "fail")
            add(f"      Return-Path Domain: {return_domain}", "fail")
    else:
        add("  [!] Could not extract both domains for comparison.", "warn")

    # 3. Reply-To Hijacking Check
    add("")
    add("[3] REPLY-TO HIJACKING CHECK", "section")
    if reply_to != "N/A":
        reply_to_domain = get_email_domain(reply_to)
        if from_domain and reply_to_domain:
            if from_domain.lower() == reply_to_domain.lower():
                add(f"  [OK] 'Reply-To' domain matches 'From' ({reply_to_domain})", "pass")
            else:
                add("  [!] REPLY-TO MISMATCH! Replies would route away from the sender domain.", "fail")
                add(f"      From Domain     : {from_domain}", "fail")
                add(f"      Reply-To Domain : {reply_to_domain}", "fail")
        else:
            add("  [!] Could not extract both domains for comparison.", "warn")
    else:
        add("  - No Reply-To header present (replies go to From address).")

    # 4. Routing Hops
    add("")
    add("[4] ROUTING HOPS", "section")
    originating_ip = None
    if received_headers:
        add(f"  - Total Hops Recorded: {len(received_headers)}")
        originating_hop = received_headers[-1]
        ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", originating_hop)
        if ip_match:
            originating_ip = ip_match.group(0)
            add(f"  - Suspected Originating IP: {originating_ip}", "info")
    else:
        add("  [!] No Received headers found.", "warn")

    # 5. Microsoft Spam/Phish Confidence
    add("")
    add("[5] MICROSOFT SPAM/PHISH CONFIDENCE", "section")
    scl_value = None
    pcl_value = None

    if antispam_report != "N/A":
        scl_match = re.search(r"SCL:(-?\d+)", antispam_report)
        if scl_match:
            scl_value = int(scl_match.group(1))
        pcl_match = re.search(r"PCL:(-?\d+)", antispam_report)
        if pcl_match:
            pcl_value = int(pcl_match.group(1))

    if pcl_value is None and ms_antispam != "N/A":
        pcl_match = re.search(r"PCL:(-?\d+)", ms_antispam)
        if pcl_match:
            pcl_value = int(pcl_match.group(1))

    if scl_value is not None:
        # SCL scale: -1/0/1 = not spam, 5/6 = spam, 7/8/9 = high confidence spam
        tag = "fail" if scl_value >= 5 else ("warn" if scl_value >= 1 else "pass")
        add(f"  - Spam Confidence Level (SCL): {scl_value}", tag)
    else:
        add("  - Spam Confidence Level (SCL): Not found")

    if pcl_value is not None:
        # PCL scale: 0/1 = not likely phish, 2-8 = increasing phish likelihood
        tag = "fail" if pcl_value >= 4 else ("warn" if pcl_value >= 1 else "pass")
        add(f"  - Phish Confidence Level (PCL): {pcl_value}", tag)
    else:
        add("  - Phish Confidence Level (PCL): Not found")

    if scl_value is None and pcl_value is None:
        add(
            "  [!] No X-Forefront-Antispam-Report / X-Microsoft-Antispam headers found "
            "(message may not have passed through Microsoft 365/Defender).",
            "warn",
        )

    # 6. Extracted URLs (for sandbox submission)
    add("")
    add("[6] EXTRACTED URLS (for sandbox submission)", "section")
    urls = extract_urls(raw_header)
    if urls:
        add(f"  - Found {len(urls)} unique URL(s):")
        for url in urls:
            if is_suspicious_domain(url):
                add(f"      - {url}  [SUSPICIOUS TLD]", "fail")
            else:
                add(f"      - {url}", "normal")
        add("")
        add("  [i] Defanged versions (safe to paste into tickets/notes):", "info")
        for url in urls:
            add(f"      - {defang_url(url)}", "info")
    else:
        add("  - No URLs found in pasted content.")

    return lines, urls, originating_ip


class EmailHeaderAnalyzerApp:
    def __init__(self, root):
        self.root = root
        root.title("Email Header Analyzer")
        root.geometry("900x700")

        mono = font.Font(family="Consolas", size=10)

        input_label = tk.Label(
            root,
            text="Paste raw email header (or full raw message) below:",
            font=("Segoe UI", 10, "bold"),
        )
        input_label.pack(anchor="w", padx=10, pady=(10, 0))

        self.input_box = scrolledtext.ScrolledText(root, height=12, font=mono, wrap="none")
        self.input_box.pack(fill="both", expand=False, padx=10, pady=5)

        button_frame = tk.Frame(root)
        button_frame.pack(fill="x", padx=10, pady=5)

        analyze_btn = tk.Button(button_frame, text="Analyze", command=self.run_analysis, width=15)
        analyze_btn.pack(side="left")

        clear_btn = tk.Button(button_frame, text="Clear", command=self.clear_all, width=15)
        clear_btn.pack(side="left", padx=5)

        self.copy_urls_btn = tk.Button(
            button_frame, text="Copy URLs", command=self.copy_urls, width=15, state="disabled"
        )
        self.copy_urls_btn.pack(side="left", padx=5)

        self.last_urls = []

        output_label = tk.Label(root, text="Results:", font=("Segoe UI", 10, "bold"))
        output_label.pack(anchor="w", padx=10, pady=(10, 0))

        self.output_box = scrolledtext.ScrolledText(root, font=mono, bg="#1e1e1e", fg="#e0e0e0", wrap="word")
        self.output_box.pack(fill="both", expand=True, padx=10, pady=(5, 10))
        self.output_box.config(state="disabled")

        # Color tags matching the PowerShell version's color coding
        self.output_box.tag_config("header", foreground="#56b6c2")
        self.output_box.tag_config("section", foreground="#e5c07b")
        self.output_box.tag_config("pass", foreground="#98c379")
        self.output_box.tag_config("fail", foreground="#e06c75")
        self.output_box.tag_config("warn", foreground="#d19a66")
        self.output_box.tag_config("info", foreground="#56b6c2")
        self.output_box.tag_config("normal", foreground="#e0e0e0")

    def run_analysis(self):
        raw_header = self.input_box.get("1.0", "end").strip()
        self.output_box.config(state="normal")
        self.output_box.delete("1.0", "end")

        if not raw_header:
            self.output_box.insert("end", "Please paste a raw email header above, then click Analyze.\n", "warn")
            self.last_urls = []
            self.copy_urls_btn.config(state="disabled")
            self.output_box.config(state="disabled")
            return

        results, urls, originating_ip = analyze_header(raw_header)
        for text, tag in results:
            self.output_box.insert("end", text + "\n", tag)
        self.last_urls = urls
        self.copy_urls_btn.config(state="normal" if urls else "disabled")

        # Section 7: kick off the IP geolocation lookup in a background thread
        # so the network call doesn't freeze the GUI.
        self.output_box.insert("end", "\n[7] SENDER IP GEOLOCATION\n", "section")
        if not originating_ip:
            self.output_box.insert("end", "  - No originating IP was found to look up.\n")
            self.output_box.insert("end", "=" * 60 + "\n", "header")
        elif is_private_ip(originating_ip):
            self.output_box.insert(
                "end",
                f"  - {originating_ip} is a private/internal address - skipping geolocation lookup.\n",
            )
            self.output_box.insert("end", "=" * 60 + "\n", "header")
        else:
            self._geolocation_placeholder_start = self.output_box.index("end-1c")
            self.output_box.insert("end", f"  - Looking up {originating_ip} via ipapi.co ...\n", "info")
            threading.Thread(target=self._geolocate_async, args=(originating_ip,), daemon=True).start()

        self.output_box.config(state="disabled")

    def _geolocate_async(self, ip):
        data, error = lookup_ip_geolocation(ip)
        self.root.after(0, self._show_geolocation_result, ip, data, error)

    def _show_geolocation_result(self, ip, data, error):
        self.output_box.config(state="normal")
        # Replace the "Looking up..." placeholder with the final result
        self.output_box.delete(self._geolocation_placeholder_start, "end")
        if error:
            self.output_box.insert("end", f"  [!] Lookup failed: {error}\n", "warn")
        elif data:
            country = data.get("country_name", "Unknown")
            region = data.get("region", "")
            city = data.get("city", "")
            org = data.get("org", "Unknown")
            location = ", ".join(part for part in (city, region, country) if part)
            self.output_box.insert("end", f"  - IP           : {ip}\n", "info")
            self.output_box.insert("end", f"  - Location     : {location or 'Unknown'}\n", "info")
            self.output_box.insert("end", f"  - ISP/Org      : {org}\n", "info")
        self.output_box.insert("end", "=" * 60 + "\n", "header")
        self.output_box.config(state="disabled")

    def copy_urls(self):
        if not self.last_urls:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append("\n".join(self.last_urls))

    def clear_all(self):
        self.input_box.delete("1.0", "end")
        self.output_box.config(state="normal")
        self.output_box.delete("1.0", "end")
        self.output_box.config(state="disabled")
        self.last_urls = []
        self.copy_urls_btn.config(state="disabled")


if __name__ == "__main__":
    root = tk.Tk()
    app = EmailHeaderAnalyzerApp(root)
    root.mainloop()
