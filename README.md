# Phishing Link Scanner (Short README)

A small heuristic-based Python tool to triage suspicious URLs.  
It scores links using simple rules (IP hosts, suspicious keywords, shorteners, redirects, etc.) and returns a verdict: **legitimate**, **suspicious**, or **phishing**.

## Quick setup
1. Create & activate a venv:
   - macOS / Linux:
     ```bash
     python3 -m venv venv
     source venv/bin/activate
     ```
   - Windows PowerShell:
     ```powershell
     python -m venv venv
     .\venv\Scripts\Activate.ps1
     ```

2. Install dependencies:
```bash
pip install -r requirements.txt

Quick usage
--Scan a single URL (with network checks):
python phish_scanner.py scan "http://example.com"
--Static-only (no network requests):
python phish_scanner.py scan "http://example.com" --no-net
--Scan a file of URLs (one URL per line):
python phish_scanner.py scan-file urls.txt
