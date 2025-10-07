#!/usr/bin/env python3
"""
phish_scanner.py

Simple heuristic-based phishing link scanner.

Usage:
    python phish_scanner.py scan "http://example.com"
    python phish_scanner.py scan-file urls.txt
"""

import re
import sys
import argparse
import socket
from urllib.parse import urlparse, unquote
import requests
import tldextract
from bs4 import BeautifulSoup
import validators

# --- Config / thresholds ---
SHORT_URL_DOMAINS = {
    "bit.ly", "goo.gl", "tinyurl.com", "ow.ly", "t.co", "is.gd", "buff.ly", "adf.ly",
    "bit.do", "mcaf.ee", "clk.im", "shorte.st"
}
SUSPICIOUS_KEYWORDS = {"login", "secure", "account", "update", "verify", "bank", "confirm", "signin", "ebay", "paypal", "appleid", "invoice"}
PHISHING_SCORE_THRESHOLDS = {
    "legitimate": 0,        # <= 30
    "suspicious": 31,       # 31 - 60
    "phishing": 61          # >= 61
}
TIMEOUT = 6  # seconds for network operations

# --- Utility checks ---


def is_ip_address(hostname: str) -> bool:
    """Return True if hostname is an IPv4 or IPv6 literal"""
    try:
        # socket.inet_aton works for IPv4
        socket.inet_aton(hostname)
        return True
    except Exception:
        # try basic IPv6 detection
        if ":" in hostname:
            return True
    return False


def count_subdomains(domain: str) -> int:
    """Return number of subdomain levels (e.g., a.b.c.example.com -> 3)"""
    ext = tldextract.extract(domain)
    if not ext.subdomain:
        return 0
    return ext.subdomain.count(".") + 1


def domain_from_url(url: str) -> str:
    p = urlparse(url)
    return p.netloc.lower()


def scheme_is_insecure(url: str) -> bool:
    p = urlparse(url)
    return p.scheme.lower() != "https"


def has_at_symbol(url: str) -> bool:
    return "@" in url


def has_double_slash_after_scheme(url: str) -> bool:
    # normal URLs have '://'; additional '//' later may be suspicious
    path = urlparse(url).path or ""
    return "//" in path


def contains_punycode(domain: str) -> bool:
    return domain.startswith("xn--") or "xn--" in domain


def long_url(url: str) -> bool:
    return len(url) > 75


def suspicious_keyword_in_domain(domain: str) -> bool:
    lower = domain.lower()
    return any(k in lower for k in SUSPICIOUS_KEYWORDS)


def likely_shortened(domain: str) -> bool:
    return domain.lower() in SHORT_URL_DOMAINS


def suspicious_port(netloc: str) -> bool:
    # check if a non-standard port is present (like :8080, :4444); if present -> suspicious
    return ":" in netloc and not netloc.endswith(":80") and not netloc.endswith(":443")


# --- Network/page analysis ---


def fetch_url_head(url: str):
    """Try HEAD then GET for basic headers; return dict with status_code, headers, cert_ok (bool)"""
    try:
        r = requests.head(url, allow_redirects=True, timeout=TIMEOUT, verify=True)
        return {"status_code": r.status_code, "headers": r.headers, "final_url": r.url}
    except requests.exceptions.SSLError:
        return {"status_code": None, "headers": None, "ssl_error": True}
    except Exception:
        # fallback to GET for some servers that don't like HEAD
        try:
            r = requests.get(url, allow_redirects=True, timeout=TIMEOUT, verify=True)
            return {"status_code": r.status_code, "headers": r.headers, "final_url": r.url}
        except Exception:
            return {"status_code": None, "headers": None}


def fetch_page(url: str):
    """Return (final_url, content, title, forms_actions) or raise"""
    r = requests.get(url, allow_redirects=True, timeout=TIMEOUT, verify=True)
    content = r.content
    final = r.url
    title = ""
    forms = []
    try:
        soup = BeautifulSoup(content, "html.parser")
        if soup.title and soup.title.string:
            title = soup.title.string.strip()
        for form in soup.find_all("form"):
            action = form.get("action")
            forms.append(action if action else "")
    except Exception:
        pass
    return final, content, title, forms


# --- Scoring / analysis ---


def analyze_url(url: str, do_network_checks: bool = True) -> dict:
    """
    Analyze a URL and return a dict:
    {
      'url': url,
      'score': int (0-100),
      'verdict': 'legitimate'|'suspicious'|'phishing',
      'reasons': [str,...],
      'meta': {...}
    }
    """
    report = {"url": url, "score": 0, "reasons": [], "meta": {}}

    # sanitize / validate
    if not validators.url(url):
        report["reasons"].append("Invalid URL format")
        report["score"] += 50
        report["verdict"] = "phishing" if report["score"] >= 61 else "suspicious"
        return report

    parsed = urlparse(url)
    netloc = parsed.netloc.lower()
    domain = domain_from_url(url)
    rd = tldextract.extract(url)
    registered_domain = rd.registered_domain or rd.domain + "." + rd.suffix if rd.suffix else rd.domain

    report["meta"]["netloc"] = netloc
    report["meta"]["registered_domain"] = registered_domain

    # Heuristics (each adds to score and reasons)
    if is_ip_address(netloc.split(":")[0]):
        report["score"] += 30
        report["reasons"].append("Domain is an IP address")

    if has_at_symbol(url):
        report["score"] += 20
        report["reasons"].append("'@' symbol in URL (possible credential obfuscation)")

    if has_double_slash_after_scheme(url):
        report["score"] += 8
        report["reasons"].append("Double slash '//' found in path (suspicious redirect)")

    if contains_punycode(netloc):
        report["score"] += 15
        report["reasons"].append("Punycode in domain (IDN homograph risk)")

    if long_url(url):
        report["score"] += 6
        report["reasons"].append("Very long URL")

    if suspicious_keyword_in_domain(netloc):
        report["score"] += 12
        report["reasons"].append("Suspicious keyword in domain (e.g., 'login', 'secure')")

    if likely_shortened(registered_domain):
        report["score"] += 20
        report["reasons"].append("URL uses a known shortening service")

    if count_subdomains(netloc) >= 3:
        report["score"] += 8
        report["reasons"].append("Many subdomains (possible trickery)")

    if suspicious_port(netloc):
        report["score"] += 8
        report["reasons"].append("Non-standard port in URL")

    if scheme_is_insecure(url):
        report["score"] += 10
        report["reasons"].append("Missing HTTPS (insecure scheme)")

    # brand-looking domain vs registered domain mismatch (e.g., paypal.com.someothersite.com)
    # If the leftmost label includes a known brand and the registered domain is different, suspicious
    lower_netloc = netloc
    for brand in {"paypal", "apple", "google", "microsoft", "amazon", "bank"}:
        if brand in lower_netloc and brand not in registered_domain:
            report["score"] += 12
            report["reasons"].append(f"Contains brand name '{brand}' but not the official domain (possible impersonation)")
            break

    # Query string suspicious patterns
    if parsed.query and ("redirect" in parsed.query or "url=" in parsed.query or "%3Cscript" in parsed.query):
        report["score"] += 6
        report["reasons"].append("Suspicious query parameters (redirect / url= / encoded script)")

    # If requested, do network checks (may raise network errors; we catch them)
    if do_network_checks:
        try:
            head = fetch_url_head(url)
            if head.get("ssl_error"):
                report["score"] += 30
                report["reasons"].append("SSL verification failed (self-signed or invalid cert)")

            # If final_url differs and redirects to different registered_domain -> suspicious
            final_url = head.get("final_url") or url
            if final_url and final_url != url:
                final_reg = tldextract.extract(final_url).registered_domain
                if final_reg and final_reg != registered_domain:
                    report["score"] += 10
                    report["reasons"].append("URL redirects to a different registered domain")

            # try fetching page for content cues
            try:
                final, content, title, forms = fetch_page(url)
                report["meta"]["page_title"] = title
                # suspicious: page title contains brand but domain doesn't
                if title:
                    tl = title.lower()
                    for brand in ("paypal", "bank", "login", "signin"):
                        if brand in tl and brand not in registered_domain:
                            report["score"] += 8
                            report["reasons"].append(f"Page title contains '{brand}' but domain doesn't (impersonation)")

                # forms action pointing to external domains
                for action in forms:
                    if action:
                        action_parsed = urlparse(action)
                        if action_parsed.netloc:
                            act_reg = tldextract.extract(action).registered_domain
                            if act_reg and act_reg != registered_domain:
                                report["score"] += 12
                                report["reasons"].append("Form posts to external domain (exfiltration risk)")
                                break
            except Exception:
                # content fetch failed — don't crash; just note it
                report["reasons"].append("Could not fetch page content")
        except Exception:
            report["reasons"].append("Network checks failed (timeout or connection error)")

    # Normalize score to 0-100
    if report["score"] < 0:
        report["score"] = 0
    if report["score"] > 100:
        report["score"] = 100

    # Final verdict
    s = report["score"]
    if s >= PHISHING_SCORE_THRESHOLDS["phishing"]:
        report["verdict"] = "phishing"
    elif s >= PHISHING_SCORE_THRESHOLDS["suspicious"]:
        report["verdict"] = "suspicious"
    else:
        report["verdict"] = "legitimate"

    return report


# --- CLI ---


def scan_url_cli(url: str, no_net: bool = False):
    r = analyze_url(url, do_network_checks=not no_net)
    print_report(r)


def scan_file_cli(path: str, no_net: bool = False):
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                r = analyze_url(line, do_network_checks=not no_net)
            except Exception as e:
                print(f"{line} -> error: {e}")
                continue
            print_report(r)
            print("-" * 60)


def print_report(r: dict):
    print(f"URL: {r['url']}")
    print(f"Score: {r['score']} -> Verdict: {r['verdict']}")
    if r.get("reasons"):
        print("Reasons:")
        for reason in r["reasons"]:
            print(f" - {reason}")
    if r.get("meta"):
        meta = r["meta"]
        if meta.get("registered_domain"):
            print(f"Registered domain: {meta['registered_domain']}")
        if meta.get("page_title"):
            print(f"Page title: {meta['page_title']}")
    print()


def main():
    ap = argparse.ArgumentParser(description="Phishing link scanner (heuristic)")
    sub = ap.add_subparsers(dest="cmd")

    p_scan = sub.add_parser("scan", help="Scan a single URL")
    p_scan.add_argument("url", help="URL to scan")
    p_scan.add_argument("--no-net", action="store_true", help="Skip network fetches (only static heuristics)")

    p_file = sub.add_parser("scan-file", help="Scan URLs in a file (one per line)")
    p_file.add_argument("path", help="Path to file with URLs")
    p_file.add_argument("--no-net", action="store_true", help="Skip network fetches")

    args = ap.parse_args()
    if args.cmd == "scan":
        scan_url_cli(args.url, no_net=args.no_net)
    elif args.cmd == "scan-file":
        scan_file_cli(args.path, no_net=args.no_net)
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
