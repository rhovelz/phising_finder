#!/usr/bin/env python3
"""
find_phishing_bankaceh.py — hunt for domains impersonating Bank Aceh.

Official (whitelist): bankaceh.co.id
Sources:
  1. Certificate Transparency (crt.sh)  -> real registered lookalikes with TLS certs
  2. Typosquat permutations + DNS       -> generated lookalikes that actually resolve
  3. urlscan.io public search           -> community scans mentioning the brand

Output: candidate domains that RESOLVE and are NOT the official site, with why-flagged.
Defensive / brand-protection use only.

Usage:
  python3 find_phishing_bankaceh.py                 # defaults to bankaceh
  python3 find_phishing_bankaceh.py --brand bankaceh --tld id co.id com
  python3 find_phishing_bankaceh.py --selftest
"""
import argparse
import json
import socket
import sys
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import requests
requests.packages.urllib3.disable_warnings()  # quiet TLS warnings on verify=False probes

OFFICIAL_DOMAIN = "bankaceh.co.id"  # this and ANY subdomain of it are legit bank infra
UA = "phish-hunter/1.0 (defensive brand monitoring)"


def is_official(domain):
    """True for the official domain or any of its subdomains (own infra, not phishing)."""
    return domain == OFFICIAL_DOMAIN or domain.endswith("." + OFFICIAL_DOMAIN)

# TLDs phishing kits love + Indonesian ones
TLDS = ["com", "net", "org", "co", "id", "co.id", "web.id", "my.id", "or.id",
        "info", "online", "site", "xyz", "live", "app", "vip", "click"]
# lure keywords appended/prepended in banking phishing
LURES = ["login", "mobile", "m", "ib", "internetbanking", "secure", "id",
         "verifikasi", "verify", "account", "web", "online", "co"]
HOMOGLYPH = {"a": ["4", "@"], "e": ["3"], "i": ["1", "l"], "o": ["0"],
             "s": ["5", "z"], "c": ["k"], "b": ["8"], "h": []}


def permutations(brand):
    """Generate typosquat/lookalike labels for the brand (label only, no TLD)."""
    out = set()
    b = brand.lower()

    # 1. homoglyph substitutions (one char at a time)
    for i, ch in enumerate(b):
        for sub in HOMOGLYPH.get(ch, []):
            out.add(b[:i] + sub + b[i + 1:])
    # 2. omission (drop one char)
    for i in range(len(b)):
        out.add(b[:i] + b[i + 1:])
    # 3. duplication (double one char)
    for i in range(len(b)):
        out.add(b[:i + 1] + b[i] + b[i + 1:])
    # 4. transposition (swap adjacent)
    for i in range(len(b) - 1):
        out.add(b[:i] + b[i + 1] + b[i] + b[i + 2:])
    # 5. lure keywords (with common separators)
    for kw in LURES:
        for sep in ["", "-", "."]:
            out.add(f"{b}{sep}{kw}")
            out.add(f"{kw}{sep}{b}")

    out.discard(b)  # bare brand handled separately if you want it
    out.add(b)
    return {x for x in out if x}


def candidate_domains(brand):
    """label permutations x TLDs -> full domains."""
    doms = set()
    for label in permutations(brand):
        # if label already contains a dot (e.g. brand.mobile) keep as-is + add TLD
        for tld in TLDS:
            doms.add(f"{label}.{tld}")
    return doms


def resolve(domain):
    try:
        return socket.gethostbyname(domain)
    except OSError:
        return None


# credential-harvest tells: a real Bank Aceh clone shows the brand AND a login surface
BRAND_WORDS = ["bankaceh", "bank aceh"]
LOGIN_WORDS = ["login", "masuk", "password", "kata sandi", "user id", "userid",
               "pin", "m-banking", "mobile banking", "internet banking", "otp"]


def probe(domain):
    """Return (status, final_url, title, hits) if the site responds, else None.
    hits = keyword categories found in the page body ('brand', 'login').
    Tries https first, then http. Any HTTP status = live server."""
    for scheme in ("https", "http"):
        try:
            r = requests.get(f"{scheme}://{domain}", timeout=8,
                             headers={"User-Agent": UA}, allow_redirects=True,
                             verify=False)
        except requests.RequestException:
            continue
        body = r.text.lower()
        title = ""
        m = body.find("<title")
        if m != -1:
            end = r.text.find("</title>", m)
            if end != -1:
                title = r.text[r.text.find(">", m) + 1:end].strip()[:80]
        hits = []
        if any(w in body for w in BRAND_WORDS):
            hits.append("brand")
        if any(w in body for w in LOGIN_WORDS):
            hits.append("login")
        return r.status_code, r.url, title, hits
    return None  # no HTTP(S) response on either scheme = not an active site


def _get(url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


def crtsh(brand):
    """Certificate Transparency: domains that ever got a cert mentioning the brand."""
    doms = set()
    url = f"https://crt.sh/?q=%25{urllib.parse.quote(brand)}%25&output=json"
    try:
        data = json.loads(_get(url, timeout=40))
    except Exception as e:
        print(f"[!] crt.sh failed: {e}", file=sys.stderr)
        return doms
    for row in data:
        for name in str(row.get("name_value", "")).splitlines():
            name = name.strip().lstrip("*.").lower()
            if brand in name:
                doms.add(name)
    return doms


def urlscan(brand):
    """urlscan.io public search for pages on domains containing the brand."""
    doms = set()
    q = urllib.parse.quote(f'page.domain:*{brand}* OR domain:*{brand}*')
    url = f"https://urlscan.io/api/v1/search/?q={q}&size=100"
    try:
        data = json.loads(_get(url, timeout=30))
    except Exception as e:
        print(f"[!] urlscan failed: {e}", file=sys.stderr)
        return doms
    for res in data.get("results", []):
        d = str(res.get("page", {}).get("domain", "")).lower()
        if brand in d:
            doms.add(d)
    return doms


def hunt(brand, tlds=None):
    if tlds:
        global TLDS
        TLDS = tlds

    print(f"[*] Generating permutations for '{brand}'...", file=sys.stderr)
    generated = candidate_domains(brand)
    print(f"[*] Querying crt.sh (Certificate Transparency)...", file=sys.stderr)
    ct = crtsh(brand)
    print(f"[*] Querying urlscan.io...", file=sys.stderr)
    us = urlscan(brand)

    all_domains = {d for d in (generated | ct | us) if not is_official(d)}
    print(f"[*] {len(all_domains)} unique candidates. Resolving DNS...", file=sys.stderr)

    with ThreadPoolExecutor(max_workers=50) as ex:
        ips = dict(zip(all_domains, ex.map(resolve, all_domains)))
    resolvers = [d for d in all_domains if ips[d]]
    print(f"[*] {len(resolvers)} resolve. HTTP-probing for ACTIVE sites...", file=sys.stderr)

    with ThreadPoolExecutor(max_workers=40) as ex:
        probes = dict(zip(resolvers, ex.map(probe, resolvers)))

    results = []
    for dom in sorted(resolvers):
        p = probes[dom]
        if p is None:
            continue  # resolves but no web server answers = NOT active, skip
        status, final_url, title, hits = p
        sources = []
        if dom in ct:
            sources.append("crt.sh")
        if dom in us:
            sources.append("urlscan")
        if dom in generated:
            sources.append("typosquat")
        results.append({"domain": dom, "ip": ips[dom], "status": status,
                        "url": final_url, "title": title, "hits": hits,
                        "sources": sources})
    return results


def main():
    ap = argparse.ArgumentParser(description="Hunt Bank Aceh phishing lookalikes.")
    ap.add_argument("--brand", default="bankaceh", help="brand label to hunt (default: bankaceh)")
    ap.add_argument("--tld", nargs="+", help="override TLD list")
    ap.add_argument("--out", default="phishing_active.txt", help="output file")
    ap.add_argument("--confirmed", action="store_true",
                    help="keep only HTTP 200 pages showing BOTH the brand and a login surface "
                         "(credential-harvest signature; filters out parking/for-sale pages)")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return

    results = hunt(args.brand, args.tld)

    if args.confirmed:
        results = [r for r in results
                   if 200 <= r["status"] < 300
                   and "brand" in r["hits"] and "login" in r["hits"]]
        label = "CONFIRMED (HTTP 200 + brand + login surface)"
    else:
        label = "ACTIVE (web server responded)"

    print(f"\n{'DOMAIN':32} {'HTTP':4} {'HITS':11} {'IP':16} TITLE")
    print("-" * 100)
    for r in results:
        print(f"{r['domain']:32} {r['status']:<4} {','.join(r['hits']) or '-':11} "
              f"{r['ip']:16} {r['title']}")
    print(f"\n[+] {len(results)} {label}; official {OFFICIAL_DOMAIN} + subdomains excluded.")

    with open(args.out, "w") as f:
        f.write(f"# {label} phishing candidates for brand '{args.brand}' — official: bankaceh.co.id\n")
        f.write("# domain\thttp_status\thits\tip\tfinal_url\ttitle\tsources\n")
        for r in results:
            f.write(f"{r['domain']}\t{r['status']}\t{','.join(r['hits'])}\t{r['ip']}\t"
                    f"{r['url']}\t{r['title']}\t{','.join(r['sources'])}\n")
    print(f"[+] Saved -> {args.out}")
    print("[!] Even a brand+login match needs a human eyeball before takedown.", file=sys.stderr)


def selftest():
    p = permutations("bankaceh")
    assert "bankaceh" in p
    assert "b4nkaceh" in p, "homoglyph a->4 missing"
    assert "bankaceh-login" in p, "lure keyword missing"
    assert "ankaceh" in p, "omission missing"
    assert "bankaceh-mobile" in p
    d = candidate_domains("bankaceh")
    assert "bankaceh-login.com" in d
    assert any(x.endswith(".co.id") for x in d)
    # official domain and its subdomains must be excludable
    assert is_official("bankaceh.co.id")
    assert is_official("login.bankaceh.co.id")
    assert not is_official("bankaceh.com")
    assert not is_official("evilbankaceh.co.id.attacker.com")
    print("selftest OK:", len(p), "labels ->", len(d), "candidate domains")


if __name__ == "__main__":
    main()
