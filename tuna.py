#!/usr/bin/env python3
"""
minimal phishing URL checker + optional safe network metadata

Usage:
  # Static-only, safe (no network)
  python tuna.py https://example.com

  # Static + local blocklist check (blocklist file simple format)
  python tuna.py -b blocklist.txt https://bad.example

  # Run safe network metadata collection (HEAD requests, DNS, TLS cert)
  python tuna.py --fetch https://maybe-phish.example

Notes:
- --fetch performs only HEAD requests, follows up to 3 redirects (you can adjust).
- It will NOT download page bodies or execute content.
- Use --allow-get if you explicitly want a GET (disabled by default).
"""

from urllib.parse import urlparse, urlunparse
import urllib.request
import urllib.error
import ssl
import socket
import argparse
import json
import re
import ipaddress
from pathlib import Path
import sys
import time

# ---------------- heuristics / small lists ----------------
SHORTENER_DOMAINS = {
    # general & popular
    "bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","buff.ly","is.gd","rb.gy",
    "tiny.cc","shorturl.at","rebrand.ly","cutt.ly","shorte.st","adf.ly","lnkd.in",
    "clck.ru","trib.al","bit.do","soo.gd","t2m.io","v.gd","1url.com","yourls.org",
    "smarturl.it","zpr.io","qps.ru","po.st","snip.ly","flip.it","s.id","short.cm",
    # newer or regional shorteners
    "chilp.it","linktr.ee","lnk.bio","lnk.to","urlzs.com","kutt.it","gg.gg",
    "t.ly","short.io","short.gy","shorten.sh","x.co","owllink.co","buff.link",
    "tiny.ie","cut.ly","v.ht","tiny.pl","ulvis.net","linklyhq.com",
    "urlr.me","adcrun.ch","miniurl.pw","shorturl.is",
    "tinyurlshort.com","safelinkreview.com","shrinkurl.io","u.to","u.bb",
    "linkbee.com","moourl.com","short2win.com","d.pr","href.li","tlink.io",
    # tracking / redirector services
    "mailchi.mp","go.aws","go.microsoft.com","click.aliyun.com",
    "click.pstmrk.it","trk.click","click.linksynergy.com","go.skimresources.com",
    "r20.rs6.net","lnks.gd","email.openai.com","trk.mail","linkprotect.cudasvc.com"
}

SUSPICIOUS_KEYWORDS = {
    # auth / login
    "login","signin","sign-in","logon","securelogin","account","userlogin",
    "authenticate","authentication","auth","password","passcode","pin",
    "otp","token","recovery","reset","forgot","change-password","myaccount",
    "profile","portal","dashboard","clientarea","cpanel","webmail",
    "admin","administrator","panel","wp-login","wpadmin","wp-content",
    "verifyaccount","validateaccount","confirmaccount","verifyemail",
    "confirmemail","validate","verification","verify","confirm",
    "2fa","mfa","security-check","identity","credentials",
    # finance / banking
    "bank","banking","transaction","transfer","payment","bill","invoice",
    "statement","creditcard","debitcard","visa","mastercard","paypal","stripe",
    "cashapp","venmo","zelle","westernunion","moneygram","finance","loan",
    "investment","fund","wallet","cryptowallet","crypto","bitcoin","btc",
    "ethereum","eth","binance","coinbase","blockchain","metamask",
    # retail / commerce / shipping
    "amazon","ebay","walmart","shopify","aliexpress","flipkart","target",
    "order","purchase","checkout","cart","store","shop","promo","coupon",
    "discount","offer","reward","bonus","gift","prize","voucher","redeem",
    "survey","free","win","winning","rewardcenter","giveaway","raffle",
    "shipment","shipping","parcel","package","delivery","tracking","post",
    "dhl","fedex","ups","usps","royalmail","canadapost","auspost","dpd",
    # social / comms
    "facebook","instagram","twitter","x.com","linkedin","youtube","tiktok",
    "snapchat","discord","telegram","whatsapp","messenger","skype","teams",
    "zoom","meet","hangouts","signal","viber",
    # cloud / productivity / email
    "apple","appleid","icloud","microsoft","office","office365","onedrive",
    "outlook","live","hotmail","yahoo","google","gmail","gdrive","gdocs",
    "sharepoint","dropbox","box","adobe","creativecloud","acrobat","pdf",
    "document","docsign","docusign","securemessage","messageportal",
    "file","download","viewdocument","preview","attachments","scan","upload",
    # government / misc institutions
    "irs","tax","hmrc","revenue","gov","socialsecurity","ssa","unemployment",
    "benefits","pension","stimulus","visaapplication","passport","idcard",
    "license","renew","updateinfo","update-details","updateinformation",
    # support / help / alerts
    "support","helpdesk","techsupport","customerservice","servicedesk",
    "alert","warning","suspend","suspension","locked","lockout","blocked",
    "urgent","attention","notice","important","actionrequired","required",
    "revalidate","review","update","renewal","deactivation","reactivate",
    # enterprise / biz
    "intranet","portal","company","hr","payroll","invoiceportal","vendor",
    "supplier","timesheet","expense","vpn","citrix","okta","sso","loginpage",
    "internal","secureaccess","corporate","staff","employee","workspace",
    # misc
    "malware","virus","scan","secure","protection","antivirus","firewall",
    "security","privacy","phish","phishing","fraud","scam","safety",
    "blacklist","whitelist","blocklist","warning","alert","policy",
    "doc","pdf","xls","xlsx","zip","rar","7z","tar","gz","exe","scr"
}

def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except Exception:
        return False

def count_subdomains(host):
    host = host.rstrip('.')
    parts = host.split('.')
    return max(0, len(parts) - 2)

def longest_label(host):
    parts = host.split('.')
    return max((len(p) for p in parts), default=0)

def contains_punycode(host):
    return "xn--" in host.lower()

def score_url(raw_url):
    reasons = []
    score = 0

    if not re.match(r'^[a-zA-Z][a-zA-Z0-9+\-.]*://', raw_url):
        raw_url = "http://" + raw_url

    try:
        parsed = urlparse(raw_url)
    except Exception:
        return 100, ["Malformed URL"]

    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    path = parsed.path or ""
    netloc = parsed.netloc or ""

    # scheme checks
    if scheme not in ("http","https"):
        score += 8
        reasons.append(f"Uncommon scheme: {scheme}")
    if scheme == "http":
        score += 2
        reasons.append("Not HTTPS (http)")

    # unified @ detection (score once)
    has_at = "@" in netloc or "@" in raw_url
    if has_at:
        if "@" in netloc:
            score += 10
        else:
            score += 2
        reasons.append("Contains '@' in URL")

    # host checks
    if host:
        if is_ip(host):
            score += 12
            reasons.append("Host is an IP address")
    else:
        score += 20
        reasons.append("No host found in URL")

    # shortener
    if host.lower() in SHORTENER_DOMAINS:
        score += 10
        reasons.append(f"URL uses shortener domain: {host}")

    low_combined = (host + " " + path).lower()
    kw_found = [k for k in SUSPICIOUS_KEYWORDS if k in low_combined]
    if kw_found:
        score += 6 + len(kw_found)
        reasons.append("Suspicious keywords found: " + ", ".join(kw_found))

    subcount = count_subdomains(host)
    if subcount >= 3:
        score += 4
        reasons.append(f"Many subdomains ({subcount})")

    if longest_label(host) > 63:
        score += 8
        reasons.append("Domain label longer than 63 chars")

    if len(path) > 200:
        score += 4
        reasons.append(f"Very long path ({len(path)} chars)")

    if contains_punycode(host):
        score += 10
        reasons.append("Punycode (xn--) found — possible homograph")

    try:
        port = parsed.port
        if port and port not in (80, 443):
            score += 3
            reasons.append(f"Non-standard port: {port}")
    except Exception:
        pass

    oddchars = re.findall(r'[%\$\\\^`\<\>\{\}\|]', raw_url)
    if len(oddchars) >= 4:
        score += 4
        reasons.append("Many odd/escape characters in URL")

    if re.search(r'-{2,}', host):
        score += 2
        reasons.append("Multiple consecutive hyphens in host")

    if re.search(r'\.\d+$', host):
        score += 6
        reasons.append("Host ends with numeric label (weird TLD)")

    verdict = "clean"
    if score >= 30:
        verdict = "highly suspicious"
    elif score >= 12:
        verdict = "suspicious"
    elif score >= 6:
        verdict = "potentially suspicious"

    parsed_dict = {
        "scheme": parsed.scheme,
        "hostname": parsed.hostname,
        "port": parsed.port,
        "path": parsed.path,
        "netloc": parsed.netloc,
        "params": parsed.params,
        "query": parsed.query,
        "fragment": parsed.fragment
    }

    return score, {"verdict": verdict, "reasons": reasons, "parsed": parsed_dict, "raw_parsed": parsed}

# ---------------- simple blocklist loader / checker ----------------
def load_blocklist(path):
    p = Path(path)
    if not p.exists():
        return {"domains": set(), "ips": set(), "url_prefixes": set()}
    domains, ips, url_prefixes = set(), set(), set()
    for raw in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("|"):
            url_prefixes.add(line[1:].strip())
        elif re.match(r'^\d+\.\d+\.\d+\.\d+$', line):
            ips.add(line)
        else:
            domains.add(line.lower().lstrip("."))
    return {"domains": domains, "ips": ips, "url_prefixes": url_prefixes}

def check_blocklist(parsed_url_obj, block):
    raw = parsed_url_obj.geturl()
    for pref in block["url_prefixes"]:
        if raw.startswith(pref):
            return True, f"Exact URL prefix match to blocklist: {pref}"

    host = parsed_url_obj.hostname or ""
    h = host.lower().rstrip(".")
    for dom in block["domains"]:
        if h == dom or h.endswith("." + dom):
            return True, f"Domain match to blocklist: {dom}"

    try:
        if is_ip(h) and h in block["ips"]:
            return True, f"IP match to blocklist: {h}"
    except Exception:
        pass
    return False, None

# ---------------- CLI / main ----------------
def main():
    p = argparse.ArgumentParser(description="Minimal safe phishing URL checker (+ optional safe network metadata)")
    p.add_argument("urls", nargs="+", help="URL(s) to check")
    p.add_argument("--blocklist", "-b", help="Local blocklist file path")
    p.add_argument("--json", action="store_true", dest="json_out", help="Emit JSON output")
    args = p.parse_args()

    block = load_blocklist(args.blocklist) if args.blocklist else None

    for u in args.urls:
        score, data = score_url(u)
        parsed = urlparse(u if re.match(r'^[a-zA-Z][a-zA-Z0-9+\-.]*://', u) else ("http://" + u))

        if block:
            blk_hit, blk_reason = check_blocklist(parsed, block)
            if blk_hit:
                score += 50
                data["verdict"] = "highly suspicious"
                data["reasons"].insert(0, blk_reason)

        out = {
            "url": u,
            "score": score,
            "verdict": data["verdict"],
            "reasons": data["reasons"],
            "parsed": data["parsed"]
        }

        if args.json_out:
            print(json.dumps(out, ensure_ascii=False))
        else:
            print(f"\nURL: {out['url']}")
            print(f"Score: {out['score']}  — {out['verdict']}")
            if out["reasons"]:
                print("Reasons:")
                for r in out["reasons"]:
                    print("  - " + r)
            else:
                print("No heuristic issues found.")

if __name__ == "__main__":
    main()