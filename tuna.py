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

# ---------------- heuristics / small lists (from your earlier script) ----------------
SHORTENER_DOMAINS = {
    # general & popular
    "bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","buff.ly","is.gd","rb.gy",
    "tiny.cc","shorturl.at","rebrand.ly","cutt.ly","shorte.st","adf.ly","lnkd.in",
    "clck.ru","trib.al","bit.do","soo.gd","t2m.io","v.gd","1url.com","yourls.org",
    "smarturl.it","zpr.io","qps.ru","po.st","snip.ly","flip.it","s.id","short.cm",
    # newer or regional shorteners
    "chilp.it","linktr.ee","lnk.bio","lnk.to","urlzs.com","kutt.it","gg.gg",
    "t.ly","short.io","short.gy","shorten.sh","x.co","owllink.co","buff.link",
    "tiny.ie","cut.ly","short.gy","v.ht","tiny.pl","ulvis.net","linklyhq.com",
    "urlr.me","adcrun.ch","short.cm","short.cm","miniurl.pw","shorturl.is",
    "tinyurlshort.com","safelinkreview.com","shrinkurl.io","u.to","u.bb",
    "linkbee.com","moourl.com","short2win.com","d.pr","href.li","tlink.io",
    # tracking / redirector services
    "mailchi.mp","lnk.to","go.aws","go.microsoft.com","click.aliyun.com",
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

    # userinfo
    if "@" in netloc:
        score += 10
        reasons.append("Contains userinfo (username@) in URL")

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

    if "@" in raw_url:
        score += 2
        if "@" not in reasons:
            reasons.append("Contains '@' in URL")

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
    # parsed_url_obj is urllib.parse.ParseResult or similar with geturl()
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

# ---------------- safe network metadata collection ----------------
# We'll do iterative HEADs (no body), follow limited redirects, capture headers and TLS cert info.
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # prevent automatic following; we'll manage redirects manually
        return None

def fetch_head_chain(url, timeout=6, max_redirects=3, allow_get=False):
    """
    Returns dict:
      { "success": bool,
        "error": null or "string",
        "attempts": [ {url, status, headers, reason, location} ... ],
        "final": {url, status, headers, reason} or None,
        "ips": [..],
        "tls": {subject,issuer,notAfter,..} or None
      }
    """
    result = {"success": False, "error": None, "attempts": [], "final": None, "ips": [], "tls": None}
    cur = url
    redirects = 0
    opener = urllib.request.build_opener(_NoRedirect())
    # set a safe User-Agent that doesn't look like a browser
    headers = {"User-Agent": "phish-check-safe/1.0 (+https://example)"} 

    while True:
        if redirects > max_redirects:
            result["error"] = f"Max redirects ({max_redirects}) exceeded"
            return result
        try:
            req = urllib.request.Request(cur, headers=headers, method="HEAD")
            # perform HEAD
            resp = opener.open(req, timeout=timeout)
            status = getattr(resp, "status", None) or getattr(resp, "code", None)
            hdrs = dict(resp.getheaders())
            location = hdrs.get("Location") or hdrs.get("location")
            result["attempts"].append({
                "url": cur,
                "status": status,
                "headers": hdrs,
                "location": location
            })
            # if redirect-like status and a Location, follow manually
            if status in (301, 302, 303, 307, 308) and location:
                # resolve relative location
                new = urllib.request.urljoin(cur, location)
                redirects += 1
                cur = new
                continue
            else:
                # not a redirect or no Location header -> done
                result["final"] = {"url": cur, "status": status, "headers": hdrs}
                result["success"] = True
                break
        except urllib.error.HTTPError as e:
            # Some servers respond to HEAD with 405 Method Not Allowed — allow GET optionally
            status = getattr(e, "code", None)
            hdrs = dict(e.headers) if hasattr(e, "headers") and e.headers else {}
            location = hdrs.get("Location") or hdrs.get("location")
            result["attempts"].append({
                "url": cur,
                "status": status,
                "headers": hdrs,
                "location": location,
                "error": str(e)
            })
            if status in (301,302,303,307,308) and location:
                new = urllib.request.urljoin(cur, location)
                redirects += 1
                cur = new
                continue
            # If 405 and allow_get True, try GET but only to fetch headers (no body read)
            if status == 405 and allow_get:
                try:
                    req2 = urllib.request.Request(cur, headers=headers, method="GET")
                    resp2 = opener.open(req2, timeout=timeout)
                    status2 = getattr(resp2, "status", None) or getattr(resp2, "code", None)
                    hdrs2 = dict(resp2.getheaders())
                    result["attempts"].append({
                        "url": cur,
                        "status": status2,
                        "headers": hdrs2,
                        "location": hdrs2.get("Location")
                    })
                    result["final"] = {"url": cur, "status": status2, "headers": hdrs2}
                    result["success"] = True
                    break
                except Exception as e2:
                    result["error"] = f"GET after HEAD 405 failed: {e2}"
                    return result
            else:
                # other HTTPError - treat as final (we captured info)
                result["final"] = {"url": cur, "status": status, "headers": hdrs}
                result["error"] = f"HTTP error: {e}"
                return result
        except Exception as e:
            result["error"] = f"Network error: {e}"
            return result

    # DNS resolution for final host
    try:
        parsed = urlparse(result["final"]["url"])
        host = parsed.hostname
        if host:
            infos = socket.getaddrinfo(host, parsed.port or 0, proto=socket.IPPROTO_TCP)
            ips = sorted({info[4][0] for info in infos})
            result["ips"] = ips
    except Exception:
        result["ips"] = []

    # TLS certificate info (if https)
    try:
        parsed = urlparse(result["final"]["url"])
        if parsed.scheme == "https" and parsed.hostname:
            host = parsed.hostname
            port = parsed.port or 443
            ctx = ssl.create_default_context()
            # very short timeout socket
            with socket.create_connection((host, port), timeout=6) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    # extract some useful fields
                    subj = cert.get("subject", ())
                    issuer = cert.get("issuer", ())
                    def _first_name(entries):
                        for part in entries:
                            for k,v in part:
                                return v
                        return None
                    subject_cn = None
                    for t in subj:
                        for k,v in t:
                            if k.lower() == "commonname":
                                subject_cn = v
                                break
                        if subject_cn:
                            break
                    issuer_cn = None
                    for t in issuer:
                        for k,v in t:
                            if k.lower() == "commonname":
                                issuer_cn = v
                                break
                        if issuer_cn:
                            break
                    result["tls"] = {
                        "subject_common_name": subject_cn,
                        "issuer_common_name": issuer_cn,
                        "notBefore": cert.get("notBefore"),
                        "notAfter": cert.get("notAfter"),
                        "serialNumber": cert.get("serialNumber"),
                    }
    except Exception:
        # don't fail the whole check on TLS issues
        pass

    return result

# ---------------- printing / JSON output ----------------
def print_result(url, parsed_url_obj, score, data, block, fetch_meta, json_out):
    out = {
        "url": url,
        "score": score,
        "verdict": data["verdict"],
        "reasons": data["reasons"],
        "parsed": {
            "scheme": data["parsed"]["scheme"],
            "hostname": data["parsed"]["hostname"],
            "port": data["parsed"]["port"],
            "path": data["parsed"]["path"],
            "query": data["parsed"]["query"],
        },
        "blocklist_hit": False,
        "network": None
    }

    # blocklist check (if provided)
    if block:
        blk_hit, blk_reason = check_blocklist(parsed_url_obj, block)
        if blk_hit:
            out["blocklist_hit"] = True
            out["reasons"].insert(0, blk_reason)
            # elevate score and verdict
            out["score"] = score + 50
            out["verdict"] = "highly suspicious"

    # optionally attach fetch metadata
    if fetch_meta is not None:
        out["network"] = fetch_meta

    if json_out:
        print(json.dumps(out, ensure_ascii=False))
    else:
        # human-friendly print
        print(f"\nURL: {out['url']}")
        print(f"Score: {out['score']}  — {out['verdict']}")
        if out["reasons"]:
            print("Reasons:")
            for r in out["reasons"]:
                print("  - " + r)
        else:
            print("No heuristic issues found.")
        if out["blocklist_hit"]:
            print("Blocklist: HIT")
        if out["network"] is not None:
            net = out["network"]
            if net.get("error"):
                print(f"Network: ERROR — {net['error']}")
            else:
                print("Network metadata:")
                print(f"  Final URL: {net['final']['url']}")
                print(f"  Final status: {net['final']['status']}")
                if net.get("ips"):
                    print(f"  Resolved IPs: {', '.join(net['ips'])}")
                if net.get("tls"):
                    tls = net["tls"]
                    print(f"  TLS cert CN: {tls.get('subject_common_name')}  issuer: {tls.get('issuer_common_name')}")
                print("  Redirect chain:")
                for a in net.get("attempts", []):
                    loc = a.get("location") or ""
                    print(f"    - {a['url']}  status={a.get('status')}  location={loc}")

# ---------------- CLI / main ----------------
def main():
    p = argparse.ArgumentParser(description="Minimal safe phishing URL checker (+ optional safe network metadata)")
    p.add_argument("urls", nargs="+", help="URL(s) to check")
    p.add_argument("--blocklist", "-b", help="Local blocklist file path")
    p.add_argument("--json", action="store_true", dest="json_out", help="Emit JSON output")
    p.add_argument("--fetch", action="store_true", help="Perform safe network metadata collection (HEAD requests only)")
    p.add_argument("--allow-get", action="store_true", help="If HEAD gets 405, allow GET (use with caution)")
    p.add_argument("--timeout", type=int, default=6, help="Network timeout seconds (default 6)")
    p.add_argument("--max-redirects", type=int, default=3, help="Max redirects to follow when fetching (default 3)")
    args = p.parse_args()

    block = load_blocklist(args.blocklist) if args.blocklist else None

    for u in args.urls:
        # static score
        score, data = score_url(u)
        parsed = urlparse(u if re.match(r'^[a-zA-Z][a-zA-Z0-9+\-.]*://', u) else ("http://" + u))
        fetch_meta = None
        if args.fetch:
            # explicit user request — perform safe network operations
            fetch_meta = fetch_head_chain(parsed.geturl(), timeout=args.timeout, max_redirects=args.max_redirects, allow_get=args.allow_get)
        print_result(u, parsed, score, data, block, fetch_meta, args.json_out)

if __name__ == "__main__":
    main()
