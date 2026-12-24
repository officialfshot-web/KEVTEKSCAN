"""Parse machine-readable tool output into findings. No AI, precompiled regex / JSON only.

Each parse_* takes raw tool output (already captured on Kali) and returns a list of
findings {sev, check, where, what, fix, exposure} for the scorer. Pure and deterministic,
so it can be benchmarked in isolation and replayed from logged outputs.
"""
import json
import re
import xml.etree.ElementTree as ET
from urllib.parse import urljoin, urlsplit

# Path classification (ported from scan.sh), matched against the discovered path.
SECRET = re.compile(r"(^|/)\.env[\w.-]*$|(^|/)\.git/", re.I)
DUMP = re.compile(r"\.(sql|zip|tar|gz|tgz|bak|7z|rar|sqlite3?|db|pem|key)$", re.I)
ADMIN = re.compile(r"(^|/)(admin\w*|dashboards?|panel|cpanel|manage\w*|console|phpmyadmin|adminer\S*|actuator|settings|users?|accounts?|internal|private|control)(/|\.|$)", re.I)
INFO = re.compile(r"(^|/)(api|graphql|swagger\S*|openapi\S*|docs|backups?|config\w*|logs?|debug|metrics|server-status|server-info|phpinfo\S*|info\.php|test|dev|staging|old)(/|\.|$)", re.I)
STATIC = re.compile(r"(favicon|robots\.txt|sitemap|manifest|\.well-known|apple-touch)|\.(css|js|map|png|jpe?g|gif|svg|ico|woff2?|ttf|webp)$", re.I)

RISKY = {21: "FTP", 23: "Telnet", 135: "RPC", 139: "SMB", 445: "SMB", 1433: "SQL Server",
         2375: "Docker API", 3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL",
         5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"}

NIKTO_FIX = [(r"header|x-frame|hsts|content-security|x-content-type", "Add the missing security header in the web-server config"),
             (r"cookie", "Set Secure, HttpOnly and SameSite on the cookie"),
             (r"outdated|obsolete", "Update this software"),
             (r"index(ing|es)", "Turn off directory listing"),
             (r"method", "Turn off HTTP methods you don't use")]


def parse_nmap(xml_text, host):
    out = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return out
    for p in root.iter("port"):
        st = p.find("state")
        if st is None or st.get("state") != "open":
            continue
        n = int(p.get("portid"))
        s = p.find("service")
        svc = " ".join(filter(None, (s.get("name"), s.get("product"), s.get("version")))) if s is not None else "unknown"
        if n in (80, 443):
            continue
        if s is not None and s.get("method") == "table":
            svc = "service not identified"      # nmap is only guessing from the port number
        if n in RISKY:
            out.append(dict(sev="high", check="ports", where=f"{host}:{n}", exposure="unauth",
                            what=f"{RISKY[n]} reachable on the network ({svc})",
                            fix="Firewall it so only hosts that need it can connect"))
        else:
            out.append(dict(sev="low", check="ports", where=f"{host}:{n}", exposure="",
                            what=f"Open port ({svc})", fix="Close it if unused"))
    return out


def parse_ffuf(json_text, base_url):
    """ffuf -of json. A 200 on a sensitive path = unauth exposure; 301/308 noted low."""
    out = []
    try:
        results = json.loads(json_text).get("results", [])
    except (ValueError, AttributeError):
        return out
    seen = set()
    for r in results:
        path = (r.get("input") or {}).get("FUZZ", "")
        status = r.get("status")
        if not path or path in seen:
            continue
        seen.add(path)
        where = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
        if status in (401, 403):
            out.append(dict(sev="low", check="paths", where=where, exposure="",
                            what=f"Path exists but access denied ({status})",
                            fix="Confirm it should be reachable; restrict or remove it"))
            continue
        if status not in (200, 301, 308):
            continue
        live = status == 200
        if SECRET.search(path):
            out.append(dict(sev="critical", check="paths", where=where, exposure="unauth",
                            what="Secret file (.env/.git) served publicly",
                            fix="Block it at the web server, then rotate every secret it held"))
        elif DUMP.search(path):
            out.append(dict(sev="critical", check="paths", where=where, exposure="unauth",
                            what="Backup/key file downloadable", fix="Move it out of the web root; rotate secrets"))
        elif ADMIN.search(path):
            out.append(dict(sev="high", check="paths", where=where, exposure="unauth" if live else "",
                            what=f"Admin-type page reachable ({status})", fix="Require login for this path"))
        elif INFO.search(path) and not STATIC.search(path):
            out.append(dict(sev="medium", check="paths", where=where, exposure="unauth" if live else "",
                            what=f"Internal-looking page reachable ({status})", fix="Require login, or remove if unused"))
    return out


def parse_nikto(json_text, base_url):
    out = []
    try:
        data = json.loads(json_text)
    except ValueError:
        return out

    def walk(x):
        if isinstance(x, dict):
            if x.get("msg"):
                yield x
            x = list(x.values())
        if isinstance(x, list):
            for y in x:
                yield from walk(y)

    seen = set()
    for v in walk(data):
        msg = re.sub(r"\s+", " ", v["msg"]).strip()[:140]
        path = v.get("url") or "/"
        where = path if str(path).startswith("http") else urljoin(base_url, path)
        key = (msg, where)
        if key in seen:
            continue
        seen.add(key)
        fix = next((t for rx, t in NIKTO_FIX if re.search(rx, msg, re.I)), "Review by hand; restrict or remove it")
        out.append(dict(sev="low", check="nikto", where=where, exposure="", what=msg, fix=fix))
    return out


def parse_sqlmap(log_text, base_url):
    out, seen = [], set()
    for m in re.finditer(r"Parameter: ([\w\[\]]+) \(([\w ]+)\)\s*\n(?:\s+Type: (.+)\n)?(?:\s+Title: (.+)\n)?", log_text or ""):
        param, where, typ, title = m.groups()
        key = (param, where)
        if key in seen:
            continue
        seen.add(key)
        what = f"SQL injection confirmed: '{param}' ({where})" + (f" - {title}" if title else "")
        out.append(dict(sev="critical", check="sqlmap", where=base_url, exposure="unauth",
                        what=what[:140], proof=f"sqlmap confirmed it ({typ or 'injectable'})",
                        fix="Use parameterized queries / an ORM; never build SQL from this input directly"))
    return out


MSF_SEV = {"vnc_none_auth": "high", "mssql_ping": "low", "rdp_scanner": "low"}
MSF_NOISE = re.compile(r"Scanned \d+ of \d+ hosts|module execution completed|Unknown datastore option|"
                        r"Caught exception|Auxiliary failed|Server Information", re.I)

def parse_msf(log_text, host):
    """log_text is our own labscan.sh output: blocks starting with '=== <port> <module> ==='
    followed by that module's msfconsole output. Real msfconsole scanner modules report their
    findings on '[*]' lines shaped 'host - message' (table rows and status noise don't start
    with a bracket at all, so they're never picked up); '[+]' is used by a few modules for a
    stronger positive (e.g. vnc_none_auth). No exploit/ modules are ever run; see labscan.sh."""
    out, seen = [], set()
    port = mod = None
    for line in (log_text or "").splitlines():
        m = re.match(r"=== (\d+) (\S+) ===", line)
        if m:
            port, mod = m.group(1), m.group(2)
            continue
        m2 = re.match(r"\[(\+|\*)\]\s+(?:\S+\s+-\s+)?(.*)", line)
        if not m2:
            continue
        msg = m2.group(2).strip()
        if not msg or " => " in line or MSF_NOISE.search(msg):
            continue
        name = (mod or "").split("/")[-1]
        key = (port, msg)
        if key in seen:
            continue
        seen.add(key)
        sev = MSF_SEV.get(name, "low") if m2.group(1) == "*" else "medium"
        sev = MSF_SEV.get(name, sev)
        out.append(dict(sev=sev, check="msf", where=f"{host}:{port}" if port else host,
                        exposure="unauth" if sev not in ("low",) else "",
                        what=msg[:160], proof=f"metasploit {name}" if name else "metasploit",
                        fix="Review this service's exposure and configuration"))
    return out


def parse_creds(log_text, base_url):
    """log_text is our own labscan.sh output: blocks starting with '=== <url> ===' then one
    '[+] user:pass worked' line if a default login was found. Confirmed by a real 200 from
    the server with those credentials, not a guess."""
    out, seen = [], set()
    url = None
    for line in (log_text or "").splitlines():
        m = re.match(r"=== (\S+) ===", line)
        if m:
            url = m.group(1)
            continue
        m2 = re.match(r"\[\+\]\s+(\S+):(\S*)\s+worked", line)
        if not m2 or not url or url in seen:
            continue
        seen.add(url)
        user, pw = m2.group(1), m2.group(2)
        out.append(dict(sev="critical", check="creds", where=url, exposure="unauth",
                        what=f"Default login still works: {user}:{pw or '(blank)'}"[:160],
                        proof=f"Logged in with {user}:{pw or '(blank)'}",
                        fix="Change this password immediately; it's a well-known default"))
    return out


def parse_dalfox(json_text, base_url):
    # dalfox -f json writes one JSON object per run ({"findings":[...], "meta":{...}});
    # the scan concatenates one such object per target, so read however many are present.
    out, seen, dec, text, i = [], set(), json.JSONDecoder(), (json_text or ""), 0
    while i < len(text):
        while i < len(text) and text[i].isspace():
            i += 1
        if i >= len(text):
            break
        try:
            d, i = dec.raw_decode(text, i)
        except ValueError:
            break
        for f in (d.get("findings") or []):
            if f.get("type") != "V":
                continue
            param, where = f.get("param") or "?", str(f.get("data") or base_url)[:300]
            if (param, where) in seen:
                continue
            seen.add((param, where))
            out.append(dict(sev="high", check="dalfox", where=where, exposure="unauth",
                            what=f"Reflected XSS confirmed in '{param}'"[:140],
                            proof=str(f.get("evidence") or f.get("message_str") or "")[:140],
                            fix="Escape/encode this input before it reaches the page, or strip it server-side"))
    return out


def parse_jwt(json_text, base_url):
    try:
        d = json.loads(json_text or "{}")
    except ValueError:
        return []
    out = []
    if d.get("none_alg"):
        out.append(dict(sev="critical", check="jwt", where=base_url, exposure="unauth",
                        what="A login token on this site accepts alg \"none\" (no signature needed)",
                        fix="Reject tokens with alg=none; pin the expected algorithm in the verifier"))
    if d.get("cracked_secret"):
        out.append(dict(sev="critical", check="jwt", where=base_url, exposure="unauth",
                        what="A login token's signing secret is a common/weak value",
                        proof="Matched against a short list of commonly reused secrets",
                        fix="Use a long, random signing secret (32+ random bytes) and rotate it"))
    return out


SECRET_FIX = {
    "private_key_block": "Remove the private key from anything served to a browser; rotate it, it is now public",
}


def parse_secrets(raw_json, base_url):
    try:
        items = json.loads(raw_json or "[]")
    except ValueError:
        return []
    out = []
    for it in items[:10]:
        kind = it.get("kind", "secret")
        label = kind.replace("_", " ")
        out.append(dict(sev="high", check="secrets", where=it.get("where", base_url), exposure="unauth",
                        what=f"Looks like an exposed {label} in the page or its JS ({it.get('match', '')})"[:140],
                        fix=SECRET_FIX.get(kind, "Pull this out of the client-side code; load it server-side and rotate it")))
    return out


def parse_subs(raw_json, main_host):
    alive = []
    for line in (raw_json or "").splitlines():
        try:
            d = json.loads(line)
            h = str(d.get("input") or d.get("url") or "").split("://")[-1].split("/")[0]
        except (ValueError, KeyError, TypeError):
            continue
        if h and h != main_host:
            alive.append(h)
    if not alive:
        return []
    alive = sorted(set(alive))[:20]
    return [dict(sev="low", check="subs", where=main_host, exposure="", group="info",
                what=f"{len(alive)} other subdomain{'s' * (len(alive) > 1)} answering: " + ", ".join(alive),
                fix="Check each one is meant to be public; retire or lock down anything forgotten (old staging, test, demo sites)")]


def parse_nuclei(jsonl, base_url):
    out, seen = [], set()
    for line in (jsonl or "").splitlines():
        try:
            d = json.loads(line)
            info = d["info"]
            sev, name = info["severity"], str(info["name"])[:140]
        except (ValueError, KeyError, TypeError):
            continue          # half-written line while the scan is still running
        where = str(d.get("matched-at") or base_url)[:300]
        if sev not in ("low", "medium", "high", "critical") or (name, where) in seen:
            continue
        seen.add((name, where))
        fix = re.sub(r"\s+", " ", str(info.get("remediation") or "")).strip()[:200]
        out.append(dict(sev=sev, check="nuclei", where=where, exposure="", what=name,
                        fix=fix or f"Update or lock down what matched ({d.get('template-id', 'nuclei')})"))
    return out


def parse_wpscan(json_text, base_url):
    out = []
    try:
        d = json.loads(json_text)
    except ValueError:
        return out
    parts = [("WordPress core", d.get("version") or {})]
    mt = d.get("main_theme") or {}
    if mt:
        parts.append(("theme " + (mt.get("slug") or "?"), mt))
    for k in ("plugins", "themes"):
        for slug, x in (d.get(k) or {}).items():
            parts.append((f"{k[:-1]} {slug}", x))
    for name, x in parts:
        if not isinstance(x, dict):
            continue
        for v in x.get("vulnerabilities") or []:
            out.append(dict(sev="high", check="wp", where=base_url, exposure="",
                            what=f"{name}: {v.get('title')}"[:140],
                            fix=f"Update to {v.get('fixed_in') or 'a fixed version, or remove it'}"))
        if x.get("outdated") or x.get("status") == "insecure":
            out.append(dict(sev="medium", check="wp", where=base_url, exposure="",
                            what=f"{name} is out of date", fix="Update it"))
    return out


def parse_whatweb(text):
    """Returns the detected tech list (recon context, not scored findings)."""
    try:
        data = json.loads(text)
        plugins = data[0].get("plugins", {}) if isinstance(data, list) and data else {}
        return sorted(plugins.keys())
    except (ValueError, IndexError, AttributeError):
        return sorted(set(re.findall(r"\[([A-Za-z][\w .-]{1,30})\]", text)))


def _obj(text):
    try:
        d = json.loads(text or "{}")
        return d if isinstance(d, dict) else {}
    except ValueError:
        return {}


def parse_facts(facts_text, pace_text, base_url):
    """Encryption problems from facts.json, and outages from pace.json."""
    f, pace, out = _obj(facts_text), _obj(pace_text), []
    t = f.get("tls") or {}

    def add(sev, check, what, fix):
        out.append(dict(sev=sev, check=check, where=base_url, exposure="", what=what, fix=fix))
    days = t.get("days_left")
    if t.get("error"):
        add("high", "tls", f"Browsers don't trust the certificate ({t['error']})"[:140], "Install a valid certificate for this exact name")
    elif days is not None and days < 14:
        add("medium", "tls", f"Certificate expires in {days} days", "Renew it now and turn on automatic renewal")
    if t.get("old"):
        add("medium", "tls", f"Old encryption still accepted ({t['old']})", "Allow only TLS 1.2 and 1.3")
    if f.get("plain_http"):
        add("medium", "tls", "Site also works without encryption", "Redirect every http:// request to https://")
    if pace.get("outages"):
        add("medium", "load", "Site stopped answering during the scan", "Check server memory and crash logs; add rate limiting")
    return out


HEADERS = {"content-security-policy": "content policy", "strict-transport-security": "HSTS", "x-content-type-options": "no-sniff",
           "x-frame-options": "framing", "referrer-policy": "referrer", "permissions-policy": "permissions"}


def facts_profile(raw):
    """Everything else the site gave away. Context, not scored."""
    f, pace, p = _obj(raw.get("facts")), _obj(raw.get("pace")), []

    def add(label, value):
        if value:
            p.append({"label": label, "value": str(value)[:600]})
    if f.get("status"):
        h = dict(f.get("headers") or [])
        add("Server says", " · ".join(filter(None, (h.get("server"), h.get("x-powered-by"), f.get("generator")))))
        have = [n for k, n in HEADERS.items() if k in h]
        add("Protection headers", f"{len(have)} of {len(HEADERS)} set · missing: " + ", ".join(n for k, n in HEADERS.items() if k not in h)
            if len(have) < len(HEADERS) else "all set")
        if h.get("access-control-allow-origin") == "*":
            add("Cross-site access", "any website can read its responses")
        add("Cookies", " · ".join(c["name"] + (" (missing " + ", ".join(m) + ")" if (m := [n for n in ("secure", "httponly", "samesite") if not c[n]]) else " (safe flags set)")
                                  for c in f.get("cookies") or []))
        add("Outside scripts", ", ".join(f.get("scripts_from") or []))
        add("robots.txt hides", ", ".join(f.get("robots") or []))
        add("Sitemap", f"{f['sitemap']} pages" if f.get("sitemap") else "")
        add("Security contact", "security.txt found" if f.get("security_txt") else "none published")
        add("Methods allowed", f.get("methods"))
        add("Login form", "on the front page" if f.get("password_form") else "")
    t = f.get("tls") or {}
    add("Certificate", " · ".join(filter(None, (t.get("issuer"), t.get("version"), f"{t['days_left']} days left" if t.get("days_left") is not None else ""))))
    if t.get("names"):
        add("Certificate names", ", ".join(t["names"]))
    hits = []
    for k in ("ffuf0", "ffuf" if raw.get("ffuf") else "ffuf1"):
        for r in _obj(raw.get(k)).get("results") or []:
            hits.append(f"/{(r.get('input') or {}).get('FUZZ', '')} ({r.get('status')}, {r.get('length')} B)")
    add("Paths found", f"{len(hits)}: " + ", ".join(hits) if hits else "")
    if pace:
        add("Scan pace", f"{pace.get('checks')} of {pace.get('planned')} paths checked · up to {pace.get('top')} a second"
            + (f" · slowed to {pace['lowest']}" if pace.get("lowest", 0) < pace.get("top", 0) else " · never had to slow down")
            + (f" · site went down {pace['outages']} time(s)" if pace.get("outages") else "")
            + (" · stopped early to protect the site" if pace.get("gave_up") else ""))
    return p


TOOL_ERROR = re.compile(r"unable to connect|error limit|timed? ?out|^error|host maximum execution|no web server|could not|scan terminated", re.I)
HEADER_MSG = re.compile(r"security header missing|x-frame-options|x-content-type-options|strict-transport|content-security|referrer-policy|permissions-policy", re.I)


def _spot(where, base_url):
    """One name per place: /admin, /admin/ and /admin/index.html are the same page, and everything in /.git/ is one leak."""
    if not where.startswith(base_url):
        return where
    path = re.sub(r"/(index\.\w+)?$", "", where[len(base_url):].split("?")[0]).lower()
    return "/.git" if path.startswith("/.git/") else path or "/"


def triage(found, raw, base_url):
    """Sort useful from noise with fixed rules. Returns (findings, counts of what was set aside).

    fix = proven or directly measured and serious, check = look at it by hand, info = good to know.
    """
    base_url = base_url.rstrip("/")
    proof, facts, port = _obj(raw.get("proof")), _obj(raw.get("facts")), urlsplit(base_url).port
    aside, keep, spots, headers = {"repeats": 0, "tool errors": 0, "false alarms": 0}, [], set(), set()
    nikto_dupes = {}   # same message, different page: keep the first, count the rest instead of repeating them
    for f in found:
        f, spot = dict(f), _spot(f["where"], base_url)
        if f["check"] == "nikto":
            if TOOL_ERROR.search(f["what"]):
                aside["tool errors"] += 1
                continue
            if HEADER_MSG.search(f["what"]):
                m = re.search(r"missing: ([\w-]+)", f["what"])
                headers.update([m.group(1).lower()] if m else [])
                aside["repeats"] += 1
                continue
            if spot != "/" and spot in spots:
                aside["repeats"] += 1
                continue
            if f["what"] in nikto_dupes:
                nikto_dupes[f["what"]] += 1
                aside["repeats"] += 1
                continue
            nikto_dupes[f["what"]] = 0
        elif f["check"] == "paths":
            state, why = proof.get(f["where"][len(base_url):].lstrip("/")) or ("unknown", "")
            if state == "no":
                spots.add(spot)            # so nikto can't bring it back
                aside["false alarms"] += 1
                continue
            if spot in spots:
                aside["repeats"] += 1
                continue
            spots.add(spot)
            if state == "login":
                f.update(sev="low", exposure="", what="Private page found, but it's protected", proof=why, fix="Nothing to do if you expected it")
            elif state == "yes":
                f["proof"] = why
                if why == "Opened without a login":
                    f.update(exposure="unauth", what=re.sub(r" \(30[18]\)$", "", f["what"]))
        elif f["check"] == "ports" and port and f["where"].endswith(f":{port}"):
            aside["repeats"] += 1      # the site being scanned, not a surprise open port
            continue
        serious = f["sev"] in ("critical", "high")
        f["group"] = "fix" if serious and (f.get("proof") or f["check"] != "paths") else "info" if f["sev"] == "low" else "check"
        keep.append(f)
    if facts.get("status"):
        have = dict(facts.get("headers") or [])
        headers = {h for h in HEADERS if h not in have}
    if not base_url.startswith("https"):
        headers.discard("strict-transport-security")   # browsers ignore it without https
    if headers:
        keep.append(dict(sev="low", check="headers", where=base_url + "/", exposure="", group="info",
                         what=f"{len(headers)} protection header{'s' * (len(headers) > 1)} missing: " + ", ".join(sorted(headers)),
                         fix="Add them in the web-server config"))
    for f in keep:
        n = nikto_dupes.get(f["what"])
        if n:
            f["what"] += f" (also seen on {n} other page{'s' * (n > 1)})"
    return keep, aside


def parse_all(raw: dict, host: str, base_url: str):
    """raw maps stage -> output text. Returns combined findings for the scorer."""
    f = []
    if "nmap" in raw:
        f += parse_nmap(raw["nmap"], host)
    f += parse_ffuf(raw.get("ffuf0") or "", base_url)                       # the serious files, checked first
    f += parse_ffuf(raw.get("ffuf") or raw.get("ffuf1") or "", base_url)    # ffuf1 = found so far, mid-scan
    f += parse_facts(raw.get("facts"), raw.get("pace"), base_url)
    if "nikto" in raw:
        f += parse_nikto(raw["nikto"], base_url)
    f += parse_nuclei(raw.get("nuclei"), base_url)
    f += parse_subs(raw.get("subs"), host)
    if "sqlmap" in raw:
        f += parse_sqlmap(raw["sqlmap"], base_url)
    if "dalfox" in raw:
        f += parse_dalfox(raw["dalfox"], base_url)
    if "jwt" in raw:
        f += parse_jwt(raw["jwt"], base_url)
    if "secrets" in raw:
        f += parse_secrets(raw["secrets"], base_url)
    if "wpscan" in raw:
        f += parse_wpscan(raw["wpscan"], base_url)
    if "msf" in raw:
        f += parse_msf(raw["msf"], host)
    if "creds" in raw:
        f += parse_creds(raw["creds"], base_url)
    return triage(f, raw, base_url)[0]


def next_steps(found, raw, mode, active, fast):
    """Plain-English suggestions for what to try next - never acted on automatically, just
    shown. Deterministic rules over what ran and what it found; no AI, no guessing at the
    target's own security posture beyond what the data here actually shows."""
    out = []
    locked = [f for f in found if f["check"] in ("paths",) and re.search(r"protected|locked", f["what"], re.I)]
    if locked and not fast:
        out.append("Some areas came back locked/protected, but the default-login check didn't run "
                    "(it only runs with the practice-target box checked). Check that box and re-scan "
                    "to try a short list of common logins against anything that issues a real login "
                    "prompt.")
    elif locked and fast and "creds" not in raw:
        out.append("The default-login check did run, but none of the locked areas found actually "
                    "issued a real login prompt (HTTP 401) for it to try - they're just blocked pages. "
                    "Nothing more to try there automatically; a manual look is the next step if one matters.")
    elif locked and fast and "creds" in raw and not any(f["check"] == "creds" for f in found):
        out.append("The default-login check ran against a real login prompt and none of the 8 "
                    "common logins worked. That rules out the obvious ones, not a full login attempt "
                    "- worth a manual look at the login form itself if this area matters.")
    if "exploit_targets" not in raw and raw.get("sqlmap") is None and raw.get("dalfox") is None:
        pass  # nothing crawled to test - covered by the mode suggestion below if relevant
    if mode == "quick":
        out.append("This was a quick scan (shallower port list, shorter crawl, fewer templates). "
                    "A full scan covers more ports and spends longer finding injectable URLs.")
    if not active:
        out.append("Exploit-style Nuclei templates were skipped (the \"also test for exploitable "
                    "issues\" box wasn't checked). Checking it tries more of what it found instead "
                    "of only reporting it.")
    open_ports = [f for f in found if f["check"] == "ports" and f["sev"] != "low"]
    if open_ports and "msf" not in raw:
        out.append("Risky-looking ports turned up but the Metasploit version checks didn't run "
                    "(lab-speed targets only). If this is one of yours, re-scan with the "
                    "practice-target box checked.")
    if not out:
        out.append("Nothing obvious left to try from what this scan covered.")
    return out


def profile(raw: dict, host: str, base_url: str):
    """What the target IS, built from recon output: address, hosting, response,
    software, open ports, TLS names. Context for the report, not findings."""
    p = []
    hx = {}
    for line in (raw.get("httpx") or "").splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                hx = json.loads(line)
                break
            except ValueError:
                continue
    if hx:
        p.append({"label": "Address", "value": hx.get("url") or base_url})
        net = []
        if hx.get("cdn_name"):
            net.append(" ".join(x for x in (hx["cdn_name"], hx.get("cdn_type") or "") if x))
        if hx.get("cname"):
            net.append(hx["cname"][0])
        ips = ", ".join((hx.get("a") or [])[:3])
        if ips:
            net.append(ips)
        if net:
            p.append({"label": "Hosted on", "value": " · ".join(net)})
        code = hx.get("status_code")
        bits = [f"HTTP {code}"] if code else []
        if hx.get("content_type"):
            bits.append(hx["content_type"])
        if hx.get("tech"):
            bits.append("tech: " + ", ".join(hx["tech"]))
        p.append({"label": "Responds", "value": " · ".join(bits) or "no HTTP response"})
    try:
        wd = json.loads(raw.get("whatweb") or "[]")
        plugins = (wd[0].get("plugins") or {}) if isinstance(wd, list) and wd else {}
    except (ValueError, IndexError, AttributeError):
        plugins = {}
    title = (plugins.get("Title") or {}).get("string")
    if isinstance(title, list) and title:
        p.append({"label": "Page title", "value": str(title[0])[:120]})
    names = sorted(k for k in plugins if k not in ("IP", "Country", "HTTPServer", "Title"))
    if names:
        p.append({"label": "Software seen", "value": ", ".join(names)})
    ports = []
    try:
        root = ET.fromstring(raw.get("nmap") or "")
        for pt in root.iter("port"):
            st = pt.find("state")
            if st is None or st.get("state") != "open":
                continue
            s = pt.find("service")
            svc = " ".join(filter(None, [s.get("name") if s is not None else "",
                                        s.get("product") if s is not None else "",
                                        s.get("version") if s is not None else ""])).strip()
            ports.append(f"{pt.get('portid')}/{pt.get('protocol')}" + (f" {svc}" if svc else ""))
    except ET.ParseError:
        pass
    if ports:
        p.append({"label": "Open ports", "value": " · ".join(ports)})
    try:
        nd = json.loads(raw.get("nikto") or "{}")

        def walk(x):
            if isinstance(x, dict):
                if "ssl_info" in x and isinstance(x["ssl_info"], dict):
                    yield x["ssl_info"]
                for v in x.values():
                    yield from walk(v)
            elif isinstance(x, list):
                for y in x:
                    yield from walk(y)

        alt = next((s.get("altnames") for s in walk(nd) if s.get("altnames")), None)
        if alt:
            p.append({"label": "TLS cert covers", "value": alt})
    except ValueError:
        pass
    p += facts_profile(raw)
    everything = []
    for k, fn in (("ffuf0", parse_ffuf), ("ffuf" if raw.get("ffuf") else "ffuf1", parse_ffuf), ("nikto", parse_nikto)):
        everything += fn(raw.get(k) or "", base_url)
    aside = triage(everything, raw, base_url)[1]
    if any(aside.values()):
        p.append({"label": "Noise filtered out", "value": " · ".join(f"{k}: {n}" for k, n in aside.items() if n)})
    return p


def links(raw: dict, host: str):
    """Clickable URLs for every open TCP port, best-guess scheme. Recon context, not findings."""
    out, seen = [], set()
    try:
        root = ET.fromstring(raw.get("nmap") or "")
    except ET.ParseError:
        return out
    for pt in root.iter("port"):
        if pt.get("protocol") != "tcp":
            continue
        st = pt.find("state")
        if st is None or st.get("state") != "open":
            continue
        n = int(pt.get("portid"))
        if n in seen:
            continue
        seen.add(n)
        s = pt.find("service")
        svc = " ".join(filter(None, [s.get("name") if s is not None else "",
                                    s.get("product") if s is not None else ""])).strip()
        low = svc.lower()
        if n == 80:
            url = f"http://{host}"
        elif n == 443:
            url = f"https://{host}"
        else:
            scheme = "https" if n == 8443 or "ssl" in low or "https" in low else "http"
            url = f"{scheme}://{host}:{n}"
        out.append({"port": n, "service": svc, "url": url})
    return sorted(out, key=lambda x: x["port"])


if __name__ == "__main__":  # self-check
    B = "http://h:81"
    hit = lambda *p: json.dumps({"results": [{"input": {"FUZZ": x}, "status": c} for x, c in p]})
    R = {"ffuf0": hit((".env", 200), ("backup.zip", 200), (".git/HEAD", 200), (".git/config", 200)), "ffuf": hit(("admin", 301), ("admin/", 200), ("panel", 200)),
         "proof": json.dumps({".env": ["yes", "Real settings file"], "backup.zip": ["no", ""], "admin": ["yes", "Opened without a login"], "panel": ["login", ""]}),
         "nikto": json.dumps([{"msg": "Unable to connect to h:81."}, {"msg": ".env file found.", "url": "/.env"}, {"msg": "Suggested security header missing: referrer-policy."}, {"msg": "Something odd", "url": "/x"}])}
    got = {(_spot(f["where"], B), f["sev"], f["group"]) for f in parse_all(R, "h", B)}
    assert got == {("/.env", "critical", "fix"), ("/.git", "critical", "check"), ("/admin", "high", "fix"), ("/panel", "low", "info"), ("/x", "low", "info"), ("/", "low", "info")}, got
    assert parse_all({}, "h", B) == []
    print("parser self-check ok")
