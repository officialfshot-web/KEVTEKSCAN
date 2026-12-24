#!/usr/bin/env bash
# labscan.sh <scan_id> <target host[:port]> <quick|full>
# Runs the real recon/web tools against ONE target and saves machine-readable
# output into ~/scan/jobs/<id>/ for the Jarvis-side parser. No scoring, no AI here.
# Load by load: 1 facts (~1 s), 2 the files that matter most, 3 the heavy tools side by side.
set -u
ID="${1:?scan id}"; TARGET="${2:?target}"; MODE="${3:-quick}"
ACTIVE="${4:-no}"   # yes = also run exploit-style Nuclei templates, consented separately
FAST="${5:-no}"     # yes = this is the user's own test/practice target - skip the public-courtesy
                    # pacing and run it at lab speed, same as a LAN target. Never implied by the
                    # target's address; the user ticks it explicitly each time they run a scan.
HOST="${TARGET%%:*}"; PORT="${TARGET#*:}"; [ "$PORT" = "$TARGET" ] && PORT=""
JOB="$HOME/scan/jobs/$ID"; mkdir -p "$JOB"
# Anything that isn't a LAN address runs inside the Mullvad-only namespace, or not at all.
if ! [[ $HOST =~ ^(localhost|(10|127|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.[0-9.]+)$ ]] && ! ip link show wg-scan >/dev/null 2>&1; then
  if sudo -n ip netns exec scan ip link show wg-scan >/dev/null 2>&1; then
    exec sudo -n ip netns exec scan sudo -n -u "$USER" -H "$0" "$@"
  fi
  echo "{\"status\":\"error\",\"target\":\"$TARGET\",\"error\":\"VPN is down, scan not run\"}" > "$JOB/status.json"; exit 1
fi
renice -n 10 $$ >/dev/null 2>&1   # everything below inherits this, so the VM stays responsive

# Pick scheme + base URL: prefer https, fall back to http (lab targets are plain http).
if [ -n "$PORT" ]; then CANDIDATES=("https://$HOST:$PORT" "http://$HOST:$PORT"); else CANDIDATES=("https://$HOST" "http://$HOST"); fi
BASE=""
for c in "${CANDIDATES[@]}"; do
  if curl -sk -o /dev/null --connect-timeout 5 --max-time 8 "$c/"; then BASE="$c"; break; fi
done
[ -z "$BASE" ] && BASE="${CANDIDATES[-1]}"
echo "{\"status\":\"running\",\"target\":\"$TARGET\",\"mode\":\"$MODE\",\"base\":\"$BASE\",\"started\":$(date +%s)}" > "$JOB/status.json"

# Private-lab targets can take a brisk fuzzing rate; public hosts get a gentler one.
PRIVATE=$(python3 - "$HOST" <<'PY'
import ipaddress, socket, sys
h = sys.argv[1]
try:
    ip = ipaddress.ip_address(h)
except ValueError:
    try: ip = ipaddress.ip_address(socket.getaddrinfo(h, None, socket.AF_INET)[0][4][0])
    except Exception: sys.exit(1)
nets = [ipaddress.ip_network(c) for c in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
print(1 if (ip.is_loopback or any(ip in n for n in nets)) else 0)
PY
)

# Subdomains: only for a plain domain name, not an IP or a LAN target. Passive lookups only
# (public certificate-transparency / DNS sources) - nothing is sent to the target for this part.
SUB_T=$([ "$MODE" = full ] && echo 3m || echo 45s)
if ! [[ $HOST =~ ^[0-9.]+$ ]] && [ "$PRIVATE" != 1 ]; then
  { timeout "$SUB_T" subfinder -d "$HOST" -silent -duc 2>/dev/null; echo "$HOST"; } \
    | sort -u | timeout 60s httpx-toolkit -silent -json -duc -nc >"$JOB/subs.json" 2>/dev/null &
fi
if [ "$MODE" = full ]; then NPORTS="--top-ports 1000 -T4 --min-rate 300 -sV"; NIKTO_T=15m
else NPORTS="--top-ports 100 -T4 --min-rate 300 -sV"; NIKTO_T=3m; fi
# SPEED governs pacing/parallelism only; PRIVATE alone still decides the VPN/anonymity routing above.
SPEED=$([ "$PRIVATE" = 1 ] || [ "$FAST" = yes ] && echo 1 || echo 0)
if [ "$SPEED" = 1 ]; then RATE=$([ "$MODE" = full ] && echo 300 || echo 500)
else RATE=$([ "$MODE" = full ] && echo 50 || echo 100); fi
# nikto and nuclei (below) have their own time budgets, set by MODE alone until now - on a
# lab-speed target that's the actual long pole, so give both a much shorter leash here too.
[ "$SPEED" = 1 ] && NIKTO_T=$([ "$MODE" = full ] && echo 4m || echo 45s)

# Word lists: first.txt = files that are serious if exposed; words.txt = the rest, no repeats
L=/usr/share/seclists/Discovery/Web-Content
printf '%s\n' .env .env.local .env.production .env.bak .env.old .git/HEAD .git/config .svn/entries .htpasswd .DS_Store \
  .aws/credentials .npmrc .ssh/id_rsa id_rsa server.key private.key backup.zip backup.sql backup.tar.gz backup.tgz backup.bak \
  www.zip site.zip public_html.zip db.sql dump.sql database.sql mysql.sql db.sqlite database.sqlite config.php.bak \
  wp-config.php.bak wp-config.php.old web.config.bak phpinfo.php info.php server-status actuator/env debug.log error.log \
  swagger.json openapi.json api-docs docker-compose.yml > "$JOB/first.txt"
{ cat "$L/common.txt"
  # quickhits: plain file names only, no traversal or payload lines
  if [ "$MODE" = full ]; then sed 's#^/##' "$L/quickhits.txt" | grep -E '^[A-Za-z0-9._@~/-]+$' | grep -vF '..'; cat "$L/raft-medium-directories.txt"; fi
} | awk 'NR==FNR{s[$0]=1;next} !s[$0]++' "$JOB/first.txt" - > "$JOB/words.txt"

fuzz() {  # <word list> <output>
  ffuf -u "$BASE/FUZZ" -w "$1" -mc 200,301,308,401,403 -ac -rate "$RATE" -t 20 -timeout 10 \
       -noninteractive -s -of json -o "$2" >/dev/null 2>&1
}
paced() {  # the long list, in ~5 s loads. Same idea as TCP: halve the speed when the site struggles, creep back up when it's fine
  python3 - "$BASE" "$JOB" "$RATE" "$PRIVATE" "$MODE" "$SPEED" <<'PY'
import json, os, ssl, subprocess, sys, time, urllib.error, urllib.request
base, job, top, private = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4] == "1"
quick_lab_speed = sys.argv[5] == "quick" and sys.argv[6] == "1"  # only ease off where completeness was already traded for speed
words = open(job + "/words.txt", errors="replace").read().split("\n")
words = [w for w in words if w]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a): return None
web = urllib.request.build_opener(Stay, urllib.request.HTTPSHandler(context=ctx))

def ping():
    """Seconds the front page takes, or None if the site doesn't answer."""
    t = time.time()
    try: web.open(base + "/", timeout=8).read(2000)
    except urllib.error.HTTPError as e:
        if e.code in (502, 503, 504): return None
    except Exception: return None
    return time.time() - t

def save(name, d):
    with open(f"{job}/{name}.tmp", "w") as f: json.dump(d, f)
    os.replace(f"{job}/{name}.tmp", f"{job}/{name}")

normal = min([x for x in (ping(), ping(), ping()) if x] or [1.0])
size, rate, hits, i, retried = top * 5, top, [], 0, False
pace = {"checks": 0, "planned": len(words), "top": top, "lowest": top, "slowdowns": 0, "outages": 0, "gave_up": False, "stopped_early": False}
empty_streak = 0
while i < len(words):
    load, part = words[i:i + size], f"{job}/part"
    open(part + ".txt", "w").write("\n".join(load) + "\n")
    subprocess.run(["ffuf", "-u", base + "/FUZZ", "-w", part + ".txt", "-mc", "200,301,308,401,403", "-ac", "-rate", str(rate),
                    "-t", "20", "-timeout", "10", "-noninteractive", "-s", "-of", "json", "-o", part + ".json"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    t = ping()
    if t is None:                                  # down: wait for it, then repeat this load at half speed
        pace["outages"] += 1
        end = time.time() + 40
        while t is None and time.time() < end:
            time.sleep(2); t = ping()
        if t is None or not private or retried:    # never keep pushing somebody's live site after it fell over
            pace["gave_up"] = not private or t is None
            if pace["gave_up"]: break
        else:
            retried, rate = True, max(10, rate // 2)
            pace["lowest"] = min(pace["lowest"], rate); continue
    try: new_hits = json.load(open(part + ".json"))["results"]
    except (OSError, ValueError, KeyError): new_hits = []
    hits += new_hits; empty_streak = empty_streak + 1 if not new_hits else 0
    retried = False; i += size; pace["checks"] = min(i, len(words))
    if t > normal * 4 + 0.3: rate = max(10, rate // 2); pace["slowdowns"] += 1; pace["lowest"] = min(pace["lowest"], rate)
    else: rate = min(top, rate + top // 4)
    save("ffuf1.json", {"results": hits})          # found so far, shown live
    # The list is already ordered best-odds-first, so two empty loads in a row past the
    # strongest part of it is a real signal, not a guess - only where quick+lab-speed had
    # already accepted a shallower pass anyway.
    if quick_lab_speed and empty_streak >= 2 and pace["checks"] >= len(words) * 0.4:
        pace["stopped_early"] = True
        break
save("pace.json", pace); save("ffuf.json", {"results": hits})
for x in ("txt", "json"):
    try: os.remove(f"{job}/part.{x}")
    except OSError: pass
sys.exit(3 if pace["gave_up"] else 0)
PY
}
prove() {  # open each serious-looking hit once and check it really is what its name says. Verdicts only, contents are never kept
  python3 - "$BASE" "$JOB" <<'PY'
import json, os, re, ssl, sys, urllib.error, urllib.request
base, job = sys.argv[1:3]
WANT = re.compile(r"(^|/)\.(env|git/|svn/|aws/|ssh/|npmrc|htpasswd|DS_Store)|\.(sql|zip|tar|gz|tgz|bak|old|7z|rar|sqlite3?|db|pem|key|log|ya?ml)$|id_rsa"
                  r"|(^|/)(admin\w*|dashboards?|panel|cpanel|manage\w*|console|phpmyadmin|adminer\S*|actuator|settings|users?|accounts?|internal|private|control"
                  r"|api|graphql|swagger\S*|openapi\S*|docs|backups?|config\w*|logs?|debug|metrics|server-status|server-info|phpinfo\S*|info\.php|test|dev|staging)(/|\.|$)", re.I)
MAGIC = [(r"\.(zip)$", b"PK", "Real zip file"), (r"\.(gz|tgz)$", b"\x1f\x8b", "Real compressed archive"), (r"\.7z$", b"7z\xbc\xaf", "Real 7z archive"),
         (r"\.rar$", b"Rar!", "Real rar archive"), (r"\.(sqlite3?|db)$", b"SQLite format 3", "Real database file")]
TEXT = [(r"(^|/)\.env", r"^\s*(export\s+)?[A-Za-z_]\w*\s*=", "Real settings file"), (r"\.git/HEAD$", r"\A(ref: |[0-9a-f]{40})", "Real Git repository"),
        (r"\.git/config$", r"^\s*\[core\]", "Real Git config"), (r"\.(pem|key)$|id_rsa$", r"PRIVATE KEY", "Real private key"),
        (r"\.sql$", r"\b(CREATE TABLE|INSERT INTO|DROP TABLE)\b", "Real database dump"), (r"\.htpasswd$", r"^[^:\s]+:\S{8,}", "Real password file"),
        (r"\.aws/credentials$", r"aws_access_key_id", "Real AWS credentials")]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a): return None
web = urllib.request.build_opener(Stay, urllib.request.HTTPSHandler(context=ctx))

def get(path):
    q = urllib.request.Request(base + "/" + path, headers={"User-Agent": "Mozilla/5.0 SiteScan", "Range": "bytes=0-8191"})
    try: r = web.open(q, timeout=8)
    except urllib.error.HTTPError as e: r = e
    except Exception: return None, "", b""
    return r.status, (r.headers.get("Content-Type") or "") + " " + (r.headers.get("Location") or ""), r.read(8192)

def look(path, status):
    code, head, body = get(path if status == 200 else path.rstrip("/") + "/")
    if code is None: return ["unknown", ""]
    if code == 403: return ["login", "Access is blocked"]
    if code == 401 or (code in (301, 302, 303, 307, 308) and re.search(r"log-?in|sign-?in|auth|sso", head, re.I)): return ["login", "Asks for a login"]
    if code not in (200, 206): return ["unknown", ""]
    page = bool(re.match(rb"\s*(<!doctype html|<html)", body, re.I)); text = body.decode("utf-8", "replace")
    for rx, sig, say in MAGIC:
        if re.search(rx, path, re.I): return ["yes", say] if body.startswith(sig) else ["no", "Not really that kind of file"]
    for rx, sig, say in TEXT:
        if re.search(rx, path, re.I): return ["yes", say] if not page and re.search(sig, text, re.M | re.I) else ["no", "Not really that kind of file"]
    if page and re.search(r"<input[^>]+type=[\"']?password", text, re.I): return ["login", "Shows a login form"]
    return ["yes", "Opened without a login"]

out = job + "/proof.json"
try: done = json.load(open(out))
except (OSError, ValueError): done = {}
hits = []
for n in ("ffuf0", "ffuf"):
    try: hits += [(x["input"]["FUZZ"], x["status"]) for x in json.load(open(f"{job}/{n}.json"))["results"]]
    except (OSError, ValueError, KeyError): pass
for path, status in [h for h in hits if h[1] in (200, 301, 308) and h[0] not in done and WANT.search(h[0])][:40]: done[path] = look(path, status)
json.dump(done, open(out + ".tmp", "w")); os.replace(out + ".tmp", out)
PY
}
web()   { whatweb --color=never --log-json="$JOB/whatweb.json" "$BASE" >/dev/null 2>&1; }
ports() { nmap -Pn -sT $NPORTS -oX "$JOB/nmap.xml" "$HOST" >/dev/null 2>&1; }
weak()  { nikto -h "$BASE" -ask no -nointeractive -maxtime "$NIKTO_T" -Format json -o "$JOB/nikto.json" >/dev/null 2>&1; }
msf_scan() {  # version/weak-config checks only - never anything under exploit/, no payloads, no brute force
  [ "$SPEED" = 1 ] || return 0
  command -v msfconsole >/dev/null 2>&1 || return 0
  python3 - "$JOB/nmap.xml" > "$JOB/msf_targets.txt" <<'PY_MSF'
import sys, xml.etree.ElementTree as ET
MODS = {21: "ftp/ftp_version", 23: "telnet/telnet_version", 139: "smb/smb_version",
        445: "smb/smb_version", 1433: "mssql/mssql_ping", 3306: "mysql/mysql_version",
        3389: "rdp/rdp_scanner", 5432: "postgres/postgres_version", 5900: "vnc/vnc_none_auth"}
try:
    root = ET.fromstring(open(sys.argv[1]).read())
except Exception:
    sys.exit(0)
seen = set()
for p in root.iter("port"):
    st = p.find("state")
    if st is None or st.get("state") != "open":
        continue
    n = int(p.get("portid"))
    if n in MODS and n not in seen:
        seen.add(n)
        print(f"{n}\t{MODS[n]}")
PY_MSF
  [ -s "$JOB/msf_targets.txt" ] || return 0
  # One module per matched port, all at once (each is its own msfconsole process against its
  # own port, so they don't interfere); each writes its own file, joined back in port order.
  rm -f "$JOB"/msf_*.part
  while IFS=$'\t' read -r port mod; do
    [ -n "$mod" ] || continue
    ( echo "=== $port $mod ===" > "$JOB/msf_$port.part"
      timeout 25s msfconsole -q -x "use auxiliary/scanner/$mod; set RHOSTS $HOST; set RPORT $port; set ConnectTimeout 8; run; exit -y" >> "$JOB/msf_$port.part" 2>&1 ) &
  done < "$JOB/msf_targets.txt"
  wait
  cat "$JOB"/msf_*.part > "$JOB/msf.log" 2>/dev/null   # order doesn't matter - parser keys off the "=== port mod ===" markers
  rm -f "$JOB"/msf_*.part
}

creds_scan() {  # a short, fixed list of well-known default logins against anything that
                 # actually challenged for HTTP Basic Auth (401) - lab/practice targets only,
                 # same gate as msf_scan. Not a brute-force engine: 8 pairs, one request each,
                 # stops at the first hit per path. Form-based logins aren't attempted - too
                 # fragile to automate safely without knowing the form's own field names.
  [ "$SPEED" = 1 ] || return 0
  python3 - "$JOB" "$BASE" > "$JOB/creds_targets.txt" <<'PY_CREDS'
import json, sys
from urllib.parse import urljoin
job, base = sys.argv[1], sys.argv[2]
seen = set()
for fn in ("ffuf0.json", "ffuf.json", "ffuf1.json"):
    try:
        d = json.load(open(f"{job}/{fn}"))
    except Exception:
        continue
    for r in d.get("results") or []:
        if r.get("status") == 401:
            u = urljoin(base + "/", (r.get("input") or {}).get("FUZZ", "").lstrip("/"))
            if u not in seen:
                seen.add(u)
                print(u)
PY_CREDS
  [ -s "$JOB/creds_targets.txt" ] || return 0
  : > "$JOB/creds.log"
  PAIRS="admin:admin admin:password admin:1234 admin: root:root root:toor guest:guest test:test"
  while IFS= read -r u && [ -n "$u" ]; do
    echo "=== $u ===" >> "$JOB/creds.log"
    for pair in $PAIRS; do
      user="${pair%%:*}"; pass="${pair#*:}"
      code=$(curl -sk -o /dev/null -w '%{http_code}' --connect-timeout 5 --max-time 8 -u "$user:$pass" "$u")
      if [ "$code" = 200 ]; then
        echo "[+] $user:$pass worked (HTTP $code)" >> "$JOB/creds.log"
        break
      fi
    done
  done < "$JOB/creds_targets.txt"
}

# Load 1: what the site says about itself. A handful of ordinary requests, redirects not followed.
printf '%s\n' "$HOST${PORT:+:$PORT}" > "$JOB/hosts.txt"
httpx-toolkit -u "$BASE" -json -silent -duc -nc -td -title -sc -server -timeout 10 > "$JOB/httpx.json" 2>/dev/null &
python3 - "$BASE" "$JOB/secrets.json" <<'SECPY' &
# Passive only: reads the page and its same-origin JS the way any visitor's browser would,
# never anything requiring a login or a request outside what a normal page load triggers.
import json, re, sys, urllib.error, urllib.request
from urllib.parse import urljoin, urlsplit
base, out = sys.argv[1:3]
host = urlsplit(base).netloc

def get(url):
    try:
        r = urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 SiteScan"}), timeout=6)
        return r.read(300000).decode("utf-8", "replace")
    except Exception:
        return ""

PATTERNS = [
    ("aws_access_key_id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_-]{35}")),
    ("slack_token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,48}")),
    ("stripe_live_key", re.compile(r"sk_live_[0-9a-zA-Z]{20,}")),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("possible_api_key", re.compile(r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*['\"]([A-Za-z0-9_\-./+=]{16,80})['\"]")),
]

def redact(v):
    return v if len(v) <= 8 else v[:4] + "***" + v[-4:]

def scan(text, where, out_list, seen):
    for kind, rx in PATTERNS:
        for m in rx.finditer(text):
            val = m.group(1) if m.groups() else m.group(0)
            key = (kind, val)
            if key in seen or len(out_list) >= 10:
                continue
            seen.add(key)
            out_list.append({"kind": kind, "where": where, "match": redact(val)})

findings, seen = [], set()
body = get(base)
scan(body, base, findings, seen)
for m in list(re.finditer(r'<script[^>]+src=["\']([^"\'>]+)["\']', body, re.I))[:12]:
    src = urljoin(base, m.group(1))
    if urlsplit(src).netloc != host or len(findings) >= 10:
        continue
    scan(get(src), src, findings, seen)

json.dump(findings, open(out, "w"))
SECPY
python3 - "$BASE" "$JOB/facts.json" <<'PY' &
import http.client, json, os, re, socket, ssl, sys
from urllib.parse import urlsplit
base, out = sys.argv[1:3]
u = urlsplit(base); host = u.hostname; port = u.port or (443 if u.scheme == "https" else 80)
loose = ssl.create_default_context(); loose.check_hostname = False; loose.verify_mode = ssl.CERT_NONE

def get(path, method="GET", tls=u.scheme == "https", p=port):
    try:
        c = (http.client.HTTPSConnection(host, p, timeout=6, context=loose) if tls
             else http.client.HTTPConnection(host, p, timeout=6))
        c.request(method, path, headers={"User-Agent": "Mozilla/5.0 SiteScan", "Accept": "*/*"})
        r = c.getresponse(); body = r.read(300000).decode("utf-8", "replace"); c.close()
        return r.status, r.getheaders(), body
    except Exception:
        return None, [], ""

f = {}
st, hd, body = get("/")
f["status"] = st
f["headers"] = [[k.lower(), v[:300]] for k, v in hd if k.lower() != "set-cookie"]
f["cookies"] = [{"name": v.split("=", 1)[0][:60], "secure": bool(re.search(r";\s*secure", v, re.I)),
                 "httponly": bool(re.search(r";\s*httponly", v, re.I)), "samesite": bool(re.search(r";\s*samesite", v, re.I))}
                for k, v in hd if k.lower() == "set-cookie"]   # names and flags only, never values
f["scripts_from"] = sorted({h.lower() for h in re.findall(r"<script[^>]+src=[\"']?(?:https?:)?//([^/\"'\s>:]+)", body, re.I)} - {host})[:20]
g = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']{1,120})", body, re.I)
f["generator"] = g.group(1) if g else ""
f["password_form"] = bool(re.search(r"<input[^>]+type=[\"']?password", body, re.I))
s, _, b = get("/robots.txt")
if s == 200 and re.search(r"^\s*(user-agent|disallow|sitemap)\s*:", b, re.I | re.M):
    f["robots"] = list(dict.fromkeys(x.strip()[:120] for x in re.findall(r"^\s*disallow\s*:[ \t]*(\S[^\r\n#]*)", b, re.I | re.M)))[:40]
s, _, b = get("/sitemap.xml")
if s == 200 and "<loc>" in b: f["sitemap"] = b.count("<loc>")
s, _, b = get("/.well-known/security.txt")
f["security_txt"] = s == 200 and bool(re.search(r"^contact\s*:", b, re.I | re.M))
_, hs, _ = get("/", "OPTIONS")
f["methods"] = next((v[:120] for k, v in hs if k.lower() == "allow"), "")
if u.scheme == "https":
    if port == 443:
        s, hs, _ = get("/", tls=False, p=80)
        f["plain_http"] = s == 200     # answers unencrypted instead of redirecting
    t = f["tls"] = {}
    try:
        with ssl.create_default_context().wrap_socket(socket.create_connection((host, port), 6), server_hostname=host) as w:
            c = w.getpeercert(); t["version"] = w.version(); t["cipher"] = w.cipher()[0]
            t["issuer"] = next((v for r in c["issuer"] for k, v in r if k == "organizationName"), "")
            t["days_left"] = int((ssl.cert_time_to_seconds(c["notAfter"]) - __import__("time").time()) // 86400)
            t["names"] = [v for k, v in c.get("subjectAltName", ()) if k == "DNS"][:40]
    except ssl.SSLCertVerificationError as e: t["error"] = e.verify_message
    except Exception: pass
    old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT); old.check_hostname = False; old.verify_mode = ssl.CERT_NONE
    try:
        old.set_ciphers("ALL:@SECLEVEL=0"); old.minimum_version = ssl.TLSVersion.TLSv1; old.maximum_version = ssl.TLSVersion.TLSv1_1
        with old.wrap_socket(socket.create_connection((host, port), 6), server_hostname=host) as w: t["old"] = w.version()
    except Exception: pass
json.dump(f, open(out + ".tmp", "w")); os.replace(out + ".tmp", out)
PY
wait

# Reorder the long list so the names worth checking most come first - same hand-set-bits-to-
# probability idea as analyse.py's verdicts, not a learned model. A plain name keeps its spot
# in the list; a name that looks sensitive, or matches what Load 1 learned this site runs,
# moves up. The list is the same length - this changes the order real finds turn up in, and
# (quick lab-speed scans only, see paced()) how soon it's willing to stop early.
python3 - "$JOB" <<'PY'
import difflib, json, re, sys
job = sys.argv[1]
words = [w for w in open(job + "/words.txt", errors="replace").read().split("\n") if w]

def prob(bits): return 1 / (1 + 2 ** -bits)   # analyse.py's certainty formula, reused for ranking

HIGH = [  # a name that looks like this is worth trying early, whatever else is true
    (r"\.env(\.|$)|\.git/|\.svn/|\.aws/|\.ssh/|id_rsa|\.npmrc|\.htpasswd", 4),
    (r"\.(sql|sqlite3?|db)(\.|$)|dump|backup|\.bak$|\.old$", 3),
    (r"\.(zip|tar|gz|tgz|7z|rar)$", 2.5),
    (r"config|settings|secret|credential", 2.5),
    (r"admin|dashboard|manage|console|phpmyadmin|adminer", 2),
    (r"\.(pem|key|log|ya?ml)$|debug|actuator", 1.5),
]
FUZZY_ANCHORS = ["config", "backup", "admin", "secret", "database", "wp-config", "credentials"]
TECH_BOOST = [  # what Load 1 saw this site running -> which names become more likely
    (r"wordpress", r"wp-|wordpress", 2),
    (r"drupal", r"drupal|sites/default/settings", 2),
    (r"laravel|php", r"\.env|storage/|artisan", 1),
    (r"iis|asp\.net", r"\.config$|\.asax$|web\.config", 1),
]

def flatten(x):
    if isinstance(x, dict): return " ".join(flatten(v) for v in x.values())
    if isinstance(x, list): return " ".join(flatten(v) for v in x)
    return str(x) if isinstance(x, (str, int, float)) else ""

tech = ""
for fn in ("httpx.json", "facts.json"):
    try:
        text = open(f"{job}/{fn}", errors="replace").read().strip()
        tech += " " + flatten(json.loads(text.splitlines()[0] if "\n" in text else text))
    except Exception:
        pass
tech = tech.lower()

def score(w):
    lw, bits = w.lower(), 0.0
    for rx, b in HIGH:
        if re.search(rx, lw):
            bits = b
            break
    if not bits:
        for a in FUZZY_ANCHORS:
            if difflib.SequenceMatcher(None, lw, a).ratio() >= 0.72:
                bits = 1.0
                break
    for trx, wrx, b in TECH_BOOST:
        if re.search(trx, tech) and re.search(wrx, lw):
            bits += b
    return prob(bits)

words.sort(key=score, reverse=True)   # stable: ties (the vast majority) keep their original order
open(job + "/words.txt", "w").write("\n".join(words) + "\n")
PY

# Load 2: the serious files, about a second
fuzz "$JOB/first.txt" "$JOB/ffuf0.json"
prove

# Load 3: the heavy tools. My own lab gets them all at once; a public site gets one web tool
# at a time beside the port check, and nikto is skipped if the site fell over.
ports &
if [ "$SPEED" = 1 ]; then web & weak & paced &
else { web; paced && weak; } & fi
wait
msf_scan   # lab-speed targets only: version/weak-config checks on the risky ports nmap found above
creds_scan # lab-speed targets only: short default-login list against anything that challenged for HTTP auth
# Lab-speed targets only: if the site went down meanwhile, nikto was talking to nothing for a while, so run it once more
if [ "$SPEED" = 1 ] && ! grep -q '"outages": 0' "$JOB/pace.json" 2>/dev/null; then [ "$MODE" = quick ] && NIKTO_T=60s; weak; fi
grep -q '"gave_up": true' "$JOB/pace.json" 2>/dev/null || prove
# Known holes and misconfigs. Detection only: nothing intrusive, no brute force, no DoS.
NUC_T=$([ "$SPEED" = 1 ] && { [ "$MODE" = full ] && echo 4m || echo 45s; } || { [ "$MODE" = full ] && echo 20m || echo 5m; })
ETAGS="dos,fuzz,bruteforce,brute-force"; [ "$ACTIVE" = yes ] || ETAGS="intrusive,$ETAGS"
timeout "$NUC_T" nuclei -u "$BASE" -s low,medium,high,critical -etags "$ETAGS" \
  -rl "$RATE" -duc -ni -or -silent -jle "$JOB/nuclei.jsonl" >/dev/null 2>&1
if grep -qi wordpress "$JOB/whatweb.json" "$JOB/httpx.json" 2>/dev/null; then
  wpscan --url "$BASE" --no-banner --disable-tls-checks --enumerate p,t --format json -o "$JOB/wpscan.json" >/dev/null 2>&1
fi

# Separate, explicit consent only (the "also authorised testing for exploitable issues" box).
# First find something worth testing - a couple of page fetches, nothing sent to the target
# that a normal visitor's browser wouldn't send. Then, only if that found something, try to
# actually confirm it: real SQL injection and XSS checks, and a weak-secret check on any JWT
# seen. Bounded time, at most two targets, so one site can't make this run forever.
if [ "$ACTIVE" = yes ]; then
python3 - "$BASE" "$JOB" <<'PY'
import json, os, re, ssl, sys, urllib.error, urllib.request
from urllib.parse import urljoin, urlsplit
base, job = sys.argv[1:3]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
class Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a): return None
web = urllib.request.build_opener(Stay, urllib.request.HTTPSHandler(context=ctx))

def get(url):
    try:
        r = web.open(urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 SiteScan"}), timeout=8)
        return dict(r.getheaders()), r.read(400000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return dict(e.headers or {}), (e.read(400000).decode("utf-8", "replace") if hasattr(e, "read") else "")
    except Exception:
        return {}, ""

urls, jwts, seen = set(), set(), {base}
JWT_RX = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
SKIP = {"csrf_token", "_csrf", "__requestverificationtoken", "authenticity_token"}

def scan(url, headers, body):
    for m in JWT_RX.findall(body): jwts.add(m)
    for v in headers.values():
        for m in JWT_RX.findall(str(v)): jwts.add(m)
    for m in re.finditer(r'href=["\']([^"\'#]+\?[^"\']+)["\']', body, re.I):
        u = urljoin(url, m.group(1))
        if urlsplit(u).netloc == urlsplit(base).netloc: urls.add(u)
    for m in re.finditer(r'<form[^>]*\baction=["\']?([^"\'>\s]*)["\']?[^>]*>(.*?)</form>', body, re.I | re.S):
        action = urljoin(url, m.group(1) or url)
        names = [n for n in re.findall(r'<input[^>]+name=["\']([^"\']+)["\']', m.group(2), re.I) if n.lower() not in SKIP]
        if names and urlsplit(action).netloc == urlsplit(base).netloc:
            urls.add(action + ("&" if "?" in action else "?") + "&".join(f"{n}=1" for n in names[:6]))

headers, body = get(base)
scan(base, headers, body)
for m in list(re.finditer(r'href=["\']([^"\'#]+)["\']', body, re.I))[:12]:
    u = urljoin(base, m.group(1))
    if urlsplit(u).netloc != urlsplit(base).netloc or u in seen or len(seen) > 8: continue
    seen.add(u)
    h2, b2 = get(u)
    scan(u, h2, b2)

json.dump({"urls": sorted(urls)[:4], "jwts": sorted(jwts)[:2]}, open(job + "/exploit_targets.json", "w"))
PY

# Static crawl misses JS-rendered apps (Angular/React SPAs render an almost-empty shell).
# If katana + a real chromium are on this box, give it one bounded headless pass too, and
# fold any parameterized URLs it finds into the same file the sqlmap/dalfox loop reads.
if command -v katana >/dev/null 2>&1 && [ -x /usr/bin/chromium ]; then
  KT=$([ "$MODE" = full ] && echo 60s || echo 35s)
  timeout "$KT" katana -u "$BASE" -hl -no-sandbox -nos -jsonl -silent -or -d 2 \
    -xhr -kb-endpoints -system-chrome-path /usr/bin/chromium >"$JOB/katana.jsonl" 2>/dev/null || true
  python3 - "$BASE" "$JOB" <<'PY2'
import json, sys
from urllib.parse import urlsplit
base, job = sys.argv[1:3]
path = job + "/exploit_targets.json"
try:
    d = json.load(open(path))
except Exception:
    d = {"urls": [], "jwts": []}
urls = set(d.get("urls") or [])
# API calls (fetch/XHR, mostly POST/PUT with a JSON or form body) never show up as a link or
# form - a static crawl, or even a plain GET crawl, just never sees them at all.
apis, seen_api = [], set()
host = urlsplit(base).netloc
try:
    for line in open(job + "/katana.jsonl"):
        line = line.strip()
        if not line:
            continue
        req = json.loads(line).get("request") or {}
        ep = req.get("endpoint") or ""
        if urlsplit(ep).netloc != host:
            continue
        method = (req.get("method") or "GET").upper()
        body = req.get("body") or ""
        if method == "GET":
            if "?" in ep:
                urls.add(ep)
        elif body and (method, ep) not in seen_api and len(apis) < 2:
            seen_api.add((method, ep))
            apis.append({"method": method, "url": ep, "body": body[:2000]})
except FileNotFoundError:
    pass
d["urls"] = sorted(urls)[:4]
d["apis"] = apis
json.dump(d, open(path, "w"))
PY2
fi

EXP_T=$([ "$MODE" = full ] && echo 6m || echo 90s)
python3 -c "import json; d=json.load(open('$JOB/exploit_targets.json')); print(chr(10).join(d['urls'][:2]))" 2>/dev/null > "$JOB/exploit_urls.txt"
# sqlmap and dalfox on a given URL don't touch each other's state, and different URLs are
# independent targets - so every check below fires at once instead of one at a time, and we
# only wait once at the very end. Each gets its own file (same shared log, written at once,
# would interleave mid-line); joined back together after, same as msf_scan above.
i=0
while IFS= read -r u && [ -n "$u" ] && [ $i -lt 2 ]; do
  i=$((i+1))
  ( timeout "$EXP_T" sqlmap -u "$u" --batch --level=1 --risk=1 --technique=BEU --timeout=10 --retries=1 --threads=1 \
      --disable-coloring --flush-session --output-dir="$JOB/sqlmap" > "$JOB/sqlmap_u$i.part" 2>&1 ) &
  ( timeout 60s dalfox url "$u" --no-color --silence -f json -o "$JOB/dalfox_$i.json" >/dev/null 2>&1 ) &
done < "$JOB/exploit_urls.txt"

# Same two checks, but for API calls caught by the headless crawl - JSON/form bodies on
# POST/PUT, which a URL-only tool run would never see a reason to touch.
python3 -c "
import json
d = json.load(open('$JOB/exploit_targets.json'))
for a in d.get('apis') or []:
    print(a['method'] + '\t' + a['url'] + '\t' + a['body'].replace(chr(10), ' '))
" 2>/dev/null > "$JOB/exploit_apis.txt"
j=0
while IFS=$'\t' read -r m u b && [ -n "$u" ] && [ $j -lt 2 ]; do
  j=$((j+1))
  ( timeout "$EXP_T" sqlmap -u "$u" --data="$b" --batch --level=1 --risk=1 --technique=BEU --timeout=10 --retries=1 --threads=1 \
      --disable-coloring --flush-session --output-dir="$JOB/sqlmap" > "$JOB/sqlmap_a$j.part" 2>&1 ) &
  ( timeout 60s dalfox url "$u" -d "$b" -X "$m" --no-color --silence -f json -o "$JOB/dalfox_api$j.json" >/dev/null 2>&1 ) &
done < "$JOB/exploit_apis.txt"
wait
cat "$JOB"/sqlmap_*.part > "$JOB/sqlmap.log" 2>/dev/null; rm -f "$JOB"/sqlmap_*.part
cat "$JOB"/dalfox_*.json 2>/dev/null > "$JOB/dalfox.json"

JWT=$(python3 -c "import json; d=json.load(open('$JOB/exploit_targets.json')); print(d['jwts'][0] if d['jwts'] else '')" 2>/dev/null)
if [ -n "$JWT" ]; then
python3 - "$JWT" > "$JOB/jwt.json" <<'PY'
# Structural check only: decode the header, flag alg=none, and try a short list of commonly
# reused HS256/384/512 secrets. Never forges a token against a real login - there is no
# known endpoint here to replay it against.
import base64, hashlib, hmac, json, sys
def b64d(s):
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s.encode())
tok = sys.argv[1]; parts = tok.split(".")
out = {"alg": None, "none_alg": False, "cracked_secret": None}
try:
    out["alg"] = json.loads(b64d(parts[0])).get("alg")
    out["none_alg"] = str(out["alg"] or "").lower() in ("none", "")
except Exception:
    pass
digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}.get(out["alg"])
if len(parts) == 3 and digest and not out["none_alg"]:
    signing_input, want = (parts[0] + "." + parts[1]).encode(), b64d(parts[2])
    for secret in ("secret", "password", "123456", "changeme", "key", "jwt_secret",
                   "your-256-bit-secret", "supersecret", "test", "admin", "secretkey", "mysecret"):
        if hmac.new(secret.encode(), signing_input, digest).digest() == want:
            out["cracked_secret"] = secret
            break
print(json.dumps(out))
PY
fi
fi

echo "{\"status\":\"done\",\"target\":\"$TARGET\",\"mode\":\"$MODE\",\"base\":\"$BASE\",\"finished\":$(date +%s)}" > "$JOB/status.json"
echo "$ID done"
