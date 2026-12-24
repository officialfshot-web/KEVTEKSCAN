"""Jarvis-side dispatch to the Kali scanner over the persistent (ControlMaster) SSH.

dispatch() returns immediately with a scan id after the scan is launched asynchronously
on Kali; the heavy scan runs in the background there. collect() pulls the raw tool
outputs back for the local parser. No AI anywhere on this path.
"""
import json
import secrets
import shlex
import subprocess
import time

SSH = ["ssh", "-o", "BatchMode=yes", "kali"]


def new_id() -> str:
    return time.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3)


def _ssh(cmd: str, timeout=60):
    return subprocess.run(SSH + [cmd], capture_output=True, text=True, timeout=timeout)


def dispatch(target: str, mode: str = "quick", active: bool = False, dry: bool = False):
    """Launch a scan on Kali and return (scan_id, elapsed_ms). dry=True creates the job
    and acks without launching the tools (used to time the command->scan-start path)."""
    sid = new_id()
    jb = f"$HOME/scan/jobs/{sid}"
    if dry:
        cmd = f"mkdir -p {jb} && echo '{{\"status\":\"queued\"}}' > {jb}/status.json && echo {sid}"
    else:
        cmd = (f"mkdir -p {jb} && echo '{{\"status\":\"queued\"}}' > {jb}/status.json && "
               f"setsid nohup ~/labscan.sh {sid} {shlex.quote(target)} {shlex.quote(mode)} {'yes' if active else 'no'} >{jb}/run.log 2>&1 < /dev/null & echo {sid}")
    t0 = time.perf_counter()
    r = _ssh(cmd, timeout=30)
    dt = (time.perf_counter() - t0) * 1000.0
    if r.returncode != 0 or sid not in r.stdout:
        raise RuntimeError(f"dispatch failed: {r.stderr.strip()[:200]}")
    return sid, dt


def status(sid: str) -> dict:
    r = _ssh(f"cat $HOME/scan/jobs/{sid}/status.json 2>/dev/null")
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {"status": "unknown"}


def wait(sid: str, timeout=900, poll=2.0) -> dict:
    end = time.time() + timeout
    while time.time() < end:
        s = status(sid)
        if s.get("status") in ("done", "refused"):
            return s
        time.sleep(poll)
    return {"status": "timeout"}


def collect(sid: str) -> dict:
    """Return {status, base, raw:{stage:text}} by reading the job dir on Kali in one round trip."""
    reader = (
        "import json,os,sys;"
        f"d=os.path.expanduser('~/scan/jobs/{sid}');"
        "m={'nmap.xml':'nmap','ffuf.json':'ffuf','nikto.json':'nikto','wpscan.json':'wpscan','nuclei.jsonl':'nuclei','subs.json':'subs','sqlmap.log':'sqlmap','msf.log':'msf','creds.log':'creds','dalfox.json':'dalfox','jwt.json':'jwt','secrets.json':'secrets',"
        "'httpx.json':'httpx','whatweb.json':'whatweb','facts.json':'facts','proof.json':'proof',"
        "'ffuf0.json':'ffuf0','ffuf1.json':'ffuf1','pace.json':'pace'};raw={}"
        ";\nfor f,k in m.items():\n p=os.path.join(d,f)\n "
        "if os.path.exists(p):\n  raw[k]=open(p,errors='replace').read()\n"
        "st={}\ntry:\n st=json.load(open(os.path.join(d,'status.json')))\nexcept Exception:\n pass\n"
        "print(json.dumps({'status':st.get('status'),'base':st.get('base'),'raw':raw}))"
    )
    r = _ssh("python3 - <<'PYEOF'\n" + reader + "\nPYEOF", timeout=60)
    return json.loads(r.stdout)
