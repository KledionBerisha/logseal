"""Turn a capture (capture/out) into public/data.json + real dashboard screenshots.

Serves the repo's real dashboard.html with each captured /api/report snapshot and
screenshots it in headless Chrome. Usage:
    python3 tools/build_data.py ../capture/out ../../logseal/static/dashboard.html public
"""
import http.server
import os
import json
import subprocess
import sys
import threading
from pathlib import Path

cap, html, pub = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
CHROME = os.environ.get("CHROME") or ("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                                      if sys.platform == "darwin" else "google-chrome")
shots = pub / "dash"
shots.mkdir(parents=True, exist_ok=True)

def jl(name):
    p = cap / name
    return [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.exists() else []

events = jl("events.jsonl")
reports = jl("reports.jsonl")
agent = jl("agent_log.jsonl")

# Keep one snapshot per visible change (batch count, status, findings, line counts).
states, last = [], None
for r in reports:
    d = r["report"]
    if "chain_versions" not in d:
        continue
    key = (d["chain_versions"], d["ok"], len(d["findings"]), d["sealed_lines"], d["file_lines"])
    if key != last:
        states.append({"t": r["t"], "report": d})
        last = key

CURRENT = {"report": None}

class H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path.startswith("/api/report"):
            body, ct = json.dumps(CURRENT["report"]).encode(), "application/json"
        else:
            body, ct = html.read_bytes().replace(b"</style>", b"#tick{visibility:hidden}</style>", 1), "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 18090), H)
threading.Thread(target=srv.serve_forever, daemon=True).start()

out_states = []
for i, s in enumerate(states):
    CURRENT["report"] = s["report"]
    png = shots / f"s{i:03d}.png"
    subprocess.run([CHROME, "--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
                    "--window-size=1440,1000", "--force-device-scale-factor=1.5",
                    "--virtual-time-budget=4000", f"--screenshot={png}", "http://127.0.0.1:18090/"],
                   check=True, capture_output=True)
    r = s["report"]
    out_states.append({"t": s["t"], "png": f"dash/{png.name}", "versions": r["chain_versions"], "ok": r["ok"],
                       "findings": [f["kind"] for f in r["findings"]]})
    print(f"state {i}: t={s['t']} v={r['chain_versions']} ok={r['ok']} findings={len(r['findings'])}")
srv.shutdown()

ev = {e["kind"]: e for e in events}
data = {
    "events": {k: v["t"] for k, v in ev.items()},
    "states": out_states,
    "agent": agent,
    "intrude": ev.get("intrude", {}).get("stdout", ""),
    "cover": ev.get("cover", {}).get("stdout", ""),
    "verifyCmd": ev.get("verify", {}).get("cmd", ""),
    "verify": ev.get("verify", {}).get("stdout", ""),
    "verifyExit": ev.get("verify", {}).get("exit"),
    "authTail": (cap / "auth_tail.log").read_text() if (cap / "auth_tail.log").exists() else "",
    "final": states[-1]["report"] if states else None,
}
(pub / "data.json").write_text(json.dumps(data, indent=1))
print("wrote", pub / "data.json", len(out_states), "states")
