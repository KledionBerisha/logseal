"""Capture a real LogSeal demo run for the video (no screen recording).

Run from the repo root on the machine that runs Docker:

    python3 video/capture/capture.py            # writes video/capture/out/

It restarts the compose stack (volumes reset), waits for 5+ sealed batches, runs the
attacker's `intrude` and `cover`, then the independent verifier. Every second it saves the
dashboard's /api/report JSON, and it keeps the agent log and all command output with
timestamps, so the video can replay exactly what happened.
"""
import json
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

OUT = Path(__file__).resolve().parent / "out"
DASH = "http://localhost:8090"
T0 = time.time()
stop = threading.Event()


def now() -> float:
    return round(time.time() - T0, 2)


def sh(cmd: str, check=True) -> subprocess.CompletedProcess:
    print(f"[{now():7.1f}s] $ {cmd}", flush=True)
    return subprocess.run(cmd, shell=True, capture_output=True, text=True, check=check)


def event(kind: str, **kw) -> None:
    with open(OUT / "events.jsonl", "a") as f:
        f.write(json.dumps({"t": now(), "kind": kind, **kw}) + "\n")
    print(f"[{now():7.1f}s] {kind}", flush=True)


def report():
    try:
        with urllib.request.urlopen(DASH + "/api/report", timeout=5) as r:
            return json.loads(r.read())
    except Exception as e:
        return {"error": f"{type(e).__name__}: {e}"}


def poll_reports():
    with open(OUT / "reports.jsonl", "a") as f:
        while not stop.is_set():
            f.write(json.dumps({"t": now(), "report": report()}) + "\n")
            f.flush()
            stop.wait(1.0)


def follow_agent_log():
    with open(OUT / "agent_log.jsonl", "a") as f:
        p = subprocess.Popen("docker compose logs -f --no-log-prefix agent", shell=True,
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for line in p.stdout:
            f.write(json.dumps({"t": now(), "line": line.rstrip("\n")}) + "\n")
            f.flush()
            if stop.is_set():
                break
        p.terminate()


def wait_for(pred, timeout: float, what: str):
    end = time.time() + timeout
    while time.time() < end:
        r = report()
        if pred(r):
            return r
        time.sleep(1)
    sys.exit(f"timed out waiting for {what}: last report {str(r)[:300]}")


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for p in OUT.glob("*"):
        p.unlink()
    sh("docker compose down -v", check=False)
    r = sh("docker compose up -d --build", check=False)
    if r.returncode:
        sys.exit(r.stdout + r.stderr)
    event("stack_up")
    threading.Thread(target=follow_agent_log, daemon=True).start()
    threading.Thread(target=poll_reports, daemon=True).start()

    wait_for(lambda r: r.get("chain_versions", 0) >= 6, 300, "6 sealed batches")
    event("ready")
    time.sleep(12)  # some calm, green footage

    r = sh("docker compose exec -T simulator python scripts/attack.py /logs/auth.log intrude")
    lines_after_intrude = report().get("file_lines", 0)
    event("intrude", stdout=r.stdout)
    wait_for(lambda r: r.get("sealed_lines", 0) >= lines_after_intrude, 60, "intrusion lines sealed")
    event("intrude_sealed")
    time.sleep(4)

    r = sh("docker compose exec -T simulator python scripts/attack.py /logs/auth.log cover")
    event("cover", stdout=r.stdout)
    wait_for(lambda r: r.get("ok") is False, 30, "dashboard to show tampering")
    event("detected")
    time.sleep(6)

    cmd = "docker compose exec -T agent logseal verify /logs/auth.log --state /state/31337/state.json"
    r = sh(cmd, check=False)
    event("verify", cmd=cmd, stdout=r.stdout, stderr=r.stderr, exit=r.returncode)
    r = sh(cmd.replace("verify ", "verify --json "), check=False)
    (OUT / "verify.json").write_text(r.stdout)
    time.sleep(5)

    r = sh("docker compose exec -T simulator tail -n 40 /logs/auth.log", check=False)
    (OUT / "auth_tail.log").write_text(r.stdout)
    sh("docker compose ps", check=False)
    (OUT / "compose_ps.txt").write_text(sh("docker compose ps", check=False).stdout)
    stop.set()
    time.sleep(1.5)
    event("done")
    print(f"capture written to {OUT}")


if __name__ == "__main__":
    main()
