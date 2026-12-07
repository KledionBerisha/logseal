"""Container entrypoint: wait for the Registry, ensure the LogSeal profile exists, then run logseal.

The profile TAR id is cached in /state/profile_id so every service shares one profile.
"""
import fcntl
import os
import sys
import time
from pathlib import Path

import requests

from logseal.cli import main
from logseal.profile import register_profile
from logseal.registry import RegistryClient

api = os.environ.get("LOGSEAL_API", "http://registry-api:8080")
state = Path(os.environ.get("LOGSEAL_STATE_DIR", "/state"))
state.mkdir(parents=True, exist_ok=True)

for i in range(120):
    try:
        requests.get(api + "/swagger/v1/swagger.json", timeout=3).raise_for_status()
        break
    except Exception:
        if i == 0:
            print(f"waiting for Registry API at {api} ...", flush=True)
        time.sleep(2)
else:
    sys.exit("Registry API not reachable")

pid_file = state / "profile_id"
with open(state / ".lock", "w") as lock:
    fcntl.flock(lock, fcntl.LOCK_EX)
    if not pid_file.exists() or not pid_file.read_text().strip():
        pid = register_profile(RegistryClient(api))
        pid_file.write_text(pid)
        print(f"registered LogSeal profile {pid}", flush=True)
os.environ["LOGSEAL_PROFILE"] = pid_file.read_text().strip()

args = sys.argv[1:]
if args and args[0] == "python":  # e.g. scripts
    os.execvp("python", args)
main(args)
