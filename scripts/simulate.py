"""Append realistic sshd/sudo lines to a log file, to feed the agent during a demo.

    python scripts/simulate.py demo/auth.log --rate 4
"""
import argparse
import random
import time
from datetime import datetime

USERS = ["deploy", "ops", "backup", "monitor", "arta", "blerim"]
NETS = ["10.0.1.", "10.0.2.", "10.0.7."]


def line(host: str) -> str:
    ts = datetime.now().strftime("%b %d %H:%M:%S")
    pid = random.randint(1000, 65000)
    r = random.random()
    ip = random.choice(NETS) + str(random.randint(2, 250))
    u = random.choice(USERS)
    if r < 0.55:
        msg = f"sshd[{pid}]: Accepted publickey for {u} from {ip} port {random.randint(30000, 65000)} ssh2"
    elif r < 0.75:
        msg = f"sshd[{pid}]: Disconnected from user {u} {ip} port {random.randint(30000, 65000)}"
    elif r < 0.9:
        msg = f"sudo[{pid}]: {u} : TTY=pts/0 ; PWD=/srv/app ; USER=root ; COMMAND=/usr/bin/systemctl restart app"
    else:
        msg = f"sshd[{pid}]: Failed password for invalid user test from 203.0.113.{random.randint(2, 250)} port {random.randint(30000, 65000)} ssh2"
    return f"{ts} {host} {msg}\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--rate", type=float, default=3.0, help="lines per second")
    ap.add_argument("--count", type=int, default=0, help="stop after N lines (0 = forever)")
    ap.add_argument("--host", default="web-01")
    a = ap.parse_args()
    n = 0
    while not a.count or n < a.count:
        with open(a.log, "a") as f:
            f.write(line(a.host))
        n += 1
        time.sleep(1 / a.rate)


if __name__ == "__main__":
    main()
