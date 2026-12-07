"""Command line interface: `python -m logseal <command>`."""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from pathlib import Path

from .agent import Agent, AgentState
from .crypto import inclusion_proof, verify_inclusion
from .profile import register_profile
from .registry import ChainReader, RegistryClient
from .verify import verify

RED, GREEN, YELLOW, DIM, RESET = "\033[31m", "\033[32m", "\033[33m", "\033[2m", "\033[0m"


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--api", default=os.getenv("LOGSEAL_API", "http://localhost:6060"), help="Registry API base URL")
    p.add_argument("--rpc", default=os.getenv("LOGSEAL_RPC", "http://localhost:8545"), help="EVM JSON-RPC URL")


def cmd_profile(a) -> None:
    pid = register_profile(RegistryClient(a.api))
    print(pid)


def _agent(a) -> Agent:
    return Agent(RegistryClient(a.api), Path(a.log), Path(a.state), source=a.source, host=a.host,
                 profile_id=a.profile or os.getenv("LOGSEAL_PROFILE"), batch_lines=a.batch, max_interval=a.interval)


def cmd_watch(a) -> None:
    _agent(a).run_forever(poll=a.poll)


def cmd_seal(a) -> None:
    for r in _agent(a).run_once(force=True):
        print(json.dumps({k: r[k] for k in ("tar_id", "version", "checksum")}))


def cmd_verify(a) -> None:
    tar_id = a.tar or AgentState.load(Path(a.state)).tar_id
    if not tar_id:
        sys.exit("no TAR id: pass --tar or --state")
    rep = verify(tar_id, Path(a.log), RegistryClient(a.api), ChainReader(a.rpc), expect_owner=a.expect_owner)
    if a.json:
        print(json.dumps(rep.to_dict(), indent=2))
    else:
        print(f"TAR {rep.tar_id}")
        print(f"{rep.chain_versions} batches anchored on-chain, {rep.sealed_lines} sealed lines, {rep.file_lines} lines in file\n")
        for b in rep.batches:
            ok = b.record_ok and b.lines_ok
            mark = f"{GREEN}OK      {RESET}" if ok else f"{RED}TAMPERED{RESET}"
            last = b.first_line + b.line_count - 1
            print(f"  batch {b.version:>3}  lines {b.first_line:>5}-{last:<5} {mark} {DIM}{b.sealed_at or ''}{RESET}")
        if rep.findings:
            print()
        for f in rep.findings:
            col = RED if f.severity == "critical" else YELLOW if f.severity == "warning" else DIM
            print(f"{col}[{f.kind}]{RESET} {f.message}")
            for ln, t in zip(f.actual_lines, f.actual_text):
                print(f"    {DIM}file line {ln}:{RESET} {t[:120]}")
        print()
        print(f"{GREEN}VERIFIED: log matches its sealed history{RESET}" if rep.ok
              else f"{RED}FAILED: log does not match its sealed history{RESET}")
    sys.exit(0 if rep.ok else 2)


def cmd_prove(a) -> None:
    """Export an inclusion proof for one sealed line, to share without the rest of the log."""
    tar_id = a.tar or AgentState.load(Path(a.state)).tar_id
    reg, chain = RegistryClient(a.api), ChainReader(a.rpc)
    lines = Path(a.log).read_bytes().split(b"\n")
    line = lines[a.line - 1]
    for v in range(1, chain.total_versions(tar_id) + 1):
        d = reg.version(tar_id, v).data
        if d["firstLine"] <= a.line < d["firstLine"] + d["lineCount"]:
            leaves = [bytes.fromhex(h) for h in d["leafHashes"]]
            proof = inclusion_proof(leaves, a.line - d["firstLine"])
            out = {"tarId": tar_id, "version": v, "line": a.line, "text": line.decode("utf-8", "replace"),
                   "merkleRoot": d["merkleRoot"], "proof": proof,
                   "valid": verify_inclusion(line, proof, d["merkleRoot"])}
            print(json.dumps(out, indent=2))
            return
    sys.exit(f"line {a.line} is not sealed")


def cmd_dashboard(a) -> None:
    import uvicorn

    from .dashboard import create_app
    app = create_app(a.log, a.state, a.api, a.rpc, tar_id=a.tar, explorer=a.explorer)
    print(f"LogSeal dashboard on http://localhost:{a.port}")
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning")


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    ap = argparse.ArgumentParser(prog="logseal", description="Tamper-evident log sealing on the Compellio Registry")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("profile", help="register the LogSeal TAR profile and print its id")
    _common(p)
    p.set_defaults(fn=cmd_profile)

    for name, fn, hlp in (("watch", cmd_watch, "tail a log and seal batches continuously"),
                          ("seal", cmd_seal, "seal all unsealed lines now and exit")):
        p = sub.add_parser(name, help=hlp)
        _common(p)
        p.add_argument("log")
        p.add_argument("--state", default=".logseal/state.json")
        p.add_argument("--source")
        p.add_argument("--host")
        p.add_argument("--profile", help="TAR id of the LogSeal profile (@context)")
        p.add_argument("--batch", type=int, default=100, help="max lines per batch")
        p.add_argument("--interval", type=float, default=30.0, help="max seconds before sealing a partial batch")
        p.add_argument("--poll", type=float, default=1.0)
        p.set_defaults(fn=fn)

    p = sub.add_parser("verify", help="verify a log file against its on-chain sealed history")
    _common(p)
    p.add_argument("log")
    p.add_argument("--tar")
    p.add_argument("--state", default=".logseal/state.json")
    p.add_argument("--expect-owner", help="address that must own the TAR contract")
    p.add_argument("--json", action="store_true")
    p.set_defaults(fn=cmd_verify)

    p = sub.add_parser("prove", help="inclusion proof for a single sealed line")
    _common(p)
    p.add_argument("log")
    p.add_argument("line", type=int)
    p.add_argument("--tar")
    p.add_argument("--state", default=".logseal/state.json")
    p.set_defaults(fn=cmd_prove)

    p = sub.add_parser("dashboard", help="web dashboard that re-verifies continuously")
    _common(p)
    p.add_argument("log")
    p.add_argument("--tar")
    p.add_argument("--state", default=".logseal/state.json")
    p.add_argument("--explorer", default=os.getenv("LOGSEAL_EXPLORER", "http://localhost:5100"),
                   help="block explorer base URL for contract links")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8090)
    p.set_defaults(fn=cmd_dashboard)

    a = ap.parse_args(argv)
    a.fn(a)


if __name__ == "__main__":
    main()
