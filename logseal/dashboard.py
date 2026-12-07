"""Read-only web dashboard: re-runs the independent verification every few seconds.

    logseal dashboard sample/auth.log --port 8090
"""
from __future__ import annotations

import time
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse

from .agent import AgentState
from .registry import ChainReader, RegistryClient
from .verify import verify

STATIC = Path(__file__).parent / "static" / "dashboard.html"


def create_app(log_path: str, state_path: str, api: str, rpc: str,
               tar_id: str | None = None, explorer: str | None = None) -> FastAPI:
    app = FastAPI(title="LogSeal dashboard")
    reg, chain = RegistryClient(api), ChainReader(rpc)

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return STATIC.read_text()

    @app.get("/api/report")
    def report() -> JSONResponse:
        tid = tar_id or AgentState.load(Path(state_path)).tar_id
        if not tid:
            return JSONResponse({"waiting": True, "message": "No batch sealed yet. Start the agent."})
        t0 = time.perf_counter()
        try:
            rep = verify(tid, Path(log_path), reg, chain)
        except Exception as e:  # registry or chain unreachable
            return JSONResponse({"error": f"{type(e).__name__}: {e}"}, status_code=502)
        d = rep.to_dict()
        d["elapsedMs"] = round((time.perf_counter() - t0) * 1000)
        d["logPath"] = str(log_path)
        d["contract"] = ChainReader.address(tid)
        d["chainId"] = ChainReader.chain_id(tid)
        d["explorer"] = f"{explorer.rstrip('/')}/address/{d['contract']}" if explorer else None
        return JSONResponse(d)

    return app
