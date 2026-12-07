"""LogSeal agent: tails a log file and seals each batch of lines as a new TAR version.

One TAR per (host, source). Version N of the TAR is batch N. Each record carries
the per-line leaf hashes, their Merkle root and the checksum of the previous
record, so the verifier can localise tampering to individual lines.
"""
from __future__ import annotations

import json
import logging
import os
import socket
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .crypto import leaf_hash, merkle_root, record_checksum
from .registry import RegistryClient

log = logging.getLogger("logseal.agent")

AGENT_VERSION = "logseal/0.1"


@dataclass
class AgentState:
    tar_id: str | None = None
    seq: int = 0                 # number of sealed batches (== latest TAR version)
    offset: int = 0              # byte offset of the first unsealed byte
    next_line: int = 1           # 1-based line number of the first unsealed line
    prev_checksum: str | None = None
    pending: list[str] = field(default_factory=list)  # hex leaf hashes not yet sealed
    pending_offset_end: int = 0  # byte offset after the last pending line
    anchor_start: int = 0        # byte range of the last line read, to detect rewrites of the file
    anchor_hash: str | None = None
    alerts: int = 0              # local tamper alerts raised by this agent

    @classmethod
    def load(cls, path: Path) -> "AgentState":
        if path.exists():
            return cls(**json.loads(path.read_text()))
        return cls()

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(asdict(self), indent=2))
        os.replace(tmp, path)


class Agent:
    def __init__(
        self,
        registry: RegistryClient,
        log_path: Path,
        state_path: Path,
        source: str | None = None,
        host: str | None = None,
        profile_id: str | None = None,
        batch_lines: int = 100,
        max_interval: float = 30.0,
    ):
        self.registry = registry
        self.log_path = Path(log_path)
        self.state_path = Path(state_path)
        self.source = source or self.log_path.name
        self.host = host or socket.gethostname()
        self.profile_id = profile_id
        self.batch_lines = batch_lines
        self.max_interval = max_interval
        self.state = AgentState.load(self.state_path)
        self._first_pending_at: float | None = None

    # ---- reading -------------------------------------------------------
    def _anchor_intact(self, f) -> bool:
        """The last line we read must still be at the same byte position, unchanged."""
        if self.state.anchor_hash is None:
            return True
        end = self.state.pending_offset_end or self.state.offset
        f.seek(self.state.anchor_start)
        chunk = f.read(end - self.state.anchor_start)
        return chunk.endswith(b"\n") and leaf_hash(chunk[:-1]).hex() == self.state.anchor_hash

    def _resync(self, f) -> int:
        """After an in-place rewrite, resume right after the last line we had read.

        Prefer finding that line by content (robust to deleted/inserted lines before it);
        if it is gone too, fall back to skipping the same number of lines.
        """
        f.seek(0)
        offsets, pos = [], 0  # (start, end, leaf_hex) per complete line
        for line in f:
            if not line.endswith(b"\n"):
                break
            offsets.append((pos, pos + len(line), leaf_hash(line[:-1]).hex()))
            pos += len(line)
        idx = next((i for i in range(len(offsets) - 1, -1, -1) if offsets[i][2] == self.state.anchor_hash), None)
        if idx is None:
            consumed = self.state.next_line - 1 + len(self.state.pending)
            idx = min(consumed, len(offsets)) - 1
        if idx < 0:
            self.state.anchor_hash = None
            return 0
        self.state.anchor_start, end, self.state.anchor_hash = offsets[idx]
        return end

    def read_new_lines(self) -> int:
        """Read complete lines appended since the last read. Returns count read."""
        read_from = self.state.pending_offset_end or self.state.offset
        with self.log_path.open("rb") as f:
            size = f.seek(0, os.SEEK_END)
            if size < read_from or not self._anchor_intact(f):
                # Already-read lines were rewritten, truncated or the file was rotated.
                # Sealed history is on-chain, so the verifier will localise the damage;
                # here we raise an alert and resume after the same number of lines.
                self.state.alerts += 1
                log.critical("ALERT: %s was modified in place (already-read lines changed or removed)",
                             self.log_path)
                read_from = self._resync(f)
                self.state.pending_offset_end = read_from
            if size == read_from:
                return 0
            f.seek(read_from)
            chunk = f.read(size - read_from)
        last_nl = chunk.rfind(b"\n")
        if last_nl < 0:
            return 0  # wait for a complete line
        complete = chunk[: last_nl + 1]
        lines = complete.split(b"\n")[:-1]
        for line in lines:
            self.state.pending.append(leaf_hash(line).hex())
        last = lines[-1]
        self.state.pending_offset_end = read_from + len(complete)
        self.state.anchor_start = self.state.pending_offset_end - len(last) - 1
        self.state.anchor_hash = leaf_hash(last).hex()
        if lines and self._first_pending_at is None:
            self._first_pending_at = time.monotonic()
        return len(lines)

    # ---- sealing -------------------------------------------------------
    def build_record(self, leaves_hex: list[str]) -> dict:
        record = {
            "type": "LogSealBatch",
            "agent": AGENT_VERSION,
            "host": self.host,
            "source": self.source,
            "seq": self.state.seq + 1,
            "firstLine": self.state.next_line,
            "lineCount": len(leaves_hex),
            "leafHashes": leaves_hex,
            "merkleRoot": merkle_root([bytes.fromhex(h) for h in leaves_hex]).hex(),
            "prevChecksum": self.state.prev_checksum,
            "sealedAt": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        if self.profile_id:
            record["@context"] = [self.profile_id]
        return record

    def seal(self, max_lines: int | None = None) -> dict | None:
        """Seal pending lines (up to max_lines) as the next TAR version."""
        if not self.state.pending:
            return None
        n = min(len(self.state.pending), max_lines or self.batch_lines)
        leaves = self.state.pending[:n]
        record = self.build_record(leaves)
        expected = record_checksum(record)

        if self.state.tar_id is None:
            tv = self.registry.create(record)
            self.state.tar_id = tv.id
        else:
            tv = self.registry.update(self.state.tar_id, record)

        if tv.checksum != expected:
            raise RuntimeError(f"registry checksum {tv.checksum} != local {expected}")
        if tv.version != record["seq"]:
            raise RuntimeError(f"registry version {tv.version} != seq {record['seq']}")

        # Advance state only after the registry accepted the batch.
        self.state.seq = tv.version
        self.state.prev_checksum = tv.checksum
        self.state.next_line += n
        self.state.pending = self.state.pending[n:]
        if not self.state.pending:
            self.state.offset = self.state.pending_offset_end
            self._first_pending_at = None
        else:
            self._first_pending_at = time.monotonic()
        self.state.save(self.state_path)
        log.info("sealed batch %d (%d lines, lines %d-%d) -> %s v%d",
                 record["seq"], n, record["firstLine"], record["firstLine"] + n - 1, tv.id, tv.version)
        return {"tar_id": tv.id, "version": tv.version, "checksum": tv.checksum, "record": record}

    def due(self) -> bool:
        if len(self.state.pending) >= self.batch_lines:
            return True
        return (
            bool(self.state.pending)
            and self._first_pending_at is not None
            and time.monotonic() - self._first_pending_at >= self.max_interval
        )

    def run_once(self, force: bool = False) -> list[dict]:
        """Read new lines and seal every batch that is due (or everything if force)."""
        self.read_new_lines()
        sealed = []
        while self.state.pending and (force or self.due()):
            r = self.seal()
            if r:
                sealed.append(r)
        self.state.save(self.state_path)
        return sealed

    def run_forever(self, poll: float = 1.0) -> None:
        log.info("watching %s (batch=%d lines, interval=%ss)", self.log_path, self.batch_lines, self.max_interval)
        while True:
            try:
                self.run_once()
            except Exception:  # keep the agent alive; registry may be briefly unavailable
                log.exception("seal failed; will retry")
            time.sleep(poll)
