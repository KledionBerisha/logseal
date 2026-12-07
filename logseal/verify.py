"""Independent verifier.

Trusts only (a) the blockchain and (b) the log file under test. The Registry API
is used as an untrusted data store: every record it returns is re-hashed and
compared with the checksum stored in the TAR contract.
"""
from __future__ import annotations

import difflib
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .crypto import leaf_hash, merkle_root, record_checksum
from .registry import ChainReader, RegistryClient, RegistryError


@dataclass
class Finding:
    kind: str          # RECORD_TAMPERED | RECORD_MISSING | CHAIN_BROKEN | LINE_MODIFIED | LINE_DELETED | LINE_INSERTED | UNSEALED_TAIL
    severity: str      # critical | warning | info
    message: str
    version: int | None = None
    expected_lines: list[int] = field(default_factory=list)  # line numbers in the sealed history
    actual_lines: list[int] = field(default_factory=list)    # line numbers in the file under test
    actual_text: list[str] = field(default_factory=list)


@dataclass
class BatchStatus:
    version: int
    first_line: int
    line_count: int
    sealed_at: str | None
    record_ok: bool
    lines_ok: bool = True


@dataclass
class Report:
    tar_id: str
    chain_versions: int
    sealed_lines: int
    file_lines: int
    batches: list[BatchStatus] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not any(f.severity == "critical" for f in self.findings)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["ok"] = self.ok
        return d


def _read_lines(path: Path) -> list[bytes]:
    data = path.read_bytes()
    lines = data.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    return lines


def verify(tar_id: str, log_path: Path, registry: RegistryClient, chain: ChainReader,
           expect_owner: str | None = None) -> Report:
    total = chain.total_versions(tar_id)
    file_lines = _read_lines(Path(log_path))
    report = Report(tar_id=tar_id, chain_versions=total, sealed_lines=0, file_lines=len(file_lines))

    if expect_owner:
        owner = chain.owner(tar_id)
        if owner.lower() != expect_owner.lower():
            report.findings.append(Finding("WRONG_OWNER", "critical",
                                           f"TAR contract owner {owner} is not the expected registry key {expect_owner}"))

    # ---- 1. records vs chain -------------------------------------------
    expected: list[str] = []          # sealed leaf hashes in order
    origin: list[tuple[int, int]] = []  # (version, line number) per sealed leaf
    prev = None
    next_line = 1
    for v in range(1, total + 1):
        onchain = chain.checksum(tar_id, v)
        try:
            rec = registry.version(tar_id, v)
        except RegistryError as e:
            report.findings.append(Finding("RECORD_MISSING", "critical",
                                           f"batch {v} is anchored on-chain but the registry cannot return it ({e})", v))
            report.batches.append(BatchStatus(v, next_line, 0, None, False, False))
            prev = onchain
            continue
        data = rec.data
        local = record_checksum(data)
        record_ok = local == onchain
        if not record_ok:
            report.findings.append(Finding("RECORD_TAMPERED", "critical",
                                           f"batch {v}: record hash {local[:12]}… does not match on-chain {onchain[:12]}…", v))
        leaves = data.get("leafHashes", [])
        if merkle_root([bytes.fromhex(h) for h in leaves]).hex() != data.get("merkleRoot"):
            report.findings.append(Finding("RECORD_TAMPERED", "critical", f"batch {v}: Merkle root does not match leaf hashes", v))
            record_ok = False
        if data.get("seq") != v or data.get("prevChecksum") != prev or data.get("firstLine") != next_line \
                or data.get("lineCount") != len(leaves):
            report.findings.append(Finding("CHAIN_BROKEN", "critical",
                                           f"batch {v}: sequence/line numbering/previous-checksum link is inconsistent", v))
        report.batches.append(BatchStatus(v, next_line, len(leaves), data.get("sealedAt"), record_ok))
        for i, h in enumerate(leaves):
            expected.append(h)
            origin.append((v, next_line + i))
        next_line += len(leaves)
        prev = onchain

    report.sealed_lines = len(expected)

    # ---- 2. file vs sealed history -------------------------------------
    actual = [leaf_hash(line).hex() for line in file_lines]
    sm = difflib.SequenceMatcher(None, expected, actual, autojunk=False)
    bad_versions: set[int] = set()

    def text(j1: int, j2: int) -> list[str]:
        return [file_lines[j].decode("utf-8", "replace") for j in range(j1, j2)]

    for op, i1, i2, j1, j2 in sm.get_opcodes():
        if op == "equal":
            continue
        exp_lines = [origin[i][1] for i in range(i1, i2)]
        act_lines = list(range(j1 + 1, j2 + 1))
        versions = sorted({origin[i][0] for i in range(i1, i2)})
        if op == "insert" and i1 == len(expected):
            report.findings.append(Finding("UNSEALED_TAIL", "info",
                                           f"{j2 - j1} line(s) at the end of the file are not sealed yet",
                                           None, [], act_lines, text(j1, j2)))
            continue
        if op == "insert":
            v = origin[i1][0] if i1 < len(origin) else origin[-1][0]
            versions = [v]
            report.findings.append(Finding("LINE_INSERTED", "critical",
                                           f"{j2 - j1} line(s) inserted that were never sealed (near batch {v})",
                                           v, [], act_lines, text(j1, j2)))
        elif op == "delete":
            report.findings.append(Finding("LINE_DELETED", "critical",
                                           f"sealed line(s) {_rng(exp_lines)} were deleted (batch {', '.join(map(str, versions))})",
                                           versions[0], exp_lines, [], []))
        else:  # replace
            report.findings.append(Finding("LINE_MODIFIED", "critical",
                                           f"sealed line(s) {_rng(exp_lines)} were modified (batch {', '.join(map(str, versions))})",
                                           versions[0], exp_lines, act_lines, text(j1, j2)))
        bad_versions.update(versions)

    for b in report.batches:
        if b.version in bad_versions:
            b.lines_ok = False
    return report


def _rng(nums: list[int]) -> str:
    if not nums:
        return "-"
    return str(nums[0]) if len(nums) == 1 else f"{nums[0]}-{nums[-1]}"
