"""Agent + verifier against in-memory fakes that mimic dcap-web v0.0.9 behaviour."""
import hashlib
from pathlib import Path

from logseal.agent import Agent
from logseal.registry import RegistryError, TarVersion
from logseal.verify import verify


class FakeRegistry:
    """Hashes the raw body like dcap-web does; also acts as the chain."""

    def __init__(self):
        self.versions = []  # list of (data_dict, checksum)

    def _store(self, record):
        from logseal.crypto import canonical_bytes
        body = canonical_bytes(record)
        cs = hashlib.sha256(body).hexdigest()
        self.versions.append((record, cs))
        return TarVersion("urn:tar:eip155.31337:0x" + "ab" * 20, len(self.versions), cs, record)

    create = _store

    def update(self, tar_id, record):
        return self._store(record)

    def version(self, tar_id, v):
        if v > len(self.versions) or self.versions[v - 1][0] is None:
            raise RegistryError("404")
        d, cs = self.versions[v - 1]
        return TarVersion(tar_id, v, cs, d)

    # chain side
    def total_versions(self, tar_id):
        return len(self.versions)

    def checksum(self, tar_id, v):
        return self.versions[v - 1][1]


def _setup(tmp_path: Path, n=25, batch=10):
    log = tmp_path / "app.log"
    log.write_text("".join(f"event {i}\n" for i in range(1, n + 1)))
    reg = FakeRegistry()
    agent = Agent(reg, log, tmp_path / "state.json", batch_lines=batch)
    agent.run_once(force=True)
    return log, reg, agent


def kinds(rep):
    return sorted(f.kind for f in rep.findings)


def test_clean_log_verifies(tmp_path):
    log, reg, agent = _setup(tmp_path)
    rep = verify(agent.state.tar_id, log, reg, reg)
    assert rep.ok and rep.chain_versions == 3 and rep.sealed_lines == 25


def test_modified_line_is_pinpointed(tmp_path):
    log, reg, agent = _setup(tmp_path)
    lines = log.read_text().splitlines(True)
    lines[13] = "event 14 (edited)\n"
    log.write_text("".join(lines))
    rep = verify(agent.state.tar_id, log, reg, reg)
    assert not rep.ok
    f = [f for f in rep.findings if f.kind == "LINE_MODIFIED"][0]
    assert f.expected_lines == [14] and f.version == 2


def test_deleted_and_truncated_lines(tmp_path):
    log, reg, agent = _setup(tmp_path)
    lines = log.read_text().splitlines(True)
    del lines[2]
    log.write_text("".join(lines[:20]))
    rep = verify(agent.state.tar_id, log, reg, reg)
    assert kinds(rep) == ["LINE_DELETED", "LINE_DELETED"]


def test_unsealed_tail_is_not_tampering(tmp_path):
    log, reg, agent = _setup(tmp_path)
    with log.open("a") as f:
        f.write("late event\n")
    rep = verify(agent.state.tar_id, log, reg, reg)
    assert rep.ok and kinds(rep) == ["UNSEALED_TAIL"]


def test_registry_record_tampering_detected(tmp_path):
    log, reg, agent = _setup(tmp_path)
    d, cs = reg.versions[1]
    reg.versions[1] = (dict(d, host="evil"), cs)
    rep = verify(agent.state.tar_id, log, reg, reg)
    assert "RECORD_TAMPERED" in kinds(rep)


def test_registry_record_deleted_detected(tmp_path):
    log, reg, agent = _setup(tmp_path)
    reg.versions[0] = (None, reg.versions[0][1])
    rep = verify(agent.state.tar_id, log, reg, reg)
    assert "RECORD_MISSING" in kinds(rep)


def test_agent_resumes_from_state(tmp_path):
    log, reg, agent = _setup(tmp_path, n=5, batch=10)
    with log.open("a") as f:
        f.write("event 6\npartial")
    agent2 = Agent(reg, log, tmp_path / "state.json", batch_lines=10)
    agent2.run_once(force=True)
    assert reg.versions[-1][0]["firstLine"] == 6 and reg.versions[-1][0]["lineCount"] == 1
    assert verify(agent2.state.tar_id, log, reg, reg).ok


def test_agent_survives_in_place_rewrite(tmp_path):
    log, reg, agent = _setup(tmp_path, n=20, batch=10)
    lines = log.read_text().splitlines(True)
    del lines[4]                       # attacker removes a sealed line
    lines += ["event 21\n", "event 22\n"]
    log.write_text("".join(lines))
    agent.run_once(force=True)
    assert agent.state.alerts == 1
    new = reg.versions[-1][0]
    # The two new events are sealed as whole lines (no misaligned fragments).
    from logseal.crypto import leaf_hash
    assert new["leafHashes"][-2:] == [leaf_hash(b"event 21").hex(), leaf_hash(b"event 22").hex()]
    rep = verify(agent.state.tar_id, log, reg, reg)
    assert [f.kind for f in rep.findings if f.severity == "critical"] == ["LINE_DELETED"]
