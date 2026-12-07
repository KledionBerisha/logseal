# LogSeal

Tamper-evident audit logs anchored with the **Compellio Registry API** (BlockJump Open Innovation Challenges 2026, Challenge 3: Cybersecurity).

An attacker with admin access can edit or delete log lines to hide an intrusion. LogSeal seals each batch of log lines as a new version of a Token Asset Record (TAR). The record holds per-line hashes, a Merkle root and the previous version's checksum. The Registry anchors the record's checksum in a smart contract. Anyone can then check a log file against its on-chain history, without trusting the host or the Registry, and see exactly which lines were changed, deleted or inserted.

## Quick start (local chain)

1. Start the Registry stack (dcap-web v0.0.9, Anvil, Otterscan) on ports 6060, 8545 and 5100.
2. Install LogSeal:
   ```bash
   python3 -m venv .venv && source .venv/bin/activate
   pip install -e '.[dev]'
   ```
3. Register the profile, seal a log and verify it:
   ```bash
   export LOGSEAL_API=http://localhost:6060 LOGSEAL_RPC=http://localhost:8545
   export LOGSEAL_PROFILE=$(logseal profile)
   logseal seal sample/auth.log --batch 100     # or: logseal watch /var/log/auth.log
   logseal verify sample/auth.log               # exit code 0 = intact, 2 = tampered
   logseal prove sample/auth.log 42             # Merkle inclusion proof for one line
   ```

## How verification works

For every version `N` returned by `totalVersions()` on the TAR contract:

1. The record is fetched from the Registry, which is treated as untrusted storage.
2. `sha256(JCS(record))` is compared with `getChecksum(N-1)` read directly from the contract. Contract versions start at 0.
3. The Merkle root, the sequence number, the line numbering and the `prevChecksum` link are checked.
4. The log file's line hashes are diffed against the sealed sequence. The diff reports `LINE_MODIFIED`, `LINE_DELETED`, `LINE_INSERTED` and `UNSEALED_TAIL`.

> Note: dcap-web v0.0.9 hashes the request body bytes exactly as received. The guide describes JCS canonicalisation, but the server does not apply it. LogSeal always submits RFC 8785 canonical bytes, so the checksum can be reproduced from the record alone.

## Tests

```bash
pytest -q
```
