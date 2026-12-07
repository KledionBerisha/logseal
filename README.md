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

## Demo: intrusion and cover-up

Run each command in its own terminal, from the repository root, with the venv active:

```bash
mkdir -p demo && : > demo/auth.log
python scripts/simulate.py demo/auth.log --rate 5                            # normal server activity
logseal watch demo/auth.log --batch 20 --interval 5 --profile $LOGSEAL_PROFILE  # agent
logseal dashboard demo/auth.log                                              # http://localhost:8090

python scripts/attack.py demo/auth.log intrude   # root login from 185.220.101.7 + data exfiltration
# wait ~5 s until the batch is sealed, then the attacker covers their tracks:
python scripts/attack.py demo/auth.log cover     # deletes those lines and edits another to frame an admin
```

The dashboard turns red. It lists the deleted intrusion lines and the edited line, and names the batch (TAR version) each one belongs to. The agent also raises a local `ALERT` as soon as lines it has already read are rewritten.

## Threat model and limits

- **Detected:** editing, deleting, inserting or truncating sealed lines on the host. Editing or deleting records in the Registry's storage. Records that don't belong to the contract.
- **Not detected:** changes made *before* a line is sealed. The batch interval (`--interval`) is the attacker's window, so keep it short. An attacker who controls the host can also stop the agent. The gap in sealing is visible, but the events written after it are not protected.
- **Privacy:** only hashes leave the host. Lines with low entropy could be brute-forced from their leaf hashes. Per-batch salting is planned.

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
