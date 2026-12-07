# LogSeal

Tamper-evident audit logs anchored with the **Compellio Registry API** (BlockJump Open Innovation Challenges 2026, Challenge 3: Cybersecurity).

An attacker with admin access can edit or delete log lines to hide an intrusion. LogSeal seals each batch of log lines as a new version of a Token Asset Record (TAR). The record holds per-line hashes, a Merkle root and the previous version's checksum. The Registry anchors the record's checksum in a smart contract. Anyone can then check a log file against its on-chain history, without trusting the host or the Registry, and see exactly which lines were changed, deleted or inserted.

## Quick start: one command (Docker)

```bash
docker compose up -d --build
```

This starts the Compellio Registry API (dcap-web v0.0.9), a local Anvil chain, the Otterscan explorer, a log simulator, the LogSeal agent and the dashboard.

- Dashboard: http://localhost:8090
- Swagger UI for the Registry API: http://localhost:6060/swagger
- Explorer: http://localhost:5100

Run the attack:

```bash
docker compose exec simulator python scripts/attack.py /logs/auth.log intrude
# wait ~10 s for the batch to be sealed, then:
docker compose exec simulator python scripts/attack.py /logs/auth.log cover
docker compose exec agent logseal verify /logs/auth.log --state /state/31337/state.json
```

Reset everything with `docker compose down -v`. If another Registry stack is already running, stop it first, because it uses the same ports (6060, 8545, 5100).

### On Etherlink Shadownet (public testnet)

```bash
pip install web3 && python scripts/new_wallet.py   # writes a fresh key to .env (git-ignored)
# fund the printed address at https://shadownet.faucet.etherlink.com
docker compose down -v && docker compose up -d --build
```

The `.env` file points the Registry and the verifier at `https://node.shadownet.etherlink.com` (chain id 127823). It also links the dashboard to the public explorer, so anyone can inspect the TAR contract. Use a wallet that holds no real funds.

## Quick start without Docker for LogSeal (Python)

1. Start a Registry stack on ports 6060 and 8545.
2. Install LogSeal and run it:
   ```bash
   python3 -m venv .venv && source .venv/bin/activate
   pip install -e '.[dev]'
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
