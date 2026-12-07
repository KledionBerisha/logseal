"""Create a fresh wallet for Etherlink Shadownet and write it to .env (git-ignored).

    python scripts/new_wallet.py
Then fund the printed address at https://shadownet.faucet.etherlink.com and run
    docker compose up -d --build
Never reuse this key for real funds, and never commit .env.
"""
from pathlib import Path

from eth_account import Account

env = Path(".env")
if env.exists() and "DCAP_PRIVATE_KEY" in env.read_text():
    raise SystemExit(".env already has a key; delete it first if you really want a new wallet")
acct = Account.create()
env.write_text(
    f"DCAP_PRIVATE_KEY={acct.key.hex() if acct.key.hex().startswith('0x') else '0x' + acct.key.hex()}\n"
    "CHAIN_RPC=https://node.shadownet.etherlink.com\n"
    "CHAIN_ID=127823\n"
    "EXPLORER_URL=https://shadownet.explorer.etherlink.com\n"
    "# Fewer, larger batches on a public chain: one transaction per batch.\n"
    "BATCH_LINES=50\nSEAL_INTERVAL=15\nSIM_RATE=2\n"
)
env.chmod(0o600)
print(f"Wallet address: {acct.address}")
print("Fund it at https://shadownet.faucet.etherlink.com, then: docker compose up -d --build")
