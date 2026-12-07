"""Thin client for the Compellio Registry API (DCAP.Web) and the TAR smart contract.

Notes verified against dcap-web v0.0.9:
* The registry hashes the request body bytes exactly as received (SHA-256), so
  we always send RFC 8785 canonical bytes. This makes the on-chain checksum
  reproducible from the record alone: sha256(JCS(record)).
* API versions are 1-based; the contract stores them 0-based, so API version N
  is getChecksum(N - 1) on-chain.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import requests
from web3 import Web3

from .crypto import canonical_bytes

_GET_CHECKSUM = Web3.keccak(text="getChecksum(uint256)")[:4]
_TOTAL_VERSIONS = Web3.keccak(text="totalVersions()")[:4]
_OWNER = Web3.keccak(text="owner()")[:4]


@dataclass
class TarVersion:
    id: str
    version: int
    checksum: str  # lowercase hex, no 0x
    data: Any
    receipt: str | None = None


class RegistryError(RuntimeError):
    pass


class RegistryClient:
    def __init__(self, base_url: str, timeout: float = 60.0):
        self.base = base_url.rstrip("/") + "/api/v1/TAR"
        self.timeout = timeout
        self.s = requests.Session()
        self.s.headers["Content-Type"] = "application/json"

    def _parse(self, r: requests.Response) -> TarVersion:
        if r.status_code >= 400:
            raise RegistryError(f"{r.request.method} {r.url} -> {r.status_code}: {r.text[:300]}")
        j = r.json()
        return TarVersion(
            id=j["id"],
            version=int(j["version"]),
            checksum=j["checksum"].lower().removeprefix("0x"),
            data=j.get("data"),
            receipt=j.get("receipt"),
        )

    def create(self, record: dict) -> TarVersion:
        return self._parse(self.s.post(self.base, data=canonical_bytes(record), timeout=self.timeout))

    def update(self, tar_id: str, record: dict) -> TarVersion:
        return self._parse(self.s.put(f"{self.base}/{tar_id}", data=canonical_bytes(record), timeout=self.timeout))

    def latest(self, tar_id: str) -> TarVersion:
        return self._parse(self.s.get(f"{self.base}/{tar_id}", timeout=self.timeout))

    def version(self, tar_id: str, version: int) -> TarVersion:
        return self._parse(self.s.get(f"{self.base}/version/{tar_id}:{version}", timeout=self.timeout))


class ChainReader:
    """Reads TAR checksums straight from the contract, bypassing the API."""

    def __init__(self, rpc_url: str):
        self.w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 30}))

    @staticmethod
    def address(tar_id: str) -> str:
        # urn:tar:eip155.<chainId>:<contract>
        return Web3.to_checksum_address(tar_id.rsplit(":", 1)[-1])

    @staticmethod
    def chain_id(tar_id: str) -> int:
        return int(tar_id.split(":")[2].split(".")[1])

    def _call(self, tar_id: str, data: bytes) -> bytes:
        return bytes(self.w3.eth.call({"to": self.address(tar_id), "data": "0x" + data.hex()}))

    def total_versions(self, tar_id: str) -> int:
        return int.from_bytes(self._call(tar_id, bytes(_TOTAL_VERSIONS)), "big")

    def checksum(self, tar_id: str, api_version: int) -> str:
        """On-chain checksum for API version N (1-based)."""
        arg = (api_version - 1).to_bytes(32, "big")
        return self._call(tar_id, bytes(_GET_CHECKSUM) + arg).hex()

    def owner(self, tar_id: str) -> str:
        raw = self._call(tar_id, bytes(_OWNER))
        return Web3.to_checksum_address(raw[-20:])
