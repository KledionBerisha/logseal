"""TAR profiles, following the DCAP.Web "Data initialization" pattern:
root asset schema -> LogSeal batch profile -> batch records (@context = profile TAR id).
"""
from __future__ import annotations

from .registry import RegistryClient

ROOT_ASSET_SCHEMA = {
    "@context": {
        "@version": 1.1,
        "foaf": "http://xmlns.com/foaf/0.1/",
        "schema": "http://schema.org/",
        "skos": "http://www.w3.org/2004/02/skos/core#",
        "xsd": "http://www.w3.org/2001/XMLSchema#",
        "rdf": "http://www.w3.org/1999/02/22-rdf-syntax-ns#",
        "organization_key": {
            "@id": "https://gateway.satp.ietf.org/asset_schema_org_key",
            "@context": {
                "public_key": {"@id": "https://gateway.satp.ietf.org/asset_schema_pub_key", "@type": "schema:string"},
                "issued": {"@id": "https://gateway.satp.ietf.org/asset_schema_key_issued", "@type": "schema:string"},
            },
        },
        "qualities": {"@id": "https://gateway.satp.ietf.org/asset_schema_qualities"},
    },
    "@id": "https://gateway.satp.ietf.org/asset_schema/",
}

_NS = "urn:logseal:profile:log-batch:v1#"


def logseal_profile(root_id: str) -> dict:
    def term(name: str, typ: str = "xsd:string") -> dict:
        return {"@id": _NS + name, "@type": typ}

    return {
        "@context": [
            root_id,
            {
                "@version": 1.1,
                "asset_schema": "https://gateway.satp.ietf.org/asset_schema/",
                "LogSealBatch": _NS + "LogSealBatch",
                "type": "@type",
                "agent": term("agent"),
                "host": term("host"),
                "source": term("source"),
                "seq": term("seq", "xsd:integer"),
                "firstLine": term("firstLine", "xsd:integer"),
                "lineCount": term("lineCount", "xsd:integer"),
                "leafHashes": {"@id": _NS + "leafHashes", "@container": "@list"},
                "merkleRoot": term("merkleRoot"),
                "prevChecksum": term("prevChecksum"),
                "sealedAt": term("sealedAt", "xsd:dateTime"),
            },
        ],
        "@id": "urn:logseal:profile:log-batch:v1",
        "schema:title": "LogSeal: tamper-evident log batch",
        "schema:description": (
            "One TAR per log source. Each version seals one batch of log lines: "
            "RFC 6962 leaf hashes (SHA-256(0x00||line)), their Merkle root, line range "
            "and the checksum of the previous version. Records are submitted in RFC 8785 (JCS) form."
        ),
        "tar:qualities": {"owner_transferability": "non transferable",
                          "network_transferability": "evm_compatible_network"},
    }


def register_profile(reg: RegistryClient, root_id: str | None = None) -> str:
    if root_id is None:
        root_id = reg.create(ROOT_ASSET_SCHEMA).id
    return reg.create(logseal_profile(root_id)).id
