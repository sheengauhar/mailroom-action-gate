"""Canonical JSON + hashing helpers (recursively key-sorted, compact, UTF-8)."""
import hashlib
import json
from typing import Any


def canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def digest_of(obj: Any) -> str:
    return sha256_hex(canon(obj))


def dossier_fingerprint(dossier: dict) -> str:
    return digest_of(dossier)


def proposal_digest(p: dict) -> str:
    view = {
        "dossierId": p["dossierId"],
        "callId": p["callId"],
        "action": p["action"],
        "target": p.get("target"),
        "payload": p["payload"],
        "evidence": sorted(p["evidence"]),
    }
    return digest_of(view)
