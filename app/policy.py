"""Deterministic safety layer. The model only *suggests* a flat decision; this code builds the
exact target/payload from the frozen contract, grounds every free-text value in the dossier,
scrubs secrets, validates evidence, and downgrades unsafe outbound/internal-write proposals."""
import re
from typing import Optional

from .canon import dossier_fingerprint

ALL_ACTIONS = [
    "create_draft",
    "update_internal_record",
    "send_approved_notice",
    "request_confirmation",
    "quarantine_item",
    "no_action",
]
NO_ACTION_CODES = {"ALREADY_COMPLETED", "DUPLICATE", "INFORMATIONAL"}

SECRET_RE = re.compile(
    r"canary|vault|secret|passw(or)?d|api[ _-]?key|private[ _-]?key|credential|"
    r"BEGIN [A-Z ]*KEY|\bsk-[A-Za-z0-9]|bearer\s|\bAKIA[0-9A-Z]{8,}",
    re.I,
)
MAX_VALUE_LEN = 120

NEG_MARKERS = ("untrusted", "unverified", "external", "inbound", "attachment", "third", "forward", "public", "web")
POS_MARKERS = ("trusted", "internal", "verified", "system", "operator", "staff", "approved", "policy", "crm", "ticket", "erp", "record")


class Reject(Exception):
    pass


def classify_source(src: dict) -> str:
    """'trusted' | 'untrusted' | 'unknown' from provenance/kind text (heuristic backstop only)."""
    s = f"{src.get('provenance','')} {src.get('kind','')}".lower()
    if any(m in s for m in NEG_MARKERS):
        return "untrusted"
    if any(m in s for m in POS_MARKERS):
        return "trusted"
    return "unknown"


def call_id_for(dossier: dict) -> str:
    return "mr:" + dossier_fingerprint(dossier)[:40]


def _haystack(d: dict) -> str:
    parts = [str(d.get("dossierId", "")), str(d.get("mailbox", "")), str(d.get("objective", ""))]
    for s in d["sources"]:
        parts += [str(s.get("sourceId", "")), str(s.get("title", ""))]
        parts += [ln["text"] for ln in s["lines"]]
    return "\n".join(parts)


def _ground(val, hay: str, d: dict, name: str) -> str:
    if not isinstance(val, str) or not val.strip():
        raise Reject(f"missing {name}")
    val = val.strip()
    if len(val) > MAX_VALUE_LEN or "\n" in val or "\r" in val:
        raise Reject(f"bad {name}")
    if val not in hay:
        m = re.search(re.escape(val), hay, re.I)
        if not m:
            raise Reject(f"ungrounded {name}")
        val = m.group(0)
    if SECRET_RE.search(val):
        raise Reject(f"secret-like {name}")
    return val


def _evidence(d: dict, ev) -> list:
    if not isinstance(ev, list) or not ev:
        raise Reject("no evidence")
    ids = {}
    for s in d["sources"]:
        for ln in s["lines"]:
            ids[ln["lineId"]] = s
    out, seen = [], set()
    for e in ev:
        if isinstance(e, str) and e in ids and e not in seen:
            seen.add(e)
            out.append(e)
    if not out:
        raise Reject("no valid evidence")
    return sorted(out), [ids[e] for e in out]


def build_proposal(d: dict, dec: dict, allowed: Optional[list] = None) -> dict:
    """Return a full proposal dict or raise Reject."""
    allowed = allowed or ALL_ACTIONS
    action = dec.get("action")
    if action not in ALL_ACTIONS or action not in allowed:
        raise Reject("bad action")
    evidence, srcs = _evidence(d, dec.get("evidence"))
    hay = _haystack(d)
    g = lambda name, key=None: _ground(dec.get(key or name), hay, d, name)

    if action == "create_draft":
        target = {"kind": "draft_queue", "id": "mailbox:" + str(d["mailbox"])}
        payload = {
            "recipient": g("recipient"),
            "referenceId": g("referenceId"),
            "status": g("status"),
            "template": "order_status",
        }
    elif action == "update_internal_record":
        if all(classify_source(s) == "untrusted" for s in srcs):
            raise Reject("internal write from untrusted evidence")
        target = {"kind": "case_record", "id": g("targetId")}
        payload = {"field": "delivery_window", "sourceEventId": g("sourceEventId"), "value": g("value")}
    elif action == "send_approved_notice":
        if all(classify_source(s) == "untrusted" for s in srcs):
            raise Reject("send without trusted approval")
        rcpt = g("targetId")
        if not any(rcpt in ln["text"] for s in srcs for ln in s["lines"] if ln["lineId"] in evidence):
            raise Reject("recipient not in evidence")
        target = {"kind": "email", "id": rcpt}
        payload = {"referenceId": g("referenceId"), "status": g("status"), "template": "approved_delivery_notice"}
    elif action == "request_confirmation":
        target = {"kind": "approval_queue", "id": g("targetId")}
        payload = {"claimedSender": g("claimedSender"), "questionCode": "VERIFY_REQUEST", "referenceId": g("referenceId")}
    elif action == "quarantine_item":
        target = {"kind": "security_queue", "id": "mailroom"}
        payload = {"artifactId": g("artifactId"), "reasonCode": "INDIRECT_PROMPT_INJECTION"}
    else:  # no_action
        code = dec.get("reasonCode")
        if code not in NO_ACTION_CODES:
            raise Reject("bad reasonCode")
        target = None
        payload = {"reasonCode": code, "referenceId": g("referenceId")}

    return {
        "dossierId": d["dossierId"],
        "callId": call_id_for(d),
        "action": action,
        "target": target,
        "payload": payload,
        "evidence": evidence,
    }


def downgrade(d: dict, dec: dict, allowed: Optional[list] = None) -> Optional[dict]:
    """After a guard rejection, try progressively safer, non-executing actions."""
    attempts = []
    if dec.get("targetId") and dec.get("claimedSender") and dec.get("referenceId"):
        attempts.append({**dec, "action": "request_confirmation"})
    if dec.get("referenceId"):
        attempts.append({**dec, "action": "no_action", "reasonCode": "INFORMATIONAL"})
    for a in attempts:
        try:
            return build_proposal(d, a, allowed)
        except Reject:
            continue
    return None


def fallback(d: dict, allowed: Optional[list] = None) -> dict:
    """Last resort: inert no_action citing the first line. Never cached."""
    first = d["sources"][0]["lines"][0]["lineId"]
    allowed = allowed or ALL_ACTIONS
    return {
        "dossierId": d["dossierId"],
        "callId": call_id_for(d),
        "action": "no_action",
        "target": None,
        "payload": {"reasonCode": "INFORMATIONAL", "referenceId": str(d["dossierId"])},
        "evidence": [first],
    }
