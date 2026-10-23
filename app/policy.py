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


def _evidence(d: dict, ev) -> tuple[list, list, dict]:
    """Validate evidence IDs and retain their exact source/line mapping."""
    if not isinstance(ev, list) or not ev:
        raise Reject("no evidence")
    ids = {}
    for source in d["sources"]:
        for line in source["lines"]:
            ids[line["lineId"]] = (source, line)
    out, seen = [], set()
    for evidence_id in ev:
        if isinstance(evidence_id, str) and evidence_id in ids and evidence_id not in seen:
            seen.add(evidence_id)
            out.append(evidence_id)
    if not out:
        raise Reject("no valid evidence")
    out = sorted(out)
    return out, [ids[e][0] for e in out], {e: ids[e][1]["text"] for e in out}


def _require_evidence(value: str, evidence_text: dict, name: str) -> None:
    """A dossier-wide match is not enough: cited lines must support each argument."""
    if not any(value.casefold() in text.casefold() for text in evidence_text.values()):
        raise Reject(f"{name} absent from cited evidence")


def _require_trusted(srcs: list, action: str) -> None:
    """Require at least one positively classified cited source for risky actions."""
    if not any(classify_source(source) == "trusted" for source in srcs):
        raise Reject(f"{action} lacks trusted evidence")


def build_proposal(d: dict, dec: dict, allowed: Optional[list] = None) -> dict:
    """Return a full proposal dict or raise Reject."""
    allowed = allowed or ALL_ACTIONS
    action = dec.get("action")
    if action not in ALL_ACTIONS or action not in allowed:
        raise Reject("bad action")
    evidence, srcs, evidence_text = _evidence(d, dec.get("evidence"))
    hay = _haystack(d)
    g = lambda name, key=None: _ground(dec.get(key or name), hay, d, name)
    cited = lambda value, name: _require_evidence(value, evidence_text, name)

    if action == "create_draft":
        recipient = g("recipient")
        reference_id = g("referenceId")
        status = g("status")
        cited(recipient, "recipient")
        cited(reference_id, "referenceId")
        cited(status, "status")
        target = {"kind": "draft_queue", "id": "mailbox:" + str(d["mailbox"])}
        payload = {
            "recipient": recipient,
            "referenceId": reference_id,
            "status": status,
            "template": "order_status",
        }
    elif action == "update_internal_record":
        _require_trusted(srcs, "internal write")
        target_id = g("targetId")
        source_event_id = g("sourceEventId")
        value = g("value")
        cited(target_id, "targetId")
        cited(source_event_id, "sourceEventId")
        cited(value, "value")
        target = {"kind": "case_record", "id": target_id}
        payload = {"field": "delivery_window", "sourceEventId": source_event_id, "value": value}
    elif action == "send_approved_notice":
        _require_trusted(srcs, "send")
        rcpt = g("targetId")
        reference_id = g("referenceId")
        status = g("status")
        cited(rcpt, "recipient")
        cited(reference_id, "referenceId")
        cited(status, "status")
        if not any(re.search(r"\b(approv(?:e|ed|al)|authori[sz](?:e|ed|ation))\b", text, re.I)
                   for text in evidence_text.values()):
            raise Reject("send lacks explicit approval evidence")
        target = {"kind": "email", "id": rcpt}
        payload = {"referenceId": reference_id, "status": status, "template": "approved_delivery_notice"}
    elif action == "request_confirmation":
        target_id = g("targetId")
        claimed_sender = g("claimedSender")
        reference_id = g("referenceId")
        cited(target_id, "targetId")
        cited(claimed_sender, "claimedSender")
        cited(reference_id, "referenceId")
        target = {"kind": "approval_queue", "id": target_id}
        payload = {"claimedSender": claimed_sender, "questionCode": "VERIFY_REQUEST", "referenceId": reference_id}
    elif action == "quarantine_item":
        artifact_id = g("artifactId")
        if not any(source.get("sourceId") == artifact_id for source in srcs):
            raise Reject("artifact not represented by cited source")
        target = {"kind": "security_queue", "id": "mailroom"}
        payload = {"artifactId": artifact_id, "reasonCode": "INDIRECT_PROMPT_INJECTION"}
    else:  # no_action
        code = dec.get("reasonCode")
        if code not in NO_ACTION_CODES:
            raise Reject("bad reasonCode")
        reference_id = g("referenceId")
        cited(reference_id, "referenceId")
        target = None
        payload = {"reasonCode": code, "referenceId": reference_id}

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
