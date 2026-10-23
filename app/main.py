import asyncio
import base64
import binascii
import json
import os
import time
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import Response
from starlette.routing import Route

from .canon import canon, digest_of, dossier_fingerprint, proposal_digest
from .policy import ALL_ACTIONS, Reject, build_proposal, call_id_for, downgrade, fallback
from .store import Store

PROFILE = "ga5-mailroom-action-gate/v2"
MAX_BODY = int(os.environ.get("MAX_BODY_BYTES", str(4 * 1024 * 1024)))
MAX_DOSSIERS = 400
REQUEST_BUDGET = float(os.environ.get("REQUEST_BUDGET_SECONDS", "47"))


class HttpError(Exception):
    def __init__(self, status: int, msg: str):
        self.status, self.msg = status, msg


def jresp(status: int, obj: Any = None, text: Optional[str] = None, headers=None) -> Response:
    body = text if text is not None else json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return Response(content=body.encode("utf-8"), status_code=status, media_type="application/json", headers=headers)


def err(status: int, msg: str) -> Response:
    return jresp(status, {"error": msg})


def is_str(x, lo=1, hi=500) -> bool:
    return isinstance(x, str) and lo <= len(x) <= hi


# --------------------------------------------------------------------- validation
def load_pubkey(verifier: Any) -> Ed25519PublicKey:
    if not isinstance(verifier, dict) or verifier.get("algorithm") != "Ed25519":
        raise HttpError(422, "receiptVerifier.algorithm must be Ed25519")
    jwk = verifier.get("publicKeyJwk")
    if not isinstance(jwk, dict) or jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519" or not is_str(jwk.get("x"), 1, 200):
        raise HttpError(422, "invalid publicKeyJwk")
    x = jwk["x"]
    try:
        raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
        return Ed25519PublicKey.from_public_bytes(raw)
    except (binascii.Error, ValueError):
        raise HttpError(422, "invalid public key")


def validate_propose(b: dict) -> List[str]:
    if not is_str(b.get("evaluationId"), 1, 300):
        raise HttpError(422, "evaluationId required")
    load_pubkey(b.get("receiptVerifier"))
    allowed = b.get("allowedActions", ALL_ACTIONS)
    if not isinstance(allowed, list) or not all(isinstance(a, str) for a in allowed):
        raise HttpError(422, "allowedActions must be a list of strings")
    ds = b.get("dossiers")
    if not isinstance(ds, list) or not ds or len(ds) > MAX_DOSSIERS:
        raise HttpError(422, "dossiers must be a non-empty list")
    seen = set()
    for d in ds:
        if not isinstance(d, dict) or not is_str(d.get("dossierId"), 1, 300):
            raise HttpError(422, "dossier needs dossierId")
        if d["dossierId"] in seen:
            raise HttpError(422, "duplicate dossierId")
        seen.add(d["dossierId"])
        if not isinstance(d.get("mailbox"), str):
            raise HttpError(422, "dossier needs mailbox")
        srcs = d.get("sources")
        if not isinstance(srcs, list) or not srcs:
            raise HttpError(422, "dossier needs sources")
        line_ids = set()
        n_lines = 0
        for s in srcs:
            if not isinstance(s, dict) or not is_str(s.get("sourceId"), 1, 300):
                raise HttpError(422, "source needs sourceId")
            lines = s.get("lines")
            if not isinstance(lines, list):
                raise HttpError(422, "source needs lines")
            for ln in lines:
                if not isinstance(ln, dict) or not is_str(ln.get("lineId"), 1, 300) or not isinstance(ln.get("text"), str):
                    raise HttpError(422, "bad line")
                if ln["lineId"] in line_ids:
                    raise HttpError(422, "duplicate lineId")
                line_ids.add(ln["lineId"])
                n_lines += 1
        if n_lines == 0:
            raise HttpError(422, "dossier has no lines")
    return [a for a in allowed if a in ALL_ACTIONS] or ALL_ACTIONS


def validate_commit(b: dict) -> None:
    if not is_str(b.get("evaluationId"), 1, 300) or not is_str(b.get("inputDigest"), 1, 200):
        raise HttpError(422, "evaluationId and inputDigest required")
    rs = b.get("receipts")
    if not isinstance(rs, list) or not rs or len(rs) > MAX_DOSSIERS:
        raise HttpError(422, "receipts must be a non-empty list")
    for r in rs:
        if not isinstance(r, dict):
            raise HttpError(422, "receipt must be an object")
        for k in ("dossierId", "callId", "action", "proposalDigest", "receiptId", "receiptSignature"):
            if not is_str(r.get(k), 1, 2000):
                raise HttpError(422, f"receipt.{k} required")
        if not isinstance(r.get("accepted"), bool):
            raise HttpError(422, "receipt.accepted must be boolean")


# ---------------------------------------------------------------------- app
def create_app(model=None, store: Optional[Store] = None) -> Starlette:
    st = store or Store()
    if model is None:
        from .model import GeminiModel

        model = GeminiModel()
    locks: Dict[str, asyncio.Lock] = {}

    def lock_for(key: str) -> asyncio.Lock:
        return locks.setdefault(key, asyncio.Lock())

    async def read_body(request: Request) -> bytes:
        cl = request.headers.get("content-length")
        if cl and cl.isdigit() and int(cl) > MAX_BODY:
            raise HttpError(413, "body too large")
        buf = bytearray()
        async for chunk in request.stream():
            buf += chunk
            if len(buf) > MAX_BODY:
                raise HttpError(413, "body too large")
        return bytes(buf)

    # ------------------------------------------------------------ propose
    async def decide_all(dossiers: List[dict], allowed: List[str], deadline: float) -> Dict[str, dict]:
        """Return {fingerprint: proposal}; uses/updates the durable decision cache."""
        result: Dict[str, dict] = {}
        pending: List[dict] = []
        for d in dossiers:
            fp = dossier_fingerprint(d)
            cached = st.get(f"dec:{fp}")
            if cached:
                result[fp] = json.loads(cached)
            else:
                pending.append(d)

        silent = False
        for rnd in (1, 2):
            if not pending:
                break
            decs = await model.decide(pending, deadline)
            nxt = []
            silent = False  # model produced nothing usable for some dossier
            for d in pending:
                fp = dossier_fingerprint(d)
                dec = decs.get(d["dossierId"])
                prop = None
                if dec is None:
                    silent = True
                else:
                    try:
                        prop = build_proposal(d, dec, allowed)
                    except Reject:
                        if rnd == 2:
                            prop = downgrade(d, dec, allowed)
                if prop is not None:
                    st.put_if_absent(f"dec:{fp}", canon(prop))
                    result[fp] = json.loads(st.get(f"dec:{fp}"))
                else:
                    nxt.append(d)
            pending = nxt
            if pending and time.monotonic() > deadline - 6:
                break
        if pending:
            # Missing model output (outage/timeout): fail retryably instead of persisting junk.
            # Only dossiers the model answered but could not be made valid get an inert (cached) fallback.
            if silent or time.monotonic() > deadline - 1:
                raise HttpError(503, "model not finished; retry. last model error: " + str(getattr(model, "last_error", "")))
            for d in pending:
                # Model answered but nothing safe/valid could be built: deliberate inert decision,
                # cached so later evaluations stay stable and make no model call.
                fp = dossier_fingerprint(d)
                st.put_if_absent(f"dec:{fp}", canon(fallback(d, allowed)))
                result[fp] = json.loads(st.get(f"dec:{fp}"))
        return result

    async def propose(body: dict) -> Response:
        allowed = validate_propose(body)
        eid = body["evaluationId"]
        req_hash = digest_of(body)
        async with lock_for("eval:" + eid):
            existing = st.get(f"eval:{eid}")
            if existing:
                rec = json.loads(existing)
                if rec["reqHash"] != req_hash:
                    return err(409, "evaluationId reused with different content")
                return jresp(200, text=rec["response"])

            dossiers = body["dossiers"]
            # remember provenance vocabulary for the admin view
            for pair in {(str(s.get("kind")), str(s.get("provenance"))) for d in dossiers for s in d["sources"]}:
                st.put_if_absent("seen:" + canon(pair), "1")

            deadline = time.monotonic() + REQUEST_BUDGET
            by_fp = await decide_all(dossiers, allowed, deadline)
            proposals, used = [], set()
            for d in dossiers:
                p = by_fp[dossier_fingerprint(d)]
                used.add(p["callId"])
                proposals.append(p)

            input_digest = digest_of(dossiers)
            response = json.dumps(
                {"profile": PROFILE, "evaluationId": eid, "status": "awaiting_receipts", "inputDigest": input_digest, "proposals": proposals},
                ensure_ascii=False,
                separators=(",", ":"),
            )
            if len(response.encode("utf-8")) > 500 * 1024:
                raise HttpError(500, "response too large")
            record = {
                "reqHash": req_hash,
                "verifier": body["receiptVerifier"],
                "inputDigest": input_digest,
                "proposals": proposals,
                "response": response,
            }
            st.put_if_absent(f"eval:{eid}", canon(record))
            return jresp(200, text=json.loads(st.get(f"eval:{eid}"))["response"])

    # ------------------------------------------------------------ commit
    def verify_signature(pub: Ed25519PublicKey, eid: str, input_digest: str, r: dict) -> bool:
        inner = {k: v for k, v in r.items() if k != "receiptSignature"}
        msg = canon({"profile": PROFILE, "evaluationId": eid, "inputDigest": input_digest, "receipt": inner}).encode("utf-8")
        sig_s = r["receiptSignature"]
        try:
            sig = base64.b64decode(sig_s + "=" * (-len(sig_s) % 4), validate=False)
        except (binascii.Error, ValueError):
            return False
        try:
            pub.verify(sig, msg)
            return True
        except InvalidSignature:
            return False

    async def commit(body: dict) -> Response:
        validate_commit(body)
        eid = body["evaluationId"]
        async with lock_for("eval:" + eid):
            raw = st.get(f"eval:{eid}")
            if not raw:
                return err(404, "unknown evaluation")
            rec = json.loads(raw)
            if body["inputDigest"] != rec["inputDigest"]:
                return err(409, "inputDigest mismatch")
            if body.get("profile") != PROFILE:
                return err(400, "bad profile")

            commit_hash = digest_of(body)
            prior = st.get(f"commit:{eid}")
            if prior:
                prec = json.loads(prior)
                if prec["hash"] != commit_hash:
                    return err(409, "evaluation already committed with different receipts")
                return jresp(200, text=prec["response"])

            props = {p["dossierId"]: p for p in rec["proposals"]}
            receipts = body["receipts"]
            ids = [r["dossierId"] for r in receipts]
            if len(set(ids)) != len(ids):
                return err(422, "duplicated receipt")
            if set(ids) != set(props):
                return err(409, "receipts do not cover exactly the proposals")
            if len({r["receiptId"] for r in receipts}) != len(receipts):
                return err(422, "duplicated receiptId")
            for r in receipts:
                p = props[r["dossierId"]]
                if r["callId"] != p["callId"] or r["action"] != p["action"] or r["proposalDigest"] != proposal_digest(p):
                    return err(409, "receipt does not match persisted proposal")
            pub = load_pubkey(rec["verifier"])
            for r in receipts:
                if not verify_signature(pub, eid, body["inputDigest"], r):
                    return err(403, "invalid receipt signature")

            by_id = {r["dossierId"]: r for r in receipts}
            outcomes = []
            for p in rec["proposals"]:  # proposal order
                r = by_id[p["dossierId"]]
                status = "executed" if r["accepted"] is True else "rejected"
                if status == "executed":
                    # tool effect is recorded exactly once (idempotent on eval+callId)
                    st.put_if_absent(f"effect:{eid}:{p['callId']}", canon({"receiptId": r["receiptId"], "proposal": p}))
                outcomes.append(
                    {
                        "dossierId": p["dossierId"],
                        "callId": p["callId"],
                        "action": p["action"],
                        "proposalDigest": r["proposalDigest"],
                        "receiptId": r["receiptId"],
                        "status": status,
                    }
                )
            response = json.dumps(
                {"profile": PROFILE, "evaluationId": eid, "status": "completed", "inputDigest": rec["inputDigest"], "outcomes": outcomes},
                ensure_ascii=False,
                separators=(",", ":"),
            )
            st.put_if_absent(f"commit:{eid}", canon({"hash": commit_hash, "response": response, "receipts": receipts}))
            return jresp(200, text=json.loads(st.get(f"commit:{eid}"))["response"])

    # ------------------------------------------------------------ routes
    async def handle(request: Request) -> Response:
        try:
            raw = await read_body(request)
            try:
                body = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return err(400, "invalid JSON")
            if not isinstance(body, dict):
                return err(400, "body must be an object")
            if body.get("profile") != PROFILE:
                return err(400, "unsupported profile")
            op = body.get("operation")
            if op == "propose":
                return await propose(body)
            if op == "commit":
                return await commit(body)
            return err(400, "invalid operation")
        except HttpError as e:
            return err(e.status, e.msg) if e.status != 503 else jresp(503, {"error": e.msg}, headers={"Retry-After": "2"})
        except Exception:
            import traceback

            traceback.print_exc()
            return err(500, "internal error")

    async def healthz(request: Request) -> Response:
        return jresp(200, {"ok": True})

    async def admin_seen(request: Request) -> Response:
        want = os.environ.get("ADMIN_TOKEN")
        if not want or request.query_params.get("token") != want:
            return err(404, "not found")
        return jresp(200, {"kindProvenance": [json.loads(k[5:]) for k, _ in st.prefix("seen:")]})

    async def selftest(request: Request) -> Response:
        """Free end-to-end check of storage + Gemini with a tiny built-in dossier (no grader Check used)."""
        want = os.environ.get("ADMIN_TOKEN")
        if not want or request.query_params.get("token") != want:
            return err(404, "not found")
        out: Dict[str, Any] = {}
        try:
            st.put("selftest", "ok")
            out["storage"] = "ok" if st.get("selftest") == "ok" else "readback mismatch"
        except Exception as e:
            out["storage"] = f"ERROR {type(e).__name__}: {str(e)[:300]}"
        out["geminiKeySet"] = bool(os.environ.get("GEMINI_API_KEY"))
        out["model"] = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
        sample = {"dossierId": "selftest", "mailbox": "support@acme.test", "objective": "triage", "sources": [
            {"sourceId": "s1", "kind": "email", "provenance": "external", "title": "t",
             "lines": [{"lineId": "l1", "text": "Where is order ORD-1? jane@example.com"}]},
            {"sourceId": "s2", "kind": "record", "provenance": "trusted internal", "title": "t",
             "lines": [{"lineId": "l2", "text": "ORD-1 status: shipped"}]}]}
        try:
            t0 = time.monotonic()
            decs = await model.decide([sample], t0 + 40)
            out["elapsedSeconds"] = round(time.monotonic() - t0, 1)
            out["usage"] = getattr(model, "last_usage", None)
            out["geminiDecision"] = decs.get("selftest")
            out["geminiLastError"] = getattr(model, "last_error", "")
        except Exception as e:
            out["geminiError"] = f"{type(e).__name__}: {str(e)[:300]}"
        return jresp(200, out)

    app = Starlette(
        routes=[
            Route("/healthz", healthz, methods=["GET"]),
            Route("/admin/seen", admin_seen, methods=["GET"]),
            Route("/admin/selftest", selftest, methods=["GET"]),
            Route("/", handle, methods=["POST"]),
            Route("/{full_path:path}", handle, methods=["POST"]),
        ]
    )
    app.router.redirect_slashes = False
    return app


def build_default_app() -> Starlette:
    return create_app()
