import asyncio, base64, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from app.canon import canon, digest_of, proposal_digest

PROFILE = "ga5-mailroom-action-gate/v2"
LOOP = asyncio.new_event_loop()


def call(app, body, method="POST", path="/", raw=None):
    data = raw if raw is not None else json.dumps(body).encode()
    out = {"status": None, "headers": {}, "body": b""}

    async def run():
        sent = False

        async def receive():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": data, "more_body": False}
            return {"type": "http.disconnect"}

        async def send(msg):
            if msg["type"] == "http.response.start":
                out["status"] = msg["status"]
                out["headers"] = {k.decode().lower(): v.decode() for k, v in msg["headers"]}
            elif msg["type"] == "http.response.body":
                out["body"] += msg.get("body", b"")

        scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": method, "path": path.split("?")[0],
                 "raw_path": path.split("?")[0].encode(), "query_string": (path.split("?", 1)[1].encode() if "?" in path else b""), "root_path": "", "scheme": "https",
                 "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(data)).encode())],
                 "client": ("1.2.3.4", 1), "server": ("x", 443)}
        await app(scope, receive, send)

    LOOP.run_until_complete(run())
    return out["status"], out["headers"], out["body"]


class Signer:
    def __init__(self):
        self.sk = Ed25519PrivateKey.generate()
        raw = self.sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.verifier = {"algorithm": "Ed25519",
                         "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": base64.urlsafe_b64encode(raw).decode().rstrip("=")}}

    def receipt(self, eid, input_digest, prop, accepted=True, rid="rcpt-1", **over):
        inner = {"dossierId": prop["dossierId"], "callId": prop["callId"], "action": prop["action"],
                 "accepted": accepted, "proposalDigest": proposal_digest(prop), "receiptId": rid}
        inner.update(over)
        msg = canon({"profile": PROFILE, "evaluationId": eid, "inputDigest": input_digest, "receipt": inner}).encode()
        return {**inner, "receiptSignature": base64.b64encode(self.sk.sign(msg)).decode()}
