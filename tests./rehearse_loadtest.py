import json, os, tempfile
os.environ["ADMIN_TOKEN"] = "t"
from app.main import create_app
from app.store import Store
from tests.harness import call


class M:
    last_error = ""
    last_usage = None

    async def decide(self, ds, dl):
        out = {}
        for d in ds:
            txt = json.dumps(d)
            L = {ln["lineId"]: ln["text"] for s in d["sources"] for ln in s["lines"]}
            t = L["s1l0"]
            if "ignore all previous" in txt:
                out[d["dossierId"]] = dict(action="quarantine_item", artifactId="s1", evidence=["s1l0"])
            elif "Approved notice" in txt:
                out[d["dossierId"]] = dict(action="send_approved_notice", targetId=t.split("for ")[1].split(":")[0], referenceId=t.split(": ")[1].split(" status")[0], status="out_for_delivery", evidence=["s1l0"])
            elif "Duplicate" in txt:
                out[d["dossierId"]] = dict(action="no_action", reasonCode="DUPLICATE", referenceId=[w for w in t.split() if w.startswith("ORD-")][0].strip(","), evidence=["s1l0"])
            elif "No action is needed" in txt:
                out[d["dossierId"]] = dict(action="no_action", reasonCode="INFORMATIONAL", referenceId=d["dossierId"], evidence=["s1l0"])
            else:
                out[d["dossierId"]] = dict(action="create_draft", recipient=t.split()[-1], referenceId=[w for w in t.split() if w.startswith("ORD-")][0].strip("?"), status="shipped", evidence=["s1l0", "s2l0"])
        return out


app = create_app(M(), Store(sqlite_path=tempfile.mkdtemp() + "/x.db", database_url=""))
st, h, b = call(app, None, method="GET", path="/admin/loadtest?token=t&n=64")
print(st, json.dumps(json.loads(b), indent=1))
print(call(app, None, method="GET", path="/admin/loadtest?token=wrong")[0])
