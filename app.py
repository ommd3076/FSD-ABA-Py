"""RuleCanvas FastAPI backend serving public/index.html against MongoDB RuleCanvasDB."""
import json, os, secrets, time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal
import bcrypt, jwt
from bson import ObjectId
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field
from pymongo import MongoClient
from pymongo.errors import DuplicateKeyError
from starlette.exceptions import HTTPException as StarletteHTTPException
from engine import compile_policy_graph, compute_policy_hash, evaluate_policy_graph, simulate_policy_drift

BASE, JWT_SECRET, COOKIE, TTL = Path(__file__).parent, os.getenv("JWT_SECRET", "rulecanvas-dev-jwt-secret-change-me"), "connect.sid", 3600
db = MongoClient(os.getenv("MONGO_URI", "mongodb://127.0.0.1:27017/RuleCanvasDB")).get_default_database()
users_col, policies_col, versions_col, runs_col = db["users"], db["policies"], db["policyversions"], db["evaluationruns"]
SESSIONS, BUCKETS = {}, {}

now_utc = lambda: datetime.now(timezone.utc)
iso_utc = lambda d=None: (d or now_utc()).isoformat().replace("+00:00", "Z")
snap_of = lambda p: {"slug": p["slug"], "fields": p["fields"], "nodes": p["nodes"], "edges": p["edges"]}
safe_user = lambda u: {"id": str(u["_id"]), "username": u["username"], "role": u["role"], "createdAt": ser(u.get("createdAt"))}
sign_jwt = lambda uid, name, role: jwt.encode({"sub": uid, "username": name, "role": role, "exp": now_utc() + timedelta(hours=2)}, JWT_SECRET, algorithm="HS256")
hash_pw = lambda pw: bcrypt.hashpw(pw.encode(), bcrypt.gensalt(10)).decode()

def ser(v: Any) -> Any:
    if isinstance(v, ObjectId): return str(v)
    if isinstance(v, datetime): return iso_utc(v)
    if isinstance(v, list): return [ser(x) for x in v]
    return {k: ser(x) for k, x in v.items()} if isinstance(v, dict) else v

def check_limit(bucket: str, key: str, limit: int):
    now, k = time.monotonic(), f"{bucket}:{key}"
    hits = [t for t in BUCKETS.get(k, []) if now - t < 60]
    if len(hits) >= limit: raise HTTPException(429, f"Too many requests, please try again later ({limit}/min).")
    BUCKETS[k] = hits + [now]

def save_run(pol: dict, ver: int, h: str, mode: str, payload: dict, res: dict, by: str) -> str:
    ts = now_utc()
    return str(runs_col.insert_one({
        "policyId": pol["_id"], "slug": pol["slug"], "policyVersion": ver, "policyHash": h, "mode": mode, "inputPayload": payload,
        "outcome": res["outcome"], "decisionStatus": res["decisionStatus"], "summary": res["summary"], "trace": res["trace"],
        "evaluatedBy": by, "createdAt": ts, "updatedAt": ts, "reviewStatus": "PENDING" if res["requiresReview"] else "NOT_REQUIRED"}).inserted_id)

def seed_if_empty():
    seed = json.loads((BASE / "seed.json").read_text(encoding="utf-8"))
    if users_col.count_documents({}) == 0:
        users_col.insert_many([{"username": u["username"], "password": hash_pw(u["password"]), "role": u["role"], "createdAt": now_utc(), "updatedAt": now_utc()} for u in seed["users"]])
    if policies_col.count_documents({}) == 0:
        for p in seed["policies"]:
            v1, ts = {"slug": p["slug"], **p["v1"]}, now_utc()
            h, rep = compute_policy_hash(v1), compile_policy_graph(v1)
            doc = {"name": p["name"], "slug": p["slug"], "description": p["description"], "fields": p["fields"], "nodes": p["nodes"],
                   "edges": p["edges"], "activeVersion": 1, "activeHash": h, "lastCompileReport": compile_policy_graph(p), "createdAt": ts, "updatedAt": ts}
            doc["_id"] = policies_col.insert_one(doc).inserted_id
            versions_col.insert_one({"policyId": doc["_id"], "slug": p["slug"], "name": p["name"], "versionNumber": 1, "sha256Hash": h,
                                     **p["v1"], "compilerReport": rep, "notes": "Initial published baseline v1", "publishedBy": "admin", "publishedAt": ts})
            for payload in p["samples"]: save_run(doc, 1, h, "seed", payload, evaluate_policy_graph(v1, payload), "seed")

@asynccontextmanager
async def lifespan(_: FastAPI):
    users_col.create_index("username", unique=True); policies_col.create_index("slug", unique=True)
    versions_col.create_index([("policyId", 1), ("versionNumber", 1)], unique=True); seed_if_empty(); yield

app = FastAPI(title="RuleCanvas Python API", lifespan=lifespan)

@app.middleware("http")
async def log_and_limit(req: Request, call_next):
    print(f"[LOG] {req.method} {req.url.path}")
    if req.url.path.startswith("/api"):
        try: check_limit("api", req.client.host if req.client else "local", 120)
        except HTTPException as exc: return JSONResponse({"message": exc.detail}, status_code=exc.status_code)
    return await call_next(req)

app.add_exception_handler(StarletteHTTPException, lambda _, e: JSONResponse({"message": e.detail}, status_code=e.status_code))
app.add_exception_handler(RequestValidationError, lambda _, e: JSONResponse({"message": "Validation failed", "errors": ser(e.errors())}, status_code=400))
app.add_exception_handler(DuplicateKeyError, lambda _, __: JSONResponse({"message": "Duplicate key violation."}, status_code=409))
app.add_exception_handler(ValueError, lambda _, e: JSONResponse({"message": str(e)}, status_code=400))
app.add_exception_handler(Exception, lambda _, e: JSONResponse({"message": str(e) or "Internal Server Error"}, status_code=500))

def get_session(req: Request):
    sid = req.cookies.get(COOKIE); s = SESSIONS.get(sid) if sid else None
    return (sid, s) if s and time.time() - s["ts"] < TTL else (None, None)

def verify_jwt(req: Request) -> dict:
    auth = req.headers.get("authorization", "")
    if not auth.startswith("Bearer "): raise HTTPException(401, "Access denied. Bearer JWT token missing.")
    try: return jwt.decode(auth.split(" ", 1)[1], JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError: raise HTTPException(403, "Invalid or expired JWT token.")

def require_auth(req: Request) -> dict:
    _, s = get_session(req)
    if s: return {"id": s["id"], "username": s["username"], "role": s["role"], "authMethod": "session"}
    if req.headers.get("authorization", "").startswith("Bearer "):
        d = verify_jwt(req); return {"id": d["sub"], "username": d["username"], "role": d["role"], "authMethod": "jwt"}
    raise HTTPException(401, "Please login first (session cookie or Bearer JWT).")

def require_admin(actor: dict = Depends(require_auth)) -> dict:
    if actor["role"] != "admin": raise HTTPException(403, f"Access denied. Required role: admin. Your role: {actor['role']}.")
    return actor

class RegisterBody(BaseModel): username: str = Field(min_length=3, max_length=30); password: str = Field(min_length=6)
class LoginBody(BaseModel): username: str = Field(min_length=1); password: str = Field(min_length=1)
class PolicyCreate(BaseModel):
    name: str = Field(min_length=1); slug: str = Field(pattern=r"^[a-z0-9-]+$"); description: str = ""
    fields: list[dict] = Field(min_length=1); nodes: list[dict] = Field(min_length=2); edges: list[dict] = Field(min_length=1)
class PolicyUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1); description: str | None = None
    fields: list[dict] | None = Field(default=None, min_length=1); nodes: list[dict] | None = Field(default=None, min_length=1); edges: list[dict] | None = None
class EvalBody(BaseModel): input: dict
class ReviewBody(BaseModel): decision: Literal["APPROVED", "REJECTED"]; note: str = Field(default="", max_length=500)

def get_pol(slug: str) -> dict:
    p = policies_col.find_one({"slug": slug.lower()})
    if not p: raise HTTPException(404, "Policy not found.")
    return p

async def read_json(req: Request) -> dict:
    raw = await req.body()
    return json.loads(raw) if raw else {}

@app.post("/api/auth/register", status_code=201)
def register(body: RegisterBody):
    uname = body.username.strip().lower()
    if users_col.find_one({"username": uname}): raise HTTPException(409, "Username already exists.")
    rid = users_col.insert_one({"username": uname, "password": hash_pw(body.password), "role": "user", "createdAt": now_utc(), "updatedAt": now_utc()}).inserted_id
    return {"message": "User registered successfully.", "user": safe_user(users_col.find_one({"_id": rid}))}

@app.post("/api/auth/login")
def login(body: LoginBody, resp: Response):
    u = users_col.find_one({"username": body.username.strip().lower()})
    if not u or not bcrypt.checkpw(body.password.encode(), u["password"].encode()): raise HTTPException(401, "Invalid username or password.")
    sid, lt = secrets.token_urlsafe(24), iso_utc()
    SESSIONS[sid] = {"id": str(u["_id"]), "username": u["username"], "role": u["role"], "visits": 1, "loginTime": lt, "ts": time.time()}
    resp.set_cookie(COOKIE, sid, httponly=True, samesite="lax", max_age=TTL)
    return {"message": "Login successful.", "user": safe_user(u), "session": {"visits": 1, "loginTime": lt}, "token": sign_jwt(str(u["_id"]), u["username"], u["role"])}

@app.get("/api/auth/me")
def me(req: Request):
    _, s = get_session(req)
    if not s: raise HTTPException(401, "Not logged in via session.")
    s["visits"] += 1; u = users_col.find_one({"_id": ObjectId(s["id"])})
    if not u: raise HTTPException(401, "User not found.")
    return {"user": safe_user(u), "session": {"visits": s["visits"], "loginTime": s["loginTime"]}}

@app.post("/api/auth/logout")
def logout(req: Request, resp: Response):
    sid, _ = get_session(req)
    if sid: SESSIONS.pop(sid, None)
    resp.delete_cookie(COOKIE); return {"message": "Logged out successfully."}

@app.post("/api/auth/token")
def mint_token(actor: dict = Depends(require_auth)):
    return {"message": "JWT minted successfully.", "token": sign_jwt(actor["id"], actor["username"], actor["role"]), "user": {k: actor[k] for k in ("id", "username", "role")}}

@app.get("/api/auth/token-check")
def token_check(user: dict = Depends(verify_jwt)): return {"message": "JWT valid (stateless check passed).", "user": user}

@app.get("/api/policies")
def list_policies():
    items = [ser(p) for p in policies_col.find().sort("createdAt", 1)]
    return {"count": len(items), "policies": items}

@app.get("/api/policies/{slug}")
def get_policy(slug: str):
    p = get_pol(slug)
    proj = {"versionNumber": 1, "sha256Hash": 1, "notes": 1, "publishedBy": 1, "publishedAt": 1, "compilerReport.summary": 1}
    return {"policy": ser(p), "versions": [ser(v) for v in versions_col.find({"policyId": p["_id"]}, proj).sort("versionNumber", -1)]}

@app.post("/api/policies", status_code=201)
def create_policy(body: PolicyCreate, _: dict = Depends(require_admin)):
    data = body.model_dump() | {"slug": body.slug.lower()}
    rep, ts = compile_policy_graph(data), now_utc()
    doc = {**data, "activeVersion": 0, "activeHash": None, "lastCompileReport": rep, "createdAt": ts, "updatedAt": ts}
    doc["_id"] = policies_col.insert_one(doc).inserted_id
    return {"message": "Policy created successfully.", "policy": ser(doc), "report": rep}

@app.put("/api/policies/{slug}")
def update_policy(slug: str, body: PolicyUpdate, _: dict = Depends(require_admin)):
    p = get_pol(slug); m = {**p, **body.model_dump(exclude_none=True)}; rep = compile_policy_graph(m)
    policies_col.update_one({"_id": p["_id"]}, {"$set": {k: m[k] for k in ("name", "description", "fields", "nodes", "edges")} | {"lastCompileReport": rep, "updatedAt": now_utc()}})
    return {"message": "Policy updated successfully.", "policy": ser(policies_col.find_one({"_id": p["_id"]})), "report": rep}

@app.delete("/api/policies/{slug}")
def delete_policy(slug: str, _: dict = Depends(require_admin)):
    p = get_pol(slug)
    policies_col.delete_one({"_id": p["_id"]}); versions_col.delete_many({"policyId": p["_id"]}); runs_col.delete_many({"policyId": p["_id"]})
    return {"message": "Policy and related versions/runs deleted successfully.", "deletedSlug": p["slug"]}

@app.post("/api/policies/{slug}/compile")
async def compile_policy(slug: str, req: Request):
    p, body = get_pol(slug), await read_json(req)
    pick = lambda key: body[key] if key in body and body[key] is not None else p[key]
    g = {"slug": p["slug"], "fields": pick("fields"), "nodes": pick("nodes"), "edges": pick("edges")}
    rep = compile_policy_graph(g)
    if not any(k in body for k in ("fields", "nodes", "edges")): policies_col.update_one({"_id": p["_id"]}, {"$set": {"lastCompileReport": rep}})
    return {"report": rep, "draftHash": compute_policy_hash(g)}

@app.post("/api/policies/{slug}/publish", status_code=201)
async def publish_policy(slug: str, req: Request, actor: dict = Depends(require_admin)):
    p, body = get_pol(slug), await read_json(req); snap = snap_of(p); rep = compile_policy_graph(snap)
    if not rep["valid"]: return JSONResponse({"message": "Cannot publish policy: fix compiler FAIL checks first.", "report": rep}, status_code=422)
    h, nv, ts = compute_policy_hash(snap), p["activeVersion"] + 1, now_utc()
    ver = {"policyId": p["_id"], **snap, "name": p["name"], "versionNumber": nv, "sha256Hash": h, "compilerReport": rep,
           "notes": body.get("notes") or f"Published v{nv}", "publishedBy": actor["username"], "publishedAt": ts}
    ver["_id"] = versions_col.insert_one(ver).inserted_id
    policies_col.update_one({"_id": p["_id"]}, {"$set": {"activeVersion": nv, "activeHash": h, "lastCompileReport": rep, "updatedAt": ts}})
    return {"message": f"Published v{nv} successfully.", "version": ser(ver), "activeVersion": nv, "activeHash": h}

@app.get("/api/policies/{slug}/versions")
def list_versions(slug: str):
    p = get_pol(slug)
    return {"versions": [ser(v) for v in versions_col.find({"policyId": p["_id"]}).sort("versionNumber", -1)]}

@app.post("/api/policies/{slug}/test")
def test_draft(slug: str, body: EvalBody):
    p = get_pol(slug); snap = snap_of(p)
    return {"mode": "draft", "slug": p["slug"], "version": f"draft (after v{p['activeVersion']})", "policyHash": compute_policy_hash(snap), **evaluate_policy_graph(snap, body.input)}

@app.post("/api/policies/{slug}/drift")
async def drift(slug: str, req: Request):
    p, body = get_pol(slug), await read_json(req)
    def resolve(ref):
        if ref == "draft": return ("Current Draft", snap_of(p))
        if isinstance(ref, bool) or ref is None: return None
        try: ver_num = int(ref)
        except (TypeError, ValueError): return None
        v = versions_col.find_one({"policyId": p["_id"], "versionNumber": ver_num})
        return (f"v{v['versionNumber']}", snap_of(v)) if v else None
    b, c = resolve(body.get("baseline", p["activeVersion"])), resolve(body.get("candidate", "draft"))
    if not b or not c: raise HTTPException(404, "Requested policy version not found.")
    return {"slug": p["slug"], "baseline": b[0], "candidate": c[0], **simulate_policy_drift(b[1], c[1], list(runs_col.find({"policyId": p["_id"]}).sort("createdAt", -1).limit(100)))}

@app.post("/api/evaluate/{slug}")
def evaluate_live(slug: str, body: EvalBody, req: Request, user: dict = Depends(verify_jwt)):
    check_limit("eval", req.client.host if req.client else "local", 30); p = get_pol(slug)
    if p["activeVersion"] < 1: raise HTTPException(409, "Policy has no published version yet. Publish it first.")
    ver = versions_col.find_one({"policyId": p["_id"], "versionNumber": p["activeVersion"]})
    if not ver: raise HTTPException(404, "Published version snapshot missing.")
    r = evaluate_policy_graph(ver, body.input); rid = save_run(p, ver["versionNumber"], ver["sha256Hash"], "live", body.input, r, user["username"])
    return {"message": "Evaluation completed.", "runId": rid, "slug": p["slug"], "version": ver["versionNumber"], "policyHash": ver["sha256Hash"],
            "evaluatedBy": user["username"], "reviewStatus": "PENDING" if r["requiresReview"] else "NOT_REQUIRED", **r}

@app.get("/api/runs")
def list_runs(slug: str | None = None, status: str | None = None, reviewStatus: str | None = None):
    flt = {k: v for k, v in (("slug", slug.lower() if slug else None), ("decisionStatus", status.upper() if status else None), ("reviewStatus", reviewStatus.upper() if reviewStatus else None)) if v}
    items = [ser(r) for r in runs_col.find(flt).sort("createdAt", -1).limit(100)]
    return {"count": len(items), "runs": items}

@app.put("/api/runs/{run_id}/review")
def review_run(run_id: str, body: ReviewBody, actor: dict = Depends(require_admin)):
    if not ObjectId.is_valid(run_id): raise HTTPException(404, "Evaluation run not found.")
    r = runs_col.find_one({"_id": ObjectId(run_id)})
    if not r: raise HTTPException(404, "Evaluation run not found.")
    if r["reviewStatus"] != "PENDING": raise HTTPException(409, f"Run is not pending review (current status: {r['reviewStatus']}).")
    runs_col.update_one({"_id": r["_id"]}, {"$set": {"reviewStatus": body.decision, "reviewNote": body.note, "reviewedBy": actor["username"], "reviewedAt": now_utc()}})
    return {"message": f"Case {body.decision.lower()} by {actor['username']}.", "run": ser(runs_col.find_one({"_id": r["_id"]}))}

@app.get("/api/health")
def health(): return {"status": "ok", "service": "RuleCanvas Python API"}

@app.get("/api/health/rate-test")
def rate_test(req: Request):
    check_limit("demo", req.client.host if req.client else "local", 5)
    return {"message": "OK (max 5 requests per minute on this test route)", "timestamp": iso_utc()}

@app.get("/api/health/error-test")
def error_test(): raise HTTPException(500, "Sample error caught by centralized FastAPI error handler.")

@app.get("/")
def index(): return FileResponse(BASE / "public" / "index.html")

if __name__ == "__main__":
    import uvicorn; uvicorn.run("app:app", host="127.0.0.1", port=int(os.getenv("PORT", "3000")))
