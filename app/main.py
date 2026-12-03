"""NetPilot Ops Center — FastAPI application.

Wires together the routing engine, live probing, flows, PCAP analysis,
config generation, alerting, change validation and the NetPilot MCP
client behind one JWT-protected API, and serves the SPA frontend.
"""
import asyncio
import json
import os
import tempfile
from datetime import datetime, timedelta
from typing import Optional

from fastapi import (Depends, FastAPI, File, HTTPException, Query, Request,
                     UploadFile, WebSocket, WebSocketDisconnect)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.security import OAuth2PasswordRequestForm
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app import alerts as alert_engine
from app import changes as change_engine
from app import configs as config_engine
from app import flows as flow_engine
from app import mcp_server as mcp_mod
from app import monitor as monitor_mod
from app import netpilot as netpilot_mod
from app import pcap as pcap_mod
from app import probing as probing_mod
from app import routing as routing_engine
from app import topology as topo
from app.auth import (DEMO_EMAIL, create_access_token, decode_token,
                      get_current_user, seed_demo_user, verify_password)
from app.database import SessionLocal, get_db, init_db
from app.models import Alert, ChangeReport, Incident, Lab, Sample, Target, User

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONTEND_DIR = os.path.join(BASE_DIR, "frontend")

app = FastAPI(title="NetPilot Ops Center", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_methods=["*"], allow_headers=["*"],
)

# ------------------------------------------------------------ serializers
def target_out(t: Target) -> dict:
    return {"id": t.id, "name": t.name, "host": t.host, "kind": t.kind,
            "port": t.port, "interval_s": t.interval_s, "enabled": t.enabled}


def sample_out(s: Sample) -> dict:
    return {"id": s.id, "target_id": s.target_id,
            "ts": s.ts.isoformat() if s.ts else None,
            "ok": s.ok, "rtt_ms": s.rtt_ms, "loss_pct": s.loss_pct,
            "detail": json.loads(s.detail) if s.detail else None}


def alert_out(a: Alert) -> dict:
    return {"id": a.id, "rule": a.rule, "severity": a.severity,
            "message": a.message, "source": a.source, "status": a.status,
            "created_at": a.created_at.isoformat() if a.created_at else None,
            "resolved_at": a.resolved_at.isoformat() if a.resolved_at else None}


def lab_out(l: Lab) -> dict:
    return {"id": l.id, "name": l.name, "vendor": l.vendor,
            "status": l.status, "ssh_endpoint": l.ssh_endpoint,
            "netpilot_ref": l.netpilot_ref,
            "created_at": l.created_at.isoformat() if l.created_at else None}


# ------------------------------------------------------------ request bodies
class LoginBody(BaseModel):
    username: str
    password: str


class TargetIn(BaseModel):
    name: str
    host: str
    kind: str = "ping"
    port: Optional[int] = None


class ProbeRunIn(BaseModel):
    target_id: Optional[int] = None
    host: Optional[str] = None
    kind: str = "ping"
    port: Optional[int] = None


class LinkToggleIn(BaseModel):
    up: bool


class LookupIn(BaseModel):
    router: str
    dest: str


class TraceIn(BaseModel):
    src: str
    dst: str


class ChangeRunIn(BaseModel):
    type: str
    params: dict = {}


class ToolCallIn(BaseModel):
    tool: str
    arguments: dict = {}


class LabIn(BaseModel):
    name: str
    vendor: Optional[str] = None
    status: str = "unknown"
    ssh_endpoint: Optional[str] = None
    netpilot_ref: Optional[str] = None


# ------------------------------------------------------------ websocket hub
class ConnectionManager:
    def __init__(self):
        self.active: set[WebSocket] = set()

    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active.add(ws)

    def disconnect(self, ws: WebSocket):
        self.active.discard(ws)

    async def broadcast(self, payload: dict):
        dead = []
        for ws in list(self.active):
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.active.discard(ws)


manager = ConnectionManager()
_stop_event: Optional[asyncio.Event] = None


@app.on_event("startup")
async def startup():
    global _stop_event
    init_db()
    db = SessionLocal()
    try:
        seed_demo_user(db)
        probing_mod.seed_targets(db)
    finally:
        db.close()
    # The sample capture is a binary file that cannot be pushed through the
    # GitHub contents API, so regenerate it on first boot if it is missing.
    sample_path = os.path.join(BASE_DIR, "data", "sample.pcap")
    if not os.path.exists(sample_path):
        try:
            os.makedirs(os.path.dirname(sample_path), exist_ok=True)
            pcap_mod.generate_sample_pcap(sample_path)
        except Exception:
            pass
    _stop_event = asyncio.Event()
    asyncio.create_task(monitor_mod.monitor_loop(
        SessionLocal, manager.broadcast, interval_s=30, stop_event=_stop_event))


@app.on_event("shutdown")
async def shutdown():
    if _stop_event is not None:
        _stop_event.set()


# ------------------------------------------------------------ health + auth
@app.get("/api/health")
def health():
    return {"status": "ok", "service": "netpilot-ops"}


@app.post("/api/auth/login")
def login(form: OAuth2PasswordRequestForm = Depends()):
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.email == form.username).first()
        if user is None or not verify_password(form.password, user.password_hash):
            raise HTTPException(status_code=401, detail="Invalid credentials")
        token = create_access_token({"sub": user.email})
        return {"access_token": token, "token_type": "bearer"}
    finally:
        db.close()


@app.get("/api/auth/me")
def me(user: User = Depends(get_current_user)):
    return {"email": user.email}


# ------------------------------------------------------------ websocket
@app.websocket("/ws/live")
async def ws_live(ws: WebSocket, token: str = Query("")):
    payload = decode_token(token) if token else None
    if not payload or not payload.get("sub"):
        await ws.close(code=1008)
        return
    await manager.connect(ws)
    try:
        while True:
            await ws.receive_text()  # keep-alive; client messages ignored
    except WebSocketDisconnect:
        manager.disconnect(ws)


# ------------------------------------------------------------ topology
@app.get("/api/topology")
def get_topology(user: User = Depends(get_current_user)):
    return topo.topology_snapshot()


@app.post("/api/topology/links/{link_id}/toggle")
def toggle_link(link_id: str, body: LinkToggleIn,
                user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    link = topo.set_link_state(link_id, body.up)
    if link is None:
        raise HTTPException(status_code=404, detail=f"Unknown link {link_id}")
    alert_engine.check_link_state(db, link_id, body.up)
    return {"id": link_id, "up": topo.link_is_up(link_id)}


# ------------------------------------------------------------ routing
@app.get("/api/routing/ospf")
def ospf(user: User = Depends(get_current_user)):
    return routing_engine.compute_ospf_lsdb()


@app.get("/api/routing/bgp")
def bgp(user: User = Depends(get_current_user)):
    return {"routers": [
        {"router": r["id"], **routing_engine.compute_bgp_table(r["id"])}
        for r in topo.routers()
    ]}


@app.get("/api/routing/rib/{router_id}")
def rib(router_id: str, user: User = Depends(get_current_user)):
    if topo.get_node(router_id) is None:
        raise HTTPException(status_code=404, detail=f"Unknown router {router_id}")
    return {"router": router_id, "routes": routing_engine.compute_rib(router_id)}


@app.post("/api/routing/lookup")
def lookup(body: LookupIn, user: User = Depends(get_current_user)):
    if topo.get_node(body.router) is None:
        raise HTTPException(status_code=404, detail=f"Unknown router {body.router}")
    try:
        return routing_engine.lookup(body.router, body.dest)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


@app.post("/api/routing/trace")
def trace(body: TraceIn, user: User = Depends(get_current_user)):
    if topo.get_node(body.src) is None or topo.get_node(body.dst) is None:
        raise HTTPException(status_code=404, detail="Unknown source or destination node")
    return routing_engine.trace_path(body.src, body.dst)


@app.get("/api/routing/cli/{router_id}")
def cli(router_id: str, cmd: str = Query("show ip route"),
        user: User = Depends(get_current_user)):
    if topo.get_node(router_id) is None:
        raise HTTPException(status_code=404, detail=f"Unknown router {router_id}")
    if cmd == "show ip route":
        output = routing_engine.cli_show_ip_route(router_id)
    elif cmd == "show ip ospf neighbor":
        output = routing_engine.cli_show_ip_ospf_neighbor(router_id)
    elif cmd == "show ip bgp summary":
        output = routing_engine.cli_show_ip_bgp_summary(router_id)
    else:
        raise HTTPException(status_code=400, detail=f"Unknown command {cmd!r}")
    return {"router": router_id, "cmd": cmd, "output": output}


# ------------------------------------------------------------ probing
@app.get("/api/probes/targets")
def list_targets(user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    return {"targets": [target_out(t) for t in db.query(Target).all()]}


@app.post("/api/probes/targets")
def create_target(body: TargetIn, user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)):
    if body.kind not in ("ping", "tcp", "dns", "http", "traceroute"):
        raise HTTPException(status_code=400, detail=f"Unknown kind {body.kind!r}")
    t = Target(name=body.name, host=body.host, kind=body.kind, port=body.port)
    db.add(t)
    db.commit()
    db.refresh(t)
    return target_out(t)


@app.delete("/api/probes/targets/{target_id}")
def delete_target(target_id: int, user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)):
    t = db.query(Target).filter(Target.id == target_id).first()
    if t is None:
        raise HTTPException(status_code=404, detail="Target not found")
    db.query(Sample).filter(Sample.target_id == target_id).delete()
    db.delete(t)
    db.commit()
    return {"deleted": target_id}


@app.post("/api/probes/run")
async def run_probe(body: ProbeRunIn, user: User = Depends(get_current_user),
                    db: Session = Depends(get_db)):
    target = None
    if body.target_id is not None:
        target = db.query(Target).filter(Target.id == body.target_id).first()
        if target is None:
            raise HTTPException(status_code=404, detail="Target not found")
    if target is not None:
        result = await asyncio.to_thread(probing_mod.probe_target, target)
        sample = Sample(target_id=target.id, ok=result["ok"],
                        rtt_ms=result.get("rtt_ms"), loss_pct=result.get("loss_pct"),
                        detail=json.dumps(result.get("detail") or {}))
        db.add(sample)
        db.commit()
        alert_engine.evaluate_sample(db, target, result)
        await manager.broadcast({"type": "sample", "target_id": target.id,
                                 "ok": result["ok"], "rtt_ms": result.get("rtt_ms")})
        return result
    # Ad-hoc probe, not stored.
    fake = Target(name=body.host or "adhoc", host=body.host or "",
                  kind=body.kind, port=body.port)
    if not fake.host:
        raise HTTPException(status_code=400, detail="host or target_id required")
    return await asyncio.to_thread(probing_mod.probe_target, fake)


@app.get("/api/probes/samples/{target_id}")
def samples(target_id: int, hours: int = Query(24, ge=1, le=720),
            user: User = Depends(get_current_user),
            db: Session = Depends(get_db)):
    since = datetime.utcnow() - timedelta(hours=hours)
    rows = (db.query(Sample)
            .filter(Sample.target_id == target_id, Sample.ts >= since)
            .order_by(Sample.ts.asc()).all())
    return {"target_id": target_id, "samples": [sample_out(s) for s in rows]}


@app.get("/api/probes/uptime")
def uptime(user: User = Depends(get_current_user),
           db: Session = Depends(get_db)):
    since = datetime.utcnow() - timedelta(hours=24)
    out = []
    for t in db.query(Target).all():
        rows = db.query(Sample).filter(
            Sample.target_id == t.id, Sample.ts >= since).all()
        total = len(rows)
        up = sum(1 for r in rows if r.ok)
        last = rows[-1] if rows else None
        out.append({"id": t.id, "name": t.name, "host": t.host,
                    "uptime_pct": round(100.0 * up / total, 2) if total else None,
                    "samples": total,
                    "last_rtt_ms": last.rtt_ms if last else None,
                    "last_ok": last.ok if last else None})
    return {"targets": out}


# ------------------------------------------------------------ flows
@app.get("/api/flows")
def flows(user: User = Depends(get_current_user)):
    return flow_engine.flows_summary()


# ------------------------------------------------------------ pcap
@app.post("/api/pcap/upload")
async def pcap_upload(file: UploadFile = File(...),
                      user: User = Depends(get_current_user)):
    suffix = os.path.splitext(file.filename or "upload.pcap")[1].lower()
    if suffix not in (".pcap", ".pcapng"):
        raise HTTPException(status_code=400, detail="Upload a .pcap or .pcapng file")
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
        content = await file.read()
        tmp.write(content)
        tmp_path = tmp.name
    try:
        return pcap_mod.parse_pcap(tmp_path)
    finally:
        try:
            os.remove(tmp_path)
        except OSError:
            pass


@app.get("/api/pcap/sample")
def pcap_sample(user: User = Depends(get_current_user)):
    path = os.path.join(BASE_DIR, "data", "sample.pcap")
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail="Sample pcap not found")
    return FileResponse(path, media_type="application/vnd.tcpdump.pcap",
                        filename="sample.pcap")


# ------------------------------------------------------------ configs
@app.get("/api/configs/devices")
def config_devices(user: User = Depends(get_current_user)):
    return {"devices": config_engine.list_devices()}


@app.get("/api/configs/{device_id}")
def get_config(device_id: str, vendor: str = Query("cisco"),
               user: User = Depends(get_current_user)):
    try:
        config = config_engine.render_config(device_id, vendor)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    return {"device": device_id, "vendor": vendor, "config": config}


# ------------------------------------------------------------ alerts
@app.get("/api/alerts")
def list_alerts(status: Optional[str] = Query(None),
                user: User = Depends(get_current_user),
                db: Session = Depends(get_db)):
    return {"alerts": [alert_out(a) for a in alert_engine.list_alerts(db, status)]}


@app.get("/api/alerts/rules")
def alert_rules(user: User = Depends(get_current_user)):
    return {"rules": alert_engine.get_rules()}


@app.post("/api/alerts/{alert_id}/ack")
def ack_alert(alert_id: int, user: User = Depends(get_current_user),
              db: Session = Depends(get_db)):
    a = alert_engine.ack_alert(db, alert_id)
    if a is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert_out(a)


@app.post("/api/alerts/{alert_id}/resolve")
def resolve_alert(alert_id: int, user: User = Depends(get_current_user),
                  db: Session = Depends(get_db)):
    a = alert_engine.resolve_alert(db, alert_id)
    if a is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert_out(a)


@app.get("/api/incidents")
def list_incidents(user: User = Depends(get_current_user),
                   db: Session = Depends(get_db)):
    rows = db.query(Incident).order_by(Incident.created_at.desc()).limit(100).all()
    return {"incidents": [
        {"id": i.id, "kind": i.kind, "title": i.title, "detail": i.detail,
         "created_at": i.created_at.isoformat() if i.created_at else None}
        for i in rows]}


# ------------------------------------------------------------ changes
@app.get("/api/changes/templates")
def change_templates(user: User = Depends(get_current_user)):
    return {"templates": change_engine.get_templates()}


@app.post("/api/changes/run")
def run_change(body: ChangeRunIn, user: User = Depends(get_current_user),
               db: Session = Depends(get_db)):
    try:
        result = change_engine.run_change(db, body.type, body.params)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    return result


@app.get("/api/changes")
def list_changes(user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    rows = db.query(ChangeReport).order_by(ChangeReport.created_at.desc()).all()
    return {"reports": [
        {"id": r.id, "change_type": r.change_type, "verdict": r.verdict,
         "params": json.loads(r.params), "report": json.loads(r.report),
         "created_at": r.created_at.isoformat() if r.created_at else None}
        for r in rows]}


# ------------------------------------------------------------ netpilot
# Direction (verified against the real NetPilot account, Plus plan):
# NetPilot exposes no API key and no MCP endpoint of its own, so this
# app cannot call NetPilot. Instead THIS app is the MCP server — NetPilot
# connects to us (chat > Options > Connectors > Add connector) at /mcp.
@app.get("/api/netpilot/status")
async def netpilot_status(request: Request,
                          user: User = Depends(get_current_user)):
    token = mcp_mod.get_mcp_token()
    configured = bool(os.environ.get("NETPILOT_OPS_MCP_TOKEN"))
    self_test = await mcp_mod.self_test()
    base = str(request.base_url).rstrip("/")
    return netpilot_mod.integration_status(
        base + "/mcp", configured, netpilot_mod.mask_token(token), self_test)


@app.post("/api/netpilot/test")
async def netpilot_test(request: Request,
                        user: User = Depends(get_current_user)):
    return await netpilot_status(request, user)


@app.get("/api/netpilot/token")
async def netpilot_token(user: User = Depends(get_current_user)):
    return {"token": mcp_mod.get_mcp_token()}


@app.post("/api/netpilot/tools/call")
async def netpilot_call(body: ToolCallIn, user: User = Depends(get_current_user)):
    # Calls OUR OWN MCP server in-process (the same tools NetPilot sees).
    payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": body.tool, "arguments": body.arguments}}
    resp = await mcp_mod.handle_mcp_request(
        payload, accept="application/json",
        auth_header=f"Bearer {mcp_mod.get_mcp_token()}")
    data = json.loads(resp.body.decode())
    if "error" in data:
        raise HTTPException(status_code=502,
                            detail=data["error"].get("message", "MCP error"))
    return {"result": data.get("result", {})}


@app.post("/api/netpilot/export")
def netpilot_export(user: User = Depends(get_current_user)):
    return netpilot_mod.export_prompt(topo.topology_snapshot())


@app.get("/api/netpilot/labs")
def list_labs(user: User = Depends(get_current_user),
              db: Session = Depends(get_db)):
    return {"labs": [lab_out(l) for l in db.query(Lab).all()]}


@app.post("/api/netpilot/labs")
def create_lab(body: LabIn, user: User = Depends(get_current_user),
               db: Session = Depends(get_db)):
    lab = Lab(name=body.name, vendor=body.vendor, status=body.status,
              ssh_endpoint=body.ssh_endpoint, netpilot_ref=body.netpilot_ref)
    db.add(lab)
    db.commit()
    db.refresh(lab)
    return lab_out(lab)


@app.delete("/api/netpilot/labs/{lab_id}")
def delete_lab(lab_id: int, user: User = Depends(get_current_user),
               db: Session = Depends(get_db)):
    lab = db.query(Lab).filter(Lab.id == lab_id).first()
    if lab is None:
        raise HTTPException(status_code=404, detail="Lab not found")
    db.delete(lab)
    db.commit()
    return {"deleted": lab_id}


# ------------------------------------------------------------ MCP server
# This app IS an MCP server (JSON-RPC 2.0 Streamable HTTP). NetPilot's
# agent connects here with the bearer token from NETPILOT_OPS_MCP_TOKEN.
# No JWT — the MCP bearer token is the auth for this endpoint.
@app.post("/mcp")
async def mcp_endpoint(request: Request):
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse(
            {"jsonrpc": "2.0", "id": None,
             "error": {"code": -32700, "message": "Parse error"}},
            status_code=400)
    return await mcp_mod.handle_mcp_request(
        payload,
        accept=request.headers.get("accept", "application/json"),
        auth_header=request.headers.get("authorization"),
        session_id=request.headers.get("mcp-session-id"))


# ------------------------------------------------------------ frontend
if os.path.isdir(FRONTEND_DIR):
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("app.main:app", host="0.0.0.0", port=port)
