"""FleetWatch API + dashboard. Run: uvicorn fleetwatch.app:app"""

import csv
import html
import io
import json
import os

import httpx
from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from . import core, db

POLICY_PATH = os.environ.get("FLEETWATCH_POLICY", "policies/policy.json")

app = FastAPI(title="FleetWatch")


def load_policy() -> dict:
    with open(POLICY_PATH, encoding="utf-8") as f:
        return json.load(f)


def fetch_tools(url: str) -> list[dict]:
    """Fetch a server's tool schemas.

    ponytail: speaks plain HTTP GET /mcp/tools (JSON {"tools": [...]}) — add a
    real MCP JSON-RPC/SSE client here when connecting to servers that need it.
    """
    r = httpx.get(url.rstrip("/") + "/mcp/tools", timeout=10)
    r.raise_for_status()
    return r.json()["tools"]


# ---------------------------------------------------------------- API: registry

class ServerIn(BaseModel):
    name: str
    url: str
    team: str


class AgentIn(BaseModel):
    name: str
    team: str
    description: str = ""
    tools: list[dict] = []  # [{"server": ..., "name": ...}]


class EventIn(BaseModel):
    agent: str
    server: str
    tool: str
    score: float
    verdict: str = ""


@app.post("/api/servers")
def register_server(s: ServerIn):
    conn = db.connect()
    team_id = db.get_team(conn, s.team)
    cur = conn.execute(
        "INSERT INTO servers (team_id, name, url) VALUES (?, ?, ?)", (team_id, s.name, s.url)
    )
    conn.commit()
    db.audit(conn, "api", "server.registered", s.name, {"url": s.url, "team": s.team})
    return {"id": cur.lastrowid, "status": "pending"}


@app.post("/api/servers/{server_id}/approve")
def approve_server(server_id: int):
    conn = db.connect()
    srv = conn.execute("SELECT * FROM servers WHERE id = ?", (server_id,)).fetchone()
    if not srv:
        raise HTTPException(404, "no such server")
    tools = fetch_tools(srv["url"])  # baseline = schemas as seen at approval time
    ts = db.now()
    conn.execute(
        "INSERT INTO baselines (server_id, captured_at, tools_json) VALUES (?, ?, ?)",
        (server_id, ts, json.dumps(tools)),
    )
    conn.execute(
        "UPDATE servers SET status = 'approved', approved_at = ?, last_verified = ? WHERE id = ?",
        (ts, ts, server_id),
    )
    conn.commit()
    db.audit(conn, "api", "server.approved", srv["name"], {"tools": [t["name"] for t in tools]})
    return {"status": "approved", "baseline_tools": len(tools)}


@app.post("/api/agents")
def register_agent(a: AgentIn):
    conn = db.connect()
    team_id = db.get_team(conn, a.team)
    cur = conn.execute(
        "INSERT INTO agents (team_id, name, description) VALUES (?, ?, ?)",
        (team_id, a.name, a.description),
    )
    for t in a.tools:
        conn.execute(
            "INSERT INTO agent_tools (agent_id, server_name, tool_name) VALUES (?, ?, ?)",
            (cur.lastrowid, t["server"], t["name"]),
        )
    conn.commit()
    db.audit(conn, "api", "agent.registered", a.name, {"team": a.team, "tools": a.tools})
    return {"id": cur.lastrowid}


# ---------------------------------------------------------------- API: drift

@app.post("/api/drift/check")
def drift_check():
    """Re-fetch every approved server's schemas and diff against its baseline."""
    conn = db.connect()
    results = []
    for srv in conn.execute("SELECT * FROM servers WHERE status = 'approved'").fetchall():
        row = conn.execute(
            "SELECT tools_json FROM baselines WHERE server_id = ? ORDER BY id DESC LIMIT 1",
            (srv["id"],),
        ).fetchone()
        try:
            current = fetch_tools(srv["url"])
        except Exception as e:
            results.append({"server": srv["name"], "error": str(e)})
            continue
        changes = core.diff_tool_schemas(json.loads(row["tools_json"]), current)
        conn.execute("UPDATE servers SET last_verified = ? WHERE id = ?", (db.now(), srv["id"]))
        if changes:
            conn.execute(
                "INSERT INTO drift_events (server_id, detected_at, diff_json) VALUES (?, ?, ?)",
                (srv["id"], db.now(), json.dumps(changes)),
            )
            db.audit(conn, "drift-detector", "drift.detected", srv["name"], {"changes": changes})
        conn.commit()
        results.append({"server": srv["name"], "changes": len(changes)})
    return {"checked": results}


@app.post("/api/drift/{event_id}/ack")
def ack_drift(event_id: int):
    conn = db.connect()
    conn.execute("UPDATE drift_events SET status = 'acknowledged' WHERE id = ?", (event_id,))
    conn.commit()
    db.audit(conn, "api", "drift.acknowledged", str(event_id))
    return {"status": "acknowledged"}


# ---------------------------------------------------------------- API: policy + events

def registry_snapshot(conn) -> tuple[list[dict], list[dict]]:
    """Build the servers/agents shape core.evaluate_policy expects."""
    servers, tools_by_server = [], {}
    for srv in conn.execute("SELECT * FROM servers").fetchall():
        row = conn.execute(
            "SELECT tools_json FROM baselines WHERE server_id = ? ORDER BY id DESC LIMIT 1",
            (srv["id"],),
        ).fetchone()
        tools = json.loads(row["tools_json"]) if row else []
        tools_by_server[srv["name"]] = {t["name"]: t for t in tools}
        servers.append({"name": srv["name"], "status": srv["status"], "tools": tools})
    agents = []
    for ag in conn.execute("SELECT * FROM agents").fetchall():
        grants = []
        for g in conn.execute("SELECT * FROM agent_tools WHERE agent_id = ?", (ag["id"],)).fetchall():
            tool = tools_by_server.get(g["server_name"], {}).get(g["tool_name"], {})
            grants.append({
                "name": g["tool_name"],
                "server": g["server_name"],
                "capabilities": tool.get("capabilities", []),
            })
        agents.append({"name": ag["name"], "tools": grants})
    return servers, agents


@app.get("/api/policy/violations")
def policy_violations():
    conn = db.connect()
    servers, agents = registry_snapshot(conn)
    return {"violations": core.evaluate_policy(load_policy(), servers, agents)}


@app.post("/api/events")
def ingest_event(e: EventIn):
    conn = db.connect()
    conn.execute(
        "INSERT INTO events (ts, agent, server, tool, score, verdict) VALUES (?, ?, ?, ?, ?, ?)",
        (db.now(), e.agent, e.server, e.tool, e.score, e.verdict),
    )
    conn.commit()
    threshold = load_policy().get("event_score_alert_threshold", 0.8)
    if e.score >= threshold:
        db.audit(conn, "signal-aggregator", "event.alert", f"{e.agent}/{e.tool}",
                 {"score": e.score, "threshold": threshold, "verdict": e.verdict})
    return {"alert": e.score >= threshold}


@app.get("/api/audit/export")
def audit_export(fmt: str = "json"):
    conn = db.connect()
    rows = [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY id").fetchall()]
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=["id", "ts", "actor", "action", "subject", "detail_json"])
        w.writeheader()
        w.writerows(rows)
        return Response(buf.getvalue(), media_type="text/csv")
    return {"audit_log": rows}


# ---------------------------------------------------------------- dashboard

CSS = """
body{font-family:system-ui,sans-serif;margin:0;background:#f6f7f9;color:#1a1d21}
nav{background:#101828;padding:.7rem 1.2rem}nav a{color:#cbd5e1;margin-right:1.2rem;text-decoration:none;font-weight:500}
nav a:hover{color:#fff}main{padding:1.2rem 1.5rem;max-width:1100px}
table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #e4e7ec}
th,td{padding:.5rem .7rem;text-align:left;border-bottom:1px solid #e4e7ec;font-size:.9rem;vertical-align:top}
th{background:#f2f4f7}
.badge{padding:.1rem .5rem;border-radius:.7rem;font-size:.78rem;font-weight:600}
.approved{background:#d1fadf;color:#05603a}.pending{background:#fef0c7;color:#93370d}
.open{background:#fee4e2;color:#912018}.acknowledged{background:#e4e7ec;color:#475467}
.alert{background:#fee4e2}pre{margin:0;white-space:pre-wrap;font-size:.8rem}
.diff-before{background:#fee4e2;display:block;padding:.2rem .4rem}
.diff-after{background:#d1fadf;display:block;padding:.2rem .4rem}
h1{font-size:1.3rem}
"""


def page(title: str, body: str) -> HTMLResponse:
    nav = "".join(
        f'<a href="{p}">{t}</a>'
        for p, t in [("/", "Registry"), ("/drift", "Drift"), ("/policy", "Policy"),
                     ("/events", "Events"), ("/audit", "Audit")]
    )
    return HTMLResponse(
        f"<!doctype html><html><head><title>FleetWatch — {title}</title>"
        f"<style>{CSS}</style></head><body><nav><strong style='color:#fff;margin-right:1.5rem'>"
        f"FleetWatch</strong>{nav}</nav><main><h1>{title}</h1>{body}</main></body></html>"
    )


def table(headers: list[str], rows: list[list[str]], row_class=None) -> str:
    head = "".join(f"<th>{h}</th>" for h in headers)
    body = "".join(
        f'<tr class="{row_class(i) if row_class else ""}">' + "".join(f"<td>{c}</td>" for c in r) + "</tr>"
        for i, r in enumerate(rows)
    )
    return f"<table><tr>{head}</tr>{body}</table>" if rows else "<p>Nothing here yet.</p>"


e = html.escape


@app.get("/", response_class=HTMLResponse)
def registry_page():
    conn = db.connect()
    rows = [
        [e(s["name"]), e(s["url"]), e(t["name"]),
         f'<span class="badge {s["status"]}">{s["status"]}</span>',
         e(s["approved_at"] or "—"), e(s["last_verified"] or "—")]
        for s, t in (
            (s, conn.execute("SELECT name FROM teams WHERE id = ?", (s["team_id"],)).fetchone())
            for s in conn.execute("SELECT * FROM servers ORDER BY name").fetchall()
        )
    ]
    agents = [
        [e(a["name"]), e(a["description"]),
         e(", ".join(f'{g["server_name"]}/{g["tool_name"]}' for g in
                     conn.execute("SELECT * FROM agent_tools WHERE agent_id = ?", (a["id"],)).fetchall()))]
        for a in conn.execute("SELECT * FROM agents ORDER BY name").fetchall()
    ]
    return page("Registry", "<h2>MCP servers</h2>"
                + table(["Server", "URL", "Team", "Status", "Approved", "Last verified"], rows)
                + "<h2>Agents</h2>" + table(["Agent", "Description", "Granted tools"], agents))


@app.get("/drift", response_class=HTMLResponse)
def drift_page():
    conn = db.connect()
    rows = []
    for ev in conn.execute(
        "SELECT d.*, s.name AS server FROM drift_events d JOIN servers s ON s.id = d.server_id "
        "ORDER BY d.id DESC"
    ).fetchall():
        diffs = []
        for c in json.loads(ev["diff_json"]):
            if c["change"] == "modified":
                for f in c["fields"]:
                    diffs.append(
                        f'<strong>{e(c["tool"])}</strong> · {e(f)} changed:'
                        f'<pre><span class="diff-before">- {e(json.dumps(c["before"][f]))}</span>'
                        f'<span class="diff-after">+ {e(json.dumps(c["after"][f]))}</span></pre>'
                    )
            else:
                diffs.append(f'<strong>{e(c["tool"])}</strong> · tool {e(c["change"])}')
        rows.append([
            str(ev["id"]), e(ev["server"]), e(ev["detected_at"]),
            f'<span class="badge {ev["status"]}">{ev["status"]}</span>', "".join(diffs),
        ])
    return page("Drift alerts",
                "<p>Schema changes detected after approval. Every one is a rug-pull candidate "
                "until a human says otherwise.</p>"
                + table(["#", "Server", "Detected", "Status", "What changed"], rows))


@app.get("/policy", response_class=HTMLResponse)
def policy_page():
    conn = db.connect()
    servers, agents = registry_snapshot(conn)
    violations = core.evaluate_policy(load_policy(), servers, agents)
    rows = [[e(v["rule"]), e(v["subject"]), e(v["detail"])] for v in violations]
    return page("Policy violations",
                f"<p>Policy: <code>{e(POLICY_PATH)}</code> — evaluated live against the registry.</p>"
                + table(["Rule", "Subject", "Detail"], rows))


@app.get("/events", response_class=HTMLResponse)
def events_page():
    conn = db.connect()
    threshold = load_policy().get("event_score_alert_threshold", 0.8)
    evs = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 200").fetchall()
    rows = [[e(v["ts"]), e(v["agent"]), e(f'{v["server"]}/{v["tool"]}'),
             f'{v["score"]:.2f}', e(v["verdict"])] for v in evs]
    return page("Fleet events",
                f"<p>Scored tool-call events from fleet proxies. Rows at or above "
                f"score {threshold} are alerts.</p>"
                + table(["Time", "Agent", "Tool", "Score", "Verdict"], rows,
                        row_class=lambda i: "alert" if evs[i]["score"] >= threshold else ""))


@app.get("/audit", response_class=HTMLResponse)
def audit_page():
    conn = db.connect()
    rows = [[e(a["ts"]), e(a["actor"]), e(a["action"]), e(a["subject"]),
             f"<pre>{e(a['detail_json'])}</pre>"]
            for a in conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 500").fetchall()]
    return page("Audit log",
                '<p>Every approval, drift detection, and alert — '
                '<a href="/api/audit/export?fmt=csv">export CSV</a> · '
                '<a href="/api/audit/export">export JSON</a></p>'
                + table(["Time", "Actor", "Action", "Subject", "Detail"], rows))
