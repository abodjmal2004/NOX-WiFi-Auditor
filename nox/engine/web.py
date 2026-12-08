"""Web dashboard and REST API (optional dependency: fastapi + uvicorn).

The dashboard is deliberately a single page served by the same process: it
reads feature readiness, toggles feature flags, starts an audit in the
background and lists past sessions with their reports.
"""

from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from typing import Dict, List, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, StreamingResponse
from pydantic import BaseModel, Field

from .. import __version__
from ..models.target import Target
from .engine import AuditEngine
from . import attack as attack_flow
from . import picker
from .findings import summarize
from .reporting import AuditReport

DASHBOARD = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NOX dashboard</title>
<style>
:root{--bg:#0b0d10;--card:#14181d;--line:#232a32;--text:#e8edf3;--muted:#8b97a5;--accent:#ff2d55;--ok:#2fd27a}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--text)}
header{display:flex;align-items:center;gap:.8rem;padding:1.1rem 2rem;border-bottom:1px solid var(--line)}
header h1{font-size:1.1rem;margin:0;letter-spacing:.02em}header .dot{width:.55rem;height:.55rem;border-radius:50%;background:var(--accent)}
header .ver{color:var(--muted);font-size:.8rem;margin-left:auto}
main{padding:1.5rem 2rem;max-width:1200px;margin:0 auto}
section{margin-bottom:2rem}h2{font-size:.8rem;text-transform:uppercase;letter-spacing:.09em;color:var(--muted);margin:0 0 .8rem}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:.8rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:.9rem 1rem}
.card h3{font-size:.9rem;margin:0 0 .35rem;display:flex;align-items:center;gap:.5rem}
.card p{color:var(--muted);font-size:.8rem;margin:0 0 .7rem;min-height:2.2em}
.badge{font-size:.68rem;padding:.1rem .45rem;border-radius:999px;border:1px solid var(--line);color:var(--muted)}
.badge.on{color:var(--ok);border-color:#1d5c3c}.badge.warn{color:#ffb454;border-color:#5c4414}
.switch{display:flex;align-items:center;gap:.6rem;font-size:.78rem;color:var(--muted)}
.toggle{appearance:none;flex:0 0 auto;width:38px;height:20px;margin:0;padding:0;border-radius:999px;background:#2a323b;position:relative;cursor:pointer;transition:.2s;border:0}
.toggle:checked{background:var(--ok)}.toggle::after{content:"";position:absolute;top:2px;left:2px;width:16px;height:16px;border-radius:50%;background:#fff;transition:.2s}
.toggle:checked::after{transform:translateX(18px)}
table{border-collapse:collapse;width:100%;background:var(--card);border-radius:12px;overflow:hidden;font-size:.85rem}
th,td{padding:.6rem .8rem;text-align:left;border-bottom:1px solid var(--line)}th{color:var(--muted);font-size:.72rem;text-transform:uppercase;letter-spacing:.06em}
code{font-size:.8rem;color:#c7d2de}a{color:#6bc8ff}
form.run{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:.7rem;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:1rem}
label{display:flex;flex-direction:column;gap:.3rem;font-size:.75rem;color:var(--muted)}
input:not(.toggle),select{background:#0b0e12;border:1px solid var(--line);border-radius:8px;color:var(--text);padding:.55rem .6rem;font-size:.85rem}
button{grid-column:1/-1;background:var(--accent);border:0;border-radius:9px;color:#fff;padding:.7rem;font-weight:600;cursor:pointer}
pre{background:#0b0e12;border:1px solid var(--line);border-radius:10px;padding:.8rem;overflow:auto;font-size:.78rem;max-height:340px}
.muted{color:var(--muted);font-size:.82rem}
</style></head><body>
<header><span class="dot"></span><h1>NOX WiFi Auditor</h1><span class="ver" id="ver"></span></header>
<main>
<section><h2>Run an audit</h2>
<form class="run" id="runform">
<label>Interface<input name="interface" id="iface" value="wlan0mon"></label>
<label>BSSID (optional)<input name="bssid" id="bssid" placeholder="aa:bb:cc:dd:ee:ff"></label>
<label>ESSID (optional)<input name="essid" id="essid" placeholder="MyLab"></label>
<label>Modules (comma separated)<input name="modules" id="modules" placeholder="recon,pmkid,wps"></label>
<label>Profile<select id="profile"><option value="">custom modules</option><option value="quick">quick</option><option value="full">full</option><option value="stealth">stealth (passive)</option></select></label>
<label>Dry run<select id="dryrun"><option value="true">yes (print commands)</option><option value="false">no (execute)</option></select></label>
<button type="submit">Start</button>
</form>
<p class="muted" id="runmsg"></p>
<pre id="log" hidden></pre></section>
<section><h2>Attack mode</h2>
<div class="grid" style="margin-bottom:.8rem">
<label>Min signal (dBm)<input id="amin" type="number" value="-80"></label>
<label>Encryption<select id="aenc"><option value="">any</option><option value="wep">WEP</option><option value="wpa,wpa2">WPA/WPA2</option><option value="wpa3">WPA3</option><option value="open">Open</option></select></label>
<label>Scan band<select id="aband"><option value="">default</option><option value="bg">2.4 GHz</option><option value="a">5 GHz</option><option value="abg">both</option></select></label>
<label>Limit<input id="alimit" type="number" value="3"></label>
</div>
<button id="loadtargets" type="button">Load targets from the latest recon</button>
<table style="margin-top:.8rem"><thead><tr><th></th><th>BSSID</th><th>ESSID</th><th>CH</th><th>PWR</th><th>ENC</th><th>Clients</th></tr></thead><tbody id="targets"><tr><td colspan="7">No targets loaded.</td></tr></tbody></table>
<button id="startattack" type="button" style="margin-top:.8rem">Attack selected targets</button>
<p class="muted" id="attackmsg"></p>
<pre id="attacklog" hidden></pre></section>
<section><h2>Features</h2><div class="grid" id="features"></div></section>
<section><h2>Tools</h2><table><thead><tr><th>Binary</th><th>Purpose</th><th>Status</th><th>Version</th></tr></thead><tbody id="tools"></tbody></table></section>
<section><h2>Sessions</h2><table><thead><tr><th>ID</th><th>Started</th><th>Interface</th><th>Mode</th><th>Risk</th><th></th></tr></thead><tbody id="sessions"></tbody></table></section>
</main>
<script>
const $ = (id) => document.getElementById(id);
async function api(path, options) {
  const res = await fetch(path, options);
  if (!res.ok) throw new Error(await res.text());
  return res.json();
}
async function loadStatus() {
  const s = await api('/api/status');
  $('ver').textContent = 'v' + s.version + (s.latest_session ? ' · last session ' + s.latest_session.id : '');
  $('iface').value = s.interface;
  $('features').innerHTML = s.features.map(f => `
    <div class="card"><h3>${f.name.replace(/_/g, '-')} <span class="badge ${f.ready ? 'on' : 'warn'}">${f.ready ? 'ready' : 'missing tools'}</span></h3>
    <p>${f.description}</p>
    <div class="switch"><input class="toggle" type="checkbox" ${f.enabled ? 'checked' : ''} onchange="toggleFeature('${f.name}', this.checked)">
    <span>${f.enabled ? 'enabled' : 'disabled'}</span></div></div>`).join('');
  $('tools').innerHTML = s.tools.map(t => `<tr><td><code>${t.binary}</code></td><td>${t.purpose}</td>
    <td>${t.installed ? 'installed' : 'missing'}</td><td class="muted">${t.version || '-'}</td></tr>`).join('');
}
async function toggleFeature(name, enabled) {
  await api('/api/features/' + name, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({enabled})});
  loadStatus();
}
async function loadSessions() {
  const s = await api('/api/sessions');
  $('sessions').innerHTML = s.sessions.map(x => `<tr><td><code>${x.id}</code></td><td>${x.started_at}</td>
    <td>${x.interface}</td><td>${x.mode}${x.dry_run ? ' (dry)' : ''}</td><td>${x.risk ?? '-'}</td>
    <td><a href="/api/sessions/${x.id}/report?format=md" target="_blank">report</a></td></tr>`).join('') || '<tr><td colspan="6">No sessions yet.</td></tr>';
}
$('runform').addEventListener('submit', async (e) => {
  e.preventDefault();
  const log = $('log');
  log.hidden = false; log.textContent = ''; $('runmsg').textContent = 'starting...';
  const body = {
    interface: $('iface').value,
    bssid: $('bssid').value || null,
    essid: $('essid').value || null,
    modules: $('modules').value ? $('modules').value.split(',').map(x => x.trim()).filter(Boolean) : null,
    profile: $('profile').value || null,
    dry_run: $('dryrun').value === 'true',
    background: true
  };
  try {
    const out = await api('/api/run', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
    const id = out.session.id;
    $('runmsg').innerHTML = `session <code>${id}</code> running · <a href="/api/sessions/${id}/report?format=html" target="_blank">report</a>`;
    const source = new EventSource('/api/sessions/' + id + '/events');
    source.onmessage = (msg) => {
      const ev = JSON.parse(msg.data);
      log.textContent += `[${ev.ts.slice(11,19)}] ${ev.level.padEnd(7)} ${ev.message}\n`;
      log.scrollTop = log.scrollHeight;
    };
    source.addEventListener('done', (msg) => {
      const data = JSON.parse(msg.data);
      source.close();
      $('runmsg').innerHTML = `session <code>${id}</code> finished · <a href="/api/sessions/${id}/report?format=html" target="_blank">open report</a>`;
      loadSessions();
    });
    source.onerror = () => { source.close(); loadSessions(); };
  } catch (err) { $('runmsg').textContent = 'failed: ' + err.message; }
});
let targetRows = [];
async function loadTargets() {
  const params = new URLSearchParams();
  const min = $('amin').value; if (min) params.set('min_signal', min);
  const enc = $('aenc').value; if (enc) params.set('encryption', enc);
  const data = await api('/api/targets?' + params.toString());
  targetRows = data.targets;
  $('targets').innerHTML = targetRows.length ? targetRows.map((t, i) => `<tr>
    <td><input type="checkbox" class="tt" data-bssid="${t.bssid}" ${i < 3 ? 'checked' : ''}></td>
    <td><code>${t.bssid}</code></td><td>${t.essid}</td><td>${t.channel}</td>
    <td>${t.power}</td><td>${t.encryption}</td><td>${t.clients}</td></tr>`).join('')
    : '<tr><td colspan="7">No targets: run a recon first (with --execute) or open a scan with data.</td></tr>';
}
async function startAttack() {
  const selected = Array.from(document.querySelectorAll('.tt:checked')).map(box => box.dataset.bssid);
  if (!selected.length) { $('attackmsg').textContent = 'select at least one target'; return; }
  const log = $('attacklog'); log.hidden = false; log.textContent = '';
  $('attackmsg').textContent = 'starting...';
  const body = {
    targets: selected,
    min_signal: parseInt($('amin').value) || null,
    dry_run: $('dryrun').value === 'true',
    band: $('aband').value || null,
    limit: parseInt($('alimit').value) || null
  };
  try {
    const out = await api('/api/attack', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(body)});
    const id = out.session.id;
    $('attackmsg').innerHTML = `attack session <code>${id}</code> running · <a href="/api/sessions/${id}/report?format=html" target="_blank">report</a>`;
    const source = new EventSource('/api/sessions/' + id + '/events');
    source.onmessage = (msg) => {
      const ev = JSON.parse(msg.data);
      log.textContent += `[${ev.ts.slice(11,19)}] ${ev.level.padEnd(7)} ${ev.message}\n`;
      log.scrollTop = log.scrollHeight;
    };
    source.addEventListener('done', async () => {
      source.close();
      const progress = await api('/api/sessions/' + id + '/attack');
      $('attackmsg').innerHTML = `session <code>${id}</code> finished · ${progress.progress.done}/${progress.progress.total} targets done · <a href="/api/sessions/${id}/report?format=html" target="_blank">report</a>`;
      loadSessions();
    });
    source.onerror = () => { source.close(); loadSessions(); };
  } catch (err) { $('attackmsg').textContent = 'failed: ' + err.message; }
}
$('loadtargets').addEventListener('click', () => loadTargets().catch(err => $('attackmsg').textContent = err.message));
$('startattack').addEventListener('click', () => startAttack());
loadStatus(); loadSessions();
</script></body></html>"""


class FeatureToggle(BaseModel):
    enabled: bool


class AttackRequest(BaseModel):
    targets: List[str] = Field(default_factory=list)
    min_signal: Optional[int] = None
    encryption: Optional[str] = None
    hide_hidden: bool = False
    limit: Optional[int] = None
    dry_run: Optional[bool] = None
    band: Optional[str] = None
    wps: bool = True
    pmf: bool = True
    crack: bool = False
    wordlist: Optional[str] = None


class RunRequest(BaseModel):
    interface: Optional[str] = None
    modules: Optional[List[str]] = None
    bssid: Optional[str] = None
    essid: Optional[str] = None
    channel: Optional[str] = None
    power: int = -60
    encryption: str = "WPA2"
    dry_run: Optional[bool] = None
    profile: Optional[str] = None
    background: bool = False
    options: Dict[str, str] = Field(default_factory=dict)


def create_app(engine: AuditEngine) -> FastAPI:
    app = FastAPI(title="NOX WiFi Auditor", version=__version__)
    token = os.environ.get("NOX_WEB_TOKEN", "")

    def auth(x_nox_token: Optional[str] = Header(default=None)) -> None:
        if token and x_nox_token != token:
            raise HTTPException(status_code=401, detail="invalid or missing X-NOX-Token header")

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return DASHBOARD

    @app.get("/api/status", dependencies=[Depends(auth)])
    def status() -> JSONResponse:
        latest = engine.latest_session()
        payload = {
            "version": __version__,
            "interface": engine.config.interface,
            "dry_run": engine.config.dry_run,
            "authorized": engine.config.authorized,
            "scope": {"bssids": engine.config.scope_bssids, "ssids": engine.config.scope_ssids},
            "features": engine.feature_table(),
            "tools": engine.tools(),
            "latest_session": latest.to_dict() if latest else None,
        }
        return JSONResponse(payload)

    @app.post("/api/features/{name}", dependencies=[Depends(auth)])
    def set_feature(name: str, toggle: FeatureToggle) -> JSONResponse:
        try:
            engine.config.set_feature(name, toggle.enabled)
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        return JSONResponse({"name": name, "enabled": toggle.enabled})

    @app.get("/api/sessions", dependencies=[Depends(auth)])
    def sessions() -> JSONResponse:
        items = []
        for session in engine.store.list_sessions():
            findings = engine.store.findings(session.id)
            summary = summarize(findings)
            data = session.to_dict()
            data.update({"risk": summary["score"], "grade": summary["grade"], "findings": summary["total"]})
            items.append(data)
        return JSONResponse({"sessions": items})

    @app.get("/api/sessions/{session_id}", dependencies=[Depends(auth)])
    def session_detail(session_id: str) -> JSONResponse:
        try:
            return JSONResponse(engine.export(session_id))
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error

    @app.get("/api/sessions/{session_id}/report", dependencies=[Depends(auth)])
    def session_report(session_id: str, format: str = Query(default="md", pattern="^(json|md|html)$")) -> PlainTextResponse:
        try:
            exported = engine.export(session_id)
        except KeyError as error:
            raise HTTPException(status_code=404, detail=str(error)) from error
        report = AuditReport.from_export(
            exported, targets=engine.latest_targets(), tool_version=__version__
        )
        media = {"json": "application/json", "md": "text/markdown", "html": "text/html"}[format]
        return PlainTextResponse(report.render(format), media_type=media)

    @app.get("/api/plugins", dependencies=[Depends(auth)])
    def plugins_list() -> JSONResponse:
        from . import plugins as plugin_loader

        items = []
        for module in engine.modules():
            items.append(
                {
                    "name": module.name,
                    "feature": module.feature,
                    "description": module.description,
                    "plugin": getattr(module, "plugin_source", ""),
                }
            )
        return JSONResponse({"modules": items, "error": plugin_loader.last_error()})

    @app.get("/api/sessions/{session_id}/events", dependencies=[Depends(auth)])
    def session_events(session_id: str) -> StreamingResponse:
        if engine.store.get_session(session_id) is None:
            raise HTTPException(status_code=404, detail="unknown session")

        async def stream():
            sent = 0
            finished_polls = 0
            deadline = time.monotonic() + 900
            while time.monotonic() < deadline:
                events = engine.store.events(session_id)
                for event in events[sent:]:
                    yield "data: " + json.dumps(event) + "\n\n"
                sent = len(events)
                session = engine.store.get_session(session_id)
                if session is not None and session.finished_at:
                    finished_polls += 1
                    if finished_polls >= 2:
                        payload = {"session": session.to_dict()}
                        yield "event: done\ndata: " + json.dumps(payload) + "\n\n"
                        return
                else:
                    finished_polls = 0
                yield ": keep-alive\n\n"
                await asyncio.sleep(0.5)
            yield "event: timeout\ndata: {}\n\n"

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/api/run", dependencies=[Depends(auth)])
    async def run(request: RunRequest) -> JSONResponse:
        if request.interface:
            engine.config.interface = request.interface
        if request.dry_run is not None:
            engine.config.dry_run = request.dry_run
        target = None
        if request.bssid or request.essid:
            target = Target(
                bssid=request.bssid or "",
                channel=request.channel or "1",
                power=request.power,
                encryption=request.encryption,
                essid=request.essid or "<Hidden>",
            )
        if request.background:
            session = engine.create_session(mode="web")
            session_id = session.id

            def work() -> None:
                try:
                    engine.run(
                        modules=request.modules,
                        target=target,
                        options=request.options,
                        mode="web",
                        session=session,
                        profile=request.profile or "",
                    )
                except Exception as error:  # noqa: BLE001 - report it to the log
                    engine.store.log(session_id, f"run failed: {error}", "error")
                    engine.store.finish_session(session_id)

            threading.Thread(target=work, daemon=True, name=f"nox-run-{session_id}").start()
            return JSONResponse(
                {
                    "background": True,
                    "session": session.to_dict(),
                    "events": f"/api/sessions/{session_id}/events",
                }
            )
        try:
            outcome = await run_in_threadpool(
                engine.run,
                modules=request.modules,
                target=target,
                options=request.options,
                mode="web",
                profile=request.profile or "",
            )
        except PermissionError as error:
            raise HTTPException(status_code=403, detail=str(error)) from error
        except (ValueError, KeyError) as error:
            raise HTTPException(status_code=400, detail=str(error)) from error
        return JSONResponse(outcome.to_dict())

    @app.get("/api/targets", dependencies=[Depends(auth)])
    def targets(
        min_signal: Optional[int] = Query(default=None),
        encryption: Optional[str] = Query(default=None),
        hide_hidden: bool = Query(default=False),
        limit: Optional[int] = Query(default=None),
    ) -> JSONResponse:
        wanted = {item.strip().lower() for item in encryption.split(",") if item.strip()} if encryption else None
        pool = picker.candidates(engine.latest_targets(), min_signal, wanted, hide_hidden, limit)
        return JSONResponse({"targets": [item.to_dict() for item in pool], "count": len(pool)})

    @app.post("/api/attack", dependencies=[Depends(auth)])
    def start_attack(request: AttackRequest) -> JSONResponse:
        if not engine.config.authorized:
            raise HTTPException(status_code=403, detail="dashboard was started without --authorized")
        if request.dry_run is not None:
            engine.config.dry_run = request.dry_run
        wanted = {item.strip().lower() for item in request.encryption.split(",") if item.strip()} if request.encryption else None
        pool = picker.candidates(engine.latest_targets(), request.min_signal, wanted, request.hide_hidden)
        if request.targets:
            selected = {item.lower() for item in request.targets}
            chosen = [item for item in pool if item.bssid.lower() in selected]
        else:
            chosen = pool[: request.limit or 3]
        if not chosen:
            raise HTTPException(status_code=400, detail="no targets: run a recon capture first or adjust the filters")
        session = engine.create_session(mode="attack")
        session_id = session.id
        options = {"band": request.band} if request.band else {}

        def work() -> None:
            try:
                attack_flow.run_chain(
                    engine,
                    session,
                    targets=chosen,
                    options=options,
                    wps=request.wps,
                    pmf=request.pmf,
                    crack=request.crack,
                    wordlist=request.wordlist,
                    logger=lambda message: engine.store.log(session_id, message, "debug"),
                )
            except Exception as error:  # noqa: BLE001 - surface it in the log
                engine.store.log(session_id, f"attack failed: {error}", "error")
                engine.store.finish_session(session_id)

        threading.Thread(target=work, daemon=True, name=f"nox-attack-{session_id}").start()
        return JSONResponse(
            {
                "session": session.to_dict(),
                "targets": [item.to_dict() for item in chosen],
                "events": f"/api/sessions/{session_id}/events",
                "progress": f"/api/sessions/{session_id}/attack",
            }
        )

    @app.get("/api/sessions/{session_id}/attack", dependencies=[Depends(auth)])
    def attack_progress(session_id: str) -> JSONResponse:
        if engine.store.get_session(session_id) is None:
            raise HTTPException(status_code=404, detail="unknown session")
        return JSONResponse(
            {"progress": engine.store.attack_progress(session_id), "targets": engine.store.attack_targets(session_id)}
        )

    return app


def serve(engine: AuditEngine, host: str = "127.0.0.1", port: int = 8765) -> None:
    import uvicorn

    uvicorn.run(create_app(engine), host=host, port=port, log_level="info")
