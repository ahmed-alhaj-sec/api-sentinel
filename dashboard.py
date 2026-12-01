"""Read-only, loopback-only dashboard for saved API Sentinel JSON reports."""
from __future__ import annotations

import json
import heapq
import os
import stat
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

MAX_REPORTS = 100  # maximum reports returned per page
MAX_REPORT_BYTES = 32 * 1024 * 1024
MAX_DASHBOARD_BYTES = 4 * 1024 * 1024

INDEX_HTML = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>API Sentinel Dashboard</title><link rel="stylesheet" href="/style.css"></head>
<body><header><div><p class="eyebrow">LOCAL SECURITY RESEARCH</p><h1>API Sentinel</h1><p class="sub">Read-only report dashboard</p></div><button id="refresh" type="button">Refresh reports</button></header>
<main><section id="metrics" class="metrics" aria-label="Report metrics"></section><section><div class="section-head"><h2>Saved reports</h2><p id="state" role="status">Loading local reports…</p></div><div id="reports" class="reports"></div><button id="load-more" type="button" hidden>Load more reports</button></section>
<p class="foot">This dashboard reads saved JSON reports only. It does not scan targets or modify reports.</p></main><script src="/app.js" defer></script></body></html>""".encode("utf-8")

APP_JS = """'use strict';
const $ = (id) => document.getElementById(id);
const state = { after: null, loaded: 0, total: 0, invalid: 0, totals: {confirmed:0,undetermined:0,incomplete:0,residue:0}, busy:false };
function node(tag, cls, value) { const n=document.createElement(tag); if(cls)n.className=cls; if(value!==undefined)n.textContent=String(value); return n; }
function metric(label, value) { const c=node('article','metric'); c.append(node('span','metric-label',label),node('strong','metric-value',value)); return c; }
function updateMetrics() {
 const m=$('metrics'); m.replaceChildren(metric('Reports loaded',state.loaded),metric('Confirmed leads',state.totals.confirmed),metric('Needs review',state.totals.undetermined),metric('Incomplete',state.totals.incomplete));
}
function appendReports(data) {
 const list=$('reports');
 for(const r of data.reports){ const card=node('article','report'); const top=node('div','report-top'); top.append(node('h3','',r.file),node('span','status',r.status)); card.append(top);
 const meta=node('p','meta',`API Sentinel ${r.version} · schema ${r.schema_version} · ${r.target_host||'target not recorded'}`); card.append(meta);
 const sums=node('div','finding-counts'); sums.append(node('span','',`Confirmed: ${r.summary.confirmed}`),node('span','',`Undetermined: ${r.summary.undetermined}`),node('span','',`Incomplete: ${r.summary.incomplete}`),node('span','',`Residue: ${r.summary.residue}`)); card.append(sums);
 if(r.findings.length){const ul=node('ul','finding-list'); for(const f of r.findings){const li=node('li',''); li.append(node('span','severity '+f.severity,f.severity),node('span','',`${f.category} · ${f.check} · ${f.status}`)); ul.append(li);} card.append(ul);}
 list.append(card); }
}
async function loadPage(reset) {
 if(state.busy)return; state.busy=true; $('load-more').disabled=true; $('state').textContent='Loading…';
 try {
  const query=new URLSearchParams(); query.set('limit','100'); if(!reset && state.after)query.set('after',state.after);
  const res=await fetch('/api/reports?'+query.toString(),{cache:'no-store'}); if(!res.ok)throw new Error(`HTTP ${res.status}`);
  const data=await res.json(); if(reset){$('reports').replaceChildren();state.loaded=0;state.invalid=0;state.totals={confirmed:0,undetermined:0,incomplete:0,residue:0};}
  appendReports(data); state.loaded+=data.reports_count; state.invalid+=data.invalid_files_skipped; state.total=data.total_reports;
  for(const key of Object.keys(state.totals))state.totals[key]+=data.totals[key]||0;
  state.after=data.next_cursor||null; updateMetrics();
  $('state').textContent=`${state.loaded} valid report(s) loaded · ${state.total} JSON report file(s) found · ${state.invalid} invalid file(s) skipped`;
  $('load-more').hidden=!state.after;
 } catch(e){$('state').textContent='Unable to load local reports.';} finally {state.busy=false;$('load-more').disabled=false;}
}
async function refresh(){state.after=null;await loadPage(true);}
$('refresh').addEventListener('click',refresh); $('load-more').addEventListener('click',()=>loadPage(false)); refresh();
""".encode("utf-8")

STYLE_CSS = b"""*{box-sizing:border-box}body{margin:0;background:#10151d;color:#e7edf5;font:15px system-ui,-apple-system,sans-serif}header{padding:30px max(20px,calc((100% - 1100px)/2));display:flex;align-items:center;justify-content:space-between;gap:20px;background:#171f2b;border-bottom:1px solid #2a3544}h1{margin:3px 0;font-size:30px}h2{font-size:20px}.eyebrow{font-size:11px;letter-spacing:2px;color:#8ba9cc}.sub,.meta,.foot,.section-head p{color:#9aa9bc}.sub{margin:0}button{background:#dbeafe;color:#142136;border:0;border-radius:8px;padding:10px 14px;font-weight:700;cursor:pointer}button[hidden]{display:none}#load-more{margin-top:16px}main{max-width:1100px;margin:26px auto;padding:0 20px}.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:30px}.metric,.report{background:#171f2b;border:1px solid #2a3544;border-radius:12px;padding:17px}.metric-label{display:block;color:#9aa9bc;font-size:12px}.metric-value{display:block;font-size:26px;margin-top:5px}.section-head,.report-top{display:flex;justify-content:space-between;align-items:center;gap:12px}.section-head h2{margin:0 0 14px}.section-head p{font-size:12px}.reports{display:grid;gap:14px}.report h3{margin:0;font-size:15px;overflow-wrap:anywhere}.status{font-size:12px;color:#a7d9bd}.meta{font-size:12px}.finding-counts{display:flex;flex-wrap:wrap;gap:8px 18px;color:#c5d0de;font-size:13px}.finding-list{list-style:none;padding:0;margin:14px 0 0;display:grid;gap:8px}.finding-list li{display:flex;align-items:center;gap:10px;font-size:13px}.severity{font-size:10px;text-transform:uppercase;min-width:65px;color:#e9c78a}.empty{color:#aab7c8;padding:20px}.foot{font-size:12px;margin:26px 0}.report-top{align-items:flex-start}@media(max-width:650px){header{padding:22px 18px;align-items:flex-start;flex-direction:column}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}main{padding:0 14px}.section-head{align-items:flex-start;flex-direction:column;gap:4px}}
"""


def collect_dashboard_data(
    report_dir: str | os.PathLike[str], *, after: str = "", limit: int = MAX_REPORTS
) -> dict[str, Any]:
    """Read one deterministic page of reports while retaining only ``limit + 1`` names."""
    root = Path(report_dir).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError("dashboard report path must be a directory")
    if type(limit) is not int or not 1 <= limit <= MAX_REPORTS:
        raise ValueError(f"dashboard page limit must be between 1 and {MAX_REPORTS}")
    if not isinstance(after, str) or len(after) > 255 or "/" in after or "\\" in after:
        raise ValueError("dashboard cursor is invalid")

    # Import lazily to avoid a module cycle when api_sentinel imports the dashboard entry point.
    from api_sentinel import validate_report_data

    reports: list[dict[str, Any]] = []
    invalid = 0
    candidate_count = 0
    cursor_key = (after.casefold(), after) if after else None

    def report_names():
        nonlocal candidate_count
        # Count all JSON files, but keep only the next page in memory. A cursor avoids
        # growing heap size with the page number, even for directories with millions of files.
        with os.scandir(root) as entries:
            for entry in entries:
                try:
                    if entry.name.lower().endswith(".json") and entry.is_file(follow_symlinks=False):
                        candidate_count += 1
                        key = (entry.name.casefold(), entry.name)
                        if cursor_key is None or key > cursor_key:
                            yield entry.name
                except OSError:
                    continue

    candidates = heapq.nsmallest(limit + 1, report_names(), key=lambda value: (value.casefold(), value))
    has_more = len(candidates) > limit
    page = candidates[:limit]
    next_cursor = page[-1] if has_more and page else None

    for filename in page:
        try:
            report_path = root / filename
            info = os.stat(report_path, follow_symlinks=False)
            if info.st_size > MAX_REPORT_BYTES or not stat.S_ISREG(info.st_mode):
                invalid += 1
                continue
            # O_NOFOLLOW closes the symlink check/open race on platforms that support it.
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            descriptor = os.open(report_path, flags)
            with os.fdopen(descriptor, "rb") as handle:
                opened = os.fstat(handle.fileno())
                if not stat.S_ISREG(opened.st_mode) or opened.st_size > MAX_REPORT_BYTES:
                    invalid += 1
                    continue
                raw = handle.read(MAX_REPORT_BYTES + 1)
            if len(raw) > MAX_REPORT_BYTES:
                invalid += 1
                continue

            def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
                result: dict[str, Any] = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError("duplicate JSON object key")
                    result[key] = value
                return result

            report = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicate_keys,
                                parse_constant=lambda value: (_ for _ in ()).throw(ValueError("non-standard JSON number")))
            validation = validate_report_data(report)
            if not validation.get("valid"):
                invalid += 1
                continue
            summary = report.get("summary", {})
            findings = report.get("findings", [])
            target_host = ""
            target = report.get("target")
            if isinstance(target, str):
                try:
                    target_host = (urlsplit(target).hostname or "")[:253]
                except ValueError:
                    target_host = ""
            safe_findings = []
            for finding in findings[:25]:
                if not isinstance(finding, dict):
                    continue

                def safe_text(key: str, default: str = "unknown") -> str:
                    value = finding.get(key)
                    return value[:80] if isinstance(value, str) else default

                safe_findings.append({"category": safe_text("category"), "check": safe_text("check"),
                                      "severity": safe_text("severity"), "status": safe_text("status")})
            reports.append({
                "file": filename[:200],
                "version": str(report.get("version", "unknown"))[:40],
                "schema_version": report.get("schema_version") if type(report.get("schema_version")) is int else None,
                "status": str(report.get("status", "unknown"))[:40],
                "target_host": target_host,
                "summary": {key: int(summary.get(key, 0)) for key in ("confirmed", "undetermined", "incomplete", "residue")
                            if type(summary.get(key, 0)) is int and summary.get(key, 0) >= 0},
                "findings": safe_findings,
            })
        except (OSError, ValueError, TypeError, RecursionError):
            invalid += 1
    totals = {key: sum(item["summary"].get(key, 0) for item in reports)
              for key in ("confirmed", "undetermined", "incomplete", "residue")}
    return {"dashboard_version": "1.1", "reports_count": len(reports), "total_reports": candidate_count,
            "invalid_files_skipped": invalid, "truncated_file_list": has_more,
            "next_cursor": next_cursor, "totals": totals, "reports": reports}


class _DashboardHandler(BaseHTTPRequestHandler):
    server_version = "APISentinelDashboard"
    sys_version = ""

    def log_message(self, fmt: str, *args: Any) -> None:
        # Avoid writing potentially user-controlled request data into terminal logs.
        return

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802
        # A strict Host allowlist helps prevent DNS-rebinding pages from reading local reports.
        port = self.server.server_address[1]
        allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}", "127.0.0.1", "localhost"}
        if self.headers.get("Host", "") not in allowed_hosts:
            self._send(403, b"Forbidden", "text/plain; charset=utf-8")
            return
        path = urlsplit(self.path).path
        if path == "/":
            self._send(200, INDEX_HTML, "text/html; charset=utf-8")
            return
        if path == "/app.js":
            self._send(200, APP_JS, "text/javascript; charset=utf-8")
            return
        if path == "/style.css":
            self._send(200, STYLE_CSS, "text/css; charset=utf-8")
            return
        if path == "/health":
            self._send(200, b'{"status":"ok"}', "application/json; charset=utf-8")
            return
        if path == "/api/reports":
            try:
                if len(self.path) > 2048:
                    self._send(400, b'{"error":"request too large"}', "application/json; charset=utf-8")
                    return
                query = parse_qs(urlsplit(self.path).query, keep_blank_values=True, max_num_fields=3)
                if set(query) - {"after", "limit"} or any(len(values) != 1 for values in query.values()):
                    raise ValueError("invalid dashboard query")
                raw_limit = query.get("limit", [str(MAX_REPORTS)])[0]
                if not raw_limit.isdigit():
                    raise ValueError("invalid dashboard page limit")
                data = collect_dashboard_data(self.server.report_dir,  # type: ignore[attr-defined]
                                              after=query.get("after", [""])[0], limit=int(raw_limit))
                body = json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
                if len(body) > MAX_DASHBOARD_BYTES:
                    self._send(413, b'{"error":"dashboard response too large"}', "application/json; charset=utf-8")
                else:
                    self._send(200, body, "application/json; charset=utf-8")
            except (OSError, ValueError):
                self._send(400, b'{"error":"report directory unavailable"}', "application/json; charset=utf-8")
            return
        self._send(404, b"Not found", "text/plain; charset=utf-8")

    def do_POST(self) -> None:  # noqa: N802
        self._send(405, b"Method not allowed", "text/plain; charset=utf-8")


class DashboardHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def create_dashboard_server(report_dir: str | os.PathLike[str], port: int = 8765) -> DashboardHTTPServer:
    root = Path(report_dir).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError("dashboard report path must be a directory")
    if type(port) is not int or not 0 <= port <= 65535:
        raise ValueError("dashboard port must be between 0 and 65535")
    server = DashboardHTTPServer(("127.0.0.1", port), _DashboardHandler)
    server.report_dir = root  # type: ignore[attr-defined]
    return server


def serve_dashboard(report_dir: str | os.PathLike[str], port: int = 8765) -> None:
    server = create_dashboard_server(report_dir, port)
    print(f"[+] API Sentinel Dashboard: http://127.0.0.1:{server.server_address[1]}/")
    print("[+] Read-only local dashboard. Press Ctrl+C to stop.")
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\n[+] Dashboard stopped.")
    finally:
        server.server_close()
