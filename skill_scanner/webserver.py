"""Loopback dashboard with same-origin, token-protected scan requests."""
import hmac
import json
import secrets
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .analysis import redact
from .engine import scan
from .gpu import GPUReviewer

WEB = Path(__file__).parent / "web"


def make_server(store, port, roots, model=None, rules_only=False):
    roots = [Path(p).resolve(strict=True) for p in roots]
    if not roots or not all(p.is_dir() for p in roots): raise ValueError("Explicit scan roots must be directories")
    token = secrets.token_urlsafe(32)
    scan_lock = threading.Lock()
    jobs = {}
    jobs_lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_): pass

        def send(self, value, code=200, mime="application/json"):
            data = json.dumps(value, ensure_ascii=True).encode() if mime == "application/json" else value
            self.send_response(code)
            for name, val in {"Content-Type": mime, "Content-Length": str(len(data)), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"}.items(): self.send_header(name, val)
            self.end_headers()
            self.wfile.write(data)

        def host_ok(self): return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

        def do_GET(self):
            if not self.host_ok(): return self.send({"error": "Invalid host"}, 403)
            path = urllib.parse.urlsplit(self.path).path
            try:
                if path == "/api/state":
                    with jobs_lock: current = list(jobs.values())
                    return self.send({"scans": store.list(), "metrics": store.metrics(), "roots": [str(p) for p in roots], "token": token, "jobs": current, "mode": "rules only" if rules_only else "CUDA review required", "audit": store.verify()})
                if path.startswith("/api/scan/"): return self.send(store.get(path.rsplit("/", 1)[1]))
                files = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript"), "/style.css": ("style.css", "text/css")}
                if path not in files: return self.send({"error": "Not found"}, 404)
                name, mime = files[path]
                return self.send((WEB / name).read_bytes(), mime=mime)
            except (ValueError, KeyError) as exc: self.send({"error": redact(str(exc))}, 400)

        def do_POST(self):
            expected = f"http://127.0.0.1:{self.server.server_port}"
            if not self.host_ok() or self.headers.get("Origin") != expected or not hmac.compare_digest(self.headers.get("X-Scan-Token", ""), token):
                return self.send({"error": "Same-origin scan token required"}, 403)
            if self.path != "/api/scan": return self.send({"error": "Not found"}, 404)
            try:
                length = int(self.headers.get("Content-Length", 0))
                if not 0 < length <= 8192: raise ValueError("Invalid request size")
                body = json.loads(self.rfile.read(length))
                # Resolve only after rejecting reparse points along the user-supplied path.
                raw = Path(body["path"]).absolute()
                from .inventory import linklike
                allowed = next((r for r in roots if raw == r or raw.is_relative_to(r)), None)
                if allowed is None: raise ValueError("Path lies outside configured scan roots")
                check = raw
                while True:
                    if check.exists() and linklike(check): raise ValueError("Linked scan path rejected")
                    if check == allowed: break
                    check = check.parent
                path = raw.resolve(strict=True)
                if not any(path == r or path.is_relative_to(r) for r in roots): raise ValueError("Path lies outside configured scan roots")
                if not scan_lock.acquire(blocking=False): return self.send({"error": "A scan is already running"}, 409)
                job_id = secrets.token_hex(12)
                with jobs_lock:
                    if len(jobs) >= 100: jobs.pop(next(iter(jobs)))
                    jobs[job_id] = {"id": job_id, "path": str(path), "state": "running"}
                def work():
                    reviewer = GPUReviewer(model) if not rules_only else None
                    try:
                        report = scan(path, store, reviewer, rules_only=rules_only)
                        with jobs_lock: jobs[job_id].update(state="completed", scan_id=report["id"])
                    except Exception as exc:
                        with jobs_lock: jobs[job_id].update(state="failed", error=redact(str(exc)))
                    finally:
                        if reviewer: reviewer.close()
                        scan_lock.release()
                threading.Thread(target=work, daemon=True).start()
                self.send({"job_id": job_id}, 202)
            except (ValueError, KeyError, OSError, TypeError) as exc: self.send({"error": redact(str(exc))}, 400)

    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


def serve(store, port, roots, model, rules_only):
    server = make_server(store, port, roots, model, rules_only)
    print(f"Dashboard: http://127.0.0.1:{server.server_port}", flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
