"""Single analyst, one process, Ubuntu loopback only."""
import getpass
import hashlib
import os
from pathlib import Path
import secrets
import sys
import time
from urllib.parse import parse_qs

from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.concurrency import run_in_threadpool
from starlette.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from starlette.routing import Mount

from api.report_server import app as reports

KEY = Path.home() / ".config/sentinellab/analyst.scrypt"
HOST = "127.0.0.1:8000"
COOKIE = "sl_session"
TTL = 3600
PAGE = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in · SentinelLab Lite</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#090e19;color:#edf5ff;
font:15px system-ui;display:grid;place-items:center;min-height:100vh}
main{width:min(390px,92vw);padding:34px;background:#111c2d;border:1px solid #273649;border-radius:16px}
b{color:#57dec6}p{color:#acbcd0;line-height:1.5}input,button{display:block;width:100%;
padding:13px;margin-top:10px;border-radius:7px;font:inherit;border:1px solid #40546b}
input{background:#091322;color:white}button{background:#57dec6;color:#071524;font-weight:700;cursor:pointer}
aside{color:#ffbc86;margin-bottom:12px}</style>
<main><b>SentinelLab &nbsp; / &nbsp; LITE</b><h1>Analyst sign in</h1>
<p>Local workspace · One-hour session</p><aside>NOTICE</aside>
<form action="/login" method="post"><label>Workspace password
<input name="password" type="password" autocomplete="current-password" required autofocus></label>
<button>Sign in</button></form></main></html>"""


def derive(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**17, r=8, p=1,
                          maxmem=192 * 1024**2, dklen=32)


def setup():
    if not sys.stdin.isatty():
        raise SystemExit("Run setup in an interactive terminal.")
    password = getpass.getpass("New workspace password (15–128 characters): ")
    if not 15 <= len(password) <= 128 or not password.strip():
        raise SystemExit("Use 15–128 characters including non-space characters.")
    if password != getpass.getpass("Confirm password: "):
        raise SystemExit("Passwords differ.")
    salt = secrets.token_bytes(16)
    data = salt + derive(password, salt)
    KEY.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if KEY.exists():
        raise SystemExit("Already configured. Stop the server and move the old key before resetting.")
    with os.fdopen(os.open(KEY, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(data)
    print("Local analyst password configured.")


def build(key, clock=time.monotonic):
    if len(key) != 48:
        raise ValueError("Invalid analyst key")
    app = Starlette(routes=[Mount("/", app=reports)])
    token, expires, attempts = "", 0, []
    page = (Path(__file__).resolve().parents[1]/"dashboard/review.html").read_text()
    page = page.replace('API docs ↗</a>', '''API docs ↗</a>
    <form action="/logout" method="post"><button type="submit">Sign out</button></form>''')
    page = page.replace("if(!extra.ok)", """if(res.status===401 || extra.status===401){
        location.replace('/login');return;}
    if(!extra.ok)""")

    async def handle(request, call_next):
        nonlocal token, expires
        path, method = request.url.path, request.method
        if request.headers.get("host") != HOST or request.client is None or request.client.host != "127.0.0.1":
            return PlainTextResponse("Use the local dashboard address.", 403)
        if request.headers.get("sec-fetch-site") in ("cross-site", "same-site"):
            return PlainTextResponse("Open the dashboard directly.", 403)
        if method == "POST":
            if request.headers.get("origin") != "http://" + HOST:
                return PlainTextResponse("Invalid origin", 403)
        elif method not in ("GET", "HEAD"):
            return PlainTextResponse("Method not allowed", 405)
        now = clock()
        if path == "/login":
            if method == "GET":
                return HTMLResponse(PAGE.replace("NOTICE", ""))
            if method != "POST":
                return PlainTextResponse("Method not allowed", 405)
            body = bytearray()
            async for piece in request.stream():
                body.extend(piece)
                if len(body) > 2048:
                    return PlainTextResponse("Request too large", 413)
            try:
                values = parse_qs(body.decode("ascii"), errors="strict", max_num_fields=1)
                password = values["password"][0]
            except (ValueError, KeyError):
                return PlainTextResponse("Invalid form", 400)
            now = clock()
            attempts[:] = [t for t in attempts if now-t < 60]
            if len(attempts) >= 5:
                return HTMLResponse(PAGE.replace("NOTICE", "Wait one minute and try again."), 429)
            attempts.append(now)
            candidate = await run_in_threadpool(derive, password, key[:16])
            if not secrets.compare_digest(candidate, key[16:]):
                return HTMLResponse(PAGE.replace("NOTICE", "Incorrect password."), 401)
            token, expires = secrets.token_urlsafe(32), clock()+TTL
            response = RedirectResponse("/", 303)
            response.set_cookie(COOKIE, token, max_age=TTL, httponly=True, samesite="strict")
            return response
        supplied = request.cookies.get(COOKIE, "")
        if not token or now >= expires or not secrets.compare_digest(token.encode(), supplied.encode()):
            if path == "/":
                return RedirectResponse("/login", 303)
            return PlainTextResponse("Sign in required", 401)
        if method == "POST" and path == "/logout":
            token = ""
            response = RedirectResponse("/login", 303)
            response.delete_cookie(COOKIE)
            return response
        if method not in ("GET", "HEAD"):
            return PlainTextResponse("Read only", 405)
        if path == "/" and method == "GET":
            return HTMLResponse(page)
        return await call_next(request)

    async def protect(request, call_next):
        response = await handle(request, call_next)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        if request.url.path in ("/", "/login"):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        return response
    app.add_middleware(BaseHTTPMiddleware, dispatch=protect)
    return app


def create_app():
    if not KEY.is_file() or KEY.stat().st_mode & 0o077:
        raise RuntimeError("Run python -m api.secure setup and check key permissions (600).")
    return build(KEY.read_bytes())


if __name__ == "__main__":
    if sys.argv[1:] != ["setup"]:
        raise SystemExit("Usage: python -m api.secure setup")
    setup()
