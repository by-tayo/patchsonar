"""Step 6: the web server. It serves the page and answers POST /scan and GET /latest.

Run it with:  uvicorn main:app --reload
"""

import asyncio
import ipaddress
import logging
import time
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from latest import get_latest
from linux import SYSTEMS
from lookup import LookupFailed
from parsers import ParseError
from scanner import make_client, scan_text

MAX_BYTES = 2 * 1024 * 1024  # 2 MB
SCANS_PER_MINUTE = 10
SCANS_AT_ONCE = 8  # for all visitors together
SCAN_TIMEOUT = 180  # seconds, because an outdated Linux system takes a while
MAX_VISITORS = 10_000  # to remember for the rate limit

log = logging.getLogger("uvicorn.error")

SECURITY_HEADERS = {
    # Only allow scripts, styles and requests from this site.
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",  # for old browsers without frame-ancestors
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Strict-Transport-Security": "max-age=31536000",
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    # One shared client reuses connections, which is faster than one per scan.
    async with make_client() as client:
        app.state.client = client
        app.state.scan_slots = asyncio.Semaphore(SCANS_AT_ONCE)
        yield


# This site has no public API, so the automatic documentation pages are off.
app = FastAPI(title="PatchSonar", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(GZipMiddleware)  # the Latest list is long, so send it compressed
recent_scans: dict[str, deque] = {}


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.update(SECURITY_HEADERS)
    return response


@app.exception_handler(Exception)
async def unexpected_error(request: Request, error: Exception) -> JSONResponse:
    # These answers skip the function above, so they need the headers here.
    return JSONResponse(
        {"detail": "Something went wrong. Try again."}, status_code=500, headers=SECURITY_HEADERS
    )


def visitor_id(request: Request) -> str:
    address = request.client.host if request.client else "unknown"
    # Headers that claim another address, such as X-Forwarded-For, are not used
    # here, because a visitor could fake them to get around the limit.
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return address[:100]
    if ip.version == 6:
        if ip.ipv4_mapped:  # ::ffff:203.0.113.5 is really 203.0.113.5
            return str(ip.ipv4_mapped)
        # One home gets a whole /64 block of IPv6 addresses. Count it as one.
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return str(ip)


def check_rate_limit(visitor: str) -> None:
    now = time.monotonic()
    # The visitor who scanned longest ago is always first. Forget visitors whose
    # scans are over a minute old, and the oldest ones if there are too many.
    while recent_scans:
        oldest = next(iter(recent_scans))
        if now - recent_scans[oldest][-1] <= 60 and len(recent_scans) < MAX_VISITORS:
            break
        del recent_scans[oldest]

    times = recent_scans.get(visitor, deque())
    while times and now - times[0] > 60:
        times.popleft()
    if len(times) >= SCANS_PER_MINUTE:
        raise HTTPException(
            429, "Too many scans. Wait a minute and try again.", headers={"Retry-After": "60"}
        )
    times.append(now)
    recent_scans.pop(visitor, None)  # adding it again moves it to the end
    recent_scans[visitor] = times


def check_same_site(request: Request) -> None:
    """Stop other websites from starting scans in a visitor's browser.

    The Content-Type isn't checked, on purpose: another site can send text/plain
    too, so allowing it would stop nothing. The remaining gap is a very old browser
    that sends neither header below. There, a scan would only use up the visitor's
    own limit, because PatchSonar has no accounts or cookies.
    """
    site = request.headers.get("Sec-Fetch-Site")
    if site:
        allowed = site in ("same-origin", "none")
    else:
        # Older browsers send only Origin. Tools such as curl send neither.
        origin = request.headers.get("Origin")
        allowed = origin is None or origin.split("://")[-1] == request.headers.get("Host")
    if not allowed:
        raise HTTPException(403, "Scans can only be started from this site.")


async def read_text(request: Request) -> str:
    """Read the upload into memory, stopping as soon as it is too big."""
    too_big = HTTPException(413, "This file is over the 2 MB limit.")
    size = request.headers.get("Content-Length", "")
    if size.isdecimal() and int(size[:20]) > MAX_BYTES:
        raise too_big
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BYTES:
            raise too_big
        body += chunk
    try:
        return body.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(400, "This file isn't plain text.") from None


@app.post("/scan")
async def scan(request: Request, system: str = "") -> dict:
    check_same_site(request)
    check_rate_limit(visitor_id(request))
    if system and system not in SYSTEMS:
        raise HTTPException(400, "PatchSonar doesn't know that system.")
    text = await read_text(request)
    try:
        async with asyncio.timeout(SCAN_TIMEOUT), request.app.state.scan_slots:
            result = await scan_text(text, request.app.state.client, system)
    except ParseError as error:
        raise HTTPException(400, str(error)) from None
    except TimeoutError:
        log.warning("scan took too long")
        raise HTTPException(
            503, "The scan took too long, so nothing was checked. Try again soon."
        ) from None
    except LookupFailed:
        log.warning("scan failed: OSV")
        raise HTTPException(
            502, "The vulnerability database didn't answer, so nothing was checked. Try again soon."
        ) from None

    # Log counts only, never what was in the file.
    log.info("scanned %s with %d packages", result["file_type"], len(result["packages"]))
    return result


@app.get("/latest")
async def latest(request: Request, response: Response) -> dict:
    response.headers["Cache-Control"] = "max-age=60"
    try:
        return await get_latest(request.app.state.client)
    except LookupFailed:
        raise HTTPException(502, "The CVE sources didn't answer. Try again in a minute.") from None


@app.get("/health")
async def health() -> dict:
    return {"ok": True}


# Keep this last: it answers every address that the routes above don't.
app.mount("/", StaticFiles(directory=Path(__file__).parent / "static", html=True))
