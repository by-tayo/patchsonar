"""The Latest tab: CVEs published in the last day, plus newly exploited ones.

New CVEs come from NVD, the US National Vulnerability Database. The result is
kept for 30 minutes and shared by every visitor, so NVD isn't asked too often.
"""

import asyncio
import logging
import math
import time
from datetime import datetime, timedelta, timezone

import httpx

from enrich import CVE_ID, load_epss, load_kev
from lookup import LookupFailed
from shapes import as_dict, dicts

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_PAGE_SIZE = 2000
NVD_HOURS = 24
KEV_DAYS = 7  # CISA adds a few at a time, mostly on weekdays
LIFETIME = 30 * 60  # seconds to keep a good result
RETRY_AFTER = 60  # seconds to wait before asking again after a problem
MAX_SUMMARY = 1000
FEED_TIMEOUT = 55  # seconds; Fly closes a silent connection after 60

log = logging.getLogger("uvicorn.error")

NVD_DOWN = "NVD didn't answer, so the newest CVEs are missing."
STALE = "The list couldn't be updated, so it may be out of date."

_cache = {"feed": None, "expires": 0.0}
_lock = asyncio.Lock()


async def get_latest(client: httpx.AsyncClient) -> dict:
    # The lock means that visitors arriving together share one download.
    async with _lock:
        if time.monotonic() >= _cache["expires"]:
            feed = await refresh(client, _cache["feed"])
            lifetime = LIFETIME if feed and not feed["warnings"] else RETRY_AFTER
            _cache.update(feed=feed, expires=time.monotonic() + lifetime)
        feed = _cache["feed"]
    if feed is None or (feed["warnings"] and not feed["items"]):
        raise LookupFailed("no source answered")
    return feed


async def refresh(client: httpx.AsyncClient, old: dict | None) -> dict | None:
    """A new feed, or the old one with a warning if the new one didn't work."""
    try:
        async with asyncio.timeout(FEED_TIMEOUT):
            feed = await build_feed(client, datetime.now(timezone.utc))
    except Exception:  # whatever went wrong, visitors should still get an answer
        log.exception("could not build the latest list")
        feed = None
    if feed and NVD_DOWN not in feed["warnings"]:
        return feed
    if old and NVD_DOWN not in old["warnings"]:
        return {**old, "warnings": [STALE]}
    return feed


async def build_feed(client: httpx.AsyncClient, now: datetime) -> dict:
    (new, nvd_warning), (kev, kev_warning) = await asyncio.gather(
        load_new_cves(client, now), load_kev(client)
    )

    first_day = (now - timedelta(days=KEV_DAYS)).date().isoformat()
    items = {item["id"]: item for item in new}
    for cve, entry in kev.items():
        added = entry.get("dateAdded")
        if cve not in items and isinstance(added, str) and added >= first_day:
            items[cve] = from_kev(cve, entry)

    epss, epss_warning = await load_epss(client, sorted(items))
    for cve, item in items.items():
        item["epss"] = epss.get(cve)
        item["exploited"] = cve in kev

    return {
        "updated": now.isoformat(),
        "warnings": [w for w in (nvd_warning, kev_warning, epss_warning) if w],
        "items": sorted(items.values(), key=sort_key),
    }


def sort_key(item: dict):
    """Exploited first, then the highest EPSS chance, then the highest CVSS score."""
    return not item["exploited"], -(item["epss"] or 0), -(item["cvss"] or 0), item["id"]


async def load_new_cves(client: httpx.AsyncClient, now: datetime) -> tuple[list[dict], str | None]:
    """Return (CVEs, warning)."""
    time_format = "%Y-%m-%dT%H:%M:%S.000Z"
    params = {
        "pubStartDate": (now - timedelta(hours=NVD_HOURS)).strftime(time_format),
        "pubEndDate": now.strftime(time_format),
        "resultsPerPage": NVD_PAGE_SIZE,
    }
    try:
        response = await client.get(NVD_URL, params=params, timeout=30)
        response.raise_for_status()
        data = as_dict(response.json())
    except (httpx.HTTPError, ValueError):
        return [], NVD_DOWN
    entries, total = data.get("vulnerabilities"), data.get("totalResults")
    if not isinstance(entries, list) or not isinstance(total, int):
        return [], NVD_DOWN

    # One damaged entry is left out. The rest of the day is still shown.
    cves = [as_dict(entry.get("cve")) for entry in dicts(entries)]
    cves = [cve for cve in cves if CVE_ID.match(str(cve.get("id")))]
    items = [from_nvd(cve) for cve in cves if cve.get("vulnStatus") != "Rejected"]
    if total > len(cves):
        return items, f"{total - len(cves)} of NVD's {total} new CVEs could not be shown."
    return items, None


def from_nvd(cve: dict) -> dict:
    summary = next(
        (
            d["value"]
            for d in dicts(cve.get("descriptions"))
            if d.get("lang") == "en" and isinstance(d.get("value"), str)
        ),
        "No description yet.",
    )
    cvss, severity = cvss_of(as_dict(cve.get("metrics")))
    return {
        "id": cve["id"],
        "summary": summary[:MAX_SUMMARY],
        "cvss": cvss,
        "severity": severity,
    }


def cvss_of(metrics: dict) -> tuple[float | None, str]:
    """The score from the newest CVSS version that NVD lists."""
    for name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for metric in dicts(metrics.get(name)):
            data = as_dict(metric.get("cvssData"))
            score = data.get("baseScore")
            if isinstance(score, int | float) and math.isfinite(score):
                # Version 2 keeps the severity one level higher than the others.
                severity = data.get("baseSeverity") or metric.get("baseSeverity") or "Unknown"
                return score, str(severity).capitalize()
    return None, "Unknown"


def from_kev(cve: str, entry: dict) -> dict:
    name, text = entry.get("vulnerabilityName", ""), entry.get("shortDescription", "")
    return {
        "id": cve,
        "summary": f"{name}. {text}"[:MAX_SUMMARY],
        "cvss": None,
        "severity": "Unknown",
    }
