"""Step 3: add real-world attack data to each vulnerability.

KEV is CISA's list of vulnerabilities that attackers are known to use.
EPSS estimates the chance that a CVE will be exploited in the next 30 days.
"""

import asyncio
import re
import time

import httpx

from shapes import as_dict, dicts, strings

KEV_URL = (
    "https://raw.githubusercontent.com/cisagov/kev-data/main/"
    "known_exploited_vulnerabilities.json"
)
EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_LIFETIME = 6 * 60 * 60  # seconds before downloading the list again
KEV_RETRY_AFTER = 60
EPSS_BATCH_SIZE = 100
EPSS_TIMEOUT = 20  # seconds for all batches together
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,19}$")

_kev_cache = {"cves": {}, "warning": None, "expires": 0.0}
_kev_lock = asyncio.Lock()


def names_for(record: dict) -> set[str]:
    """Every ID for one vulnerability, such as a GHSA number and a CVE number."""
    return {record["id"], *strings(record.get("aliases"))}


def merge_duplicates(records: list[dict]) -> list[list[dict]]:
    """Group records that describe the same vulnerability.

    GitHub (GHSA) and the Python community (PYSEC) often both report one CVE.
    Without this, it would be counted twice.
    """
    group_with: dict[str, list[dict]] = {}  # each ID points to the group it is in
    for record in records:
        found = [group_with[name] for name in names_for(record) if name in group_with]
        # A record can link groups that looked separate until now.
        members = {member["id"]: member for group in found for member in group}
        members[record["id"]] = record
        merged = [members[osv_id] for osv_id in sorted(members)]
        for member in merged:
            for name in names_for(member):
                group_with[name] = merged
    return list({id(group): group for group in group_with.values()}.values())


def cves_in(group: list[dict]) -> list[str]:
    names = set().union(*(names_for(record) for record in group))
    return sorted(name for name in names if CVE_ID.match(name))


async def load_kev(client: httpx.AsyncClient) -> tuple[dict[str, dict], str | None]:
    """Return ({exploited CVE: its KEV entry}, warning)."""
    # The lock means that scans arriving together share one download.
    async with _kev_lock:
        if time.monotonic() >= _kev_cache["expires"]:
            try:
                response = await client.get(KEV_URL)
                response.raise_for_status()
                _kev_cache.update(cves=read_kev(response.json()), warning=None)
                lifetime = KEV_LIFETIME
            except (httpx.HTTPError, ValueError):
                _kev_cache["warning"] = (
                    "The known-exploited list may be out of date."
                    if _kev_cache["cves"]
                    else "The known-exploited list could not be loaded."
                )
                lifetime = KEV_RETRY_AFTER  # so that waiting scans don't each try again
            _kev_cache["expires"] = time.monotonic() + lifetime
        return _kev_cache["cves"], _kev_cache["warning"]


def read_kev(data) -> dict[str, dict]:
    entries = {}
    for item in dicts(as_dict(data).get("vulnerabilities")):
        cve = item.get("cveID")
        if isinstance(cve, str) and CVE_ID.match(cve):
            entries[cve] = item
    if not entries:
        raise ValueError("this isn't the KEV list")
    return entries


async def load_epss(
    client: httpx.AsyncClient, cves: list[str]
) -> tuple[dict[str, float], str | None]:
    """Return ({CVE: chance from 0 to 1}, warning)."""
    cves = [cve for cve in cves if CVE_ID.match(cve)]
    batches = [cves[i : i + EPSS_BATCH_SIZE] for i in range(0, len(cves), EPSS_BATCH_SIZE)]
    four_at_a_time = asyncio.Semaphore(4)
    chances = {}

    async def load(batch: list[str]) -> bool:
        async with four_at_a_time:
            try:
                response = await client.get(EPSS_URL, params={"cve": ",".join(batch)})
                response.raise_for_status()
                chances.update(read_epss(response.json()))
                return True
            except (httpx.HTTPError, ValueError):
                return False

    try:
        async with asyncio.timeout(EPSS_TIMEOUT):
            complete = all(await asyncio.gather(*(load(batch) for batch in batches)))
    except TimeoutError:
        complete = False  # keep the batches that did arrive
    return chances, None if complete else "Some exploitation chances could not be loaded."


def read_epss(data) -> dict[str, float]:
    if not isinstance(as_dict(data).get("data"), list):
        raise ValueError("this isn't an EPSS answer")
    chances = {}
    for row in dicts(data["data"]):
        try:
            chance = float(row["epss"])
        except (KeyError, TypeError, ValueError):
            continue
        if isinstance(row.get("cve"), str) and 0 <= chance <= 1:
            chances[row["cve"]] = chance
    return chances
