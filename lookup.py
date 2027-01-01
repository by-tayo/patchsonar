"""Step 2: ask OSV.dev which known vulnerabilities affect each package."""

import asyncio
import re

import httpx

from parsers import Package
from severity import linux_severity
from shapes import as_dict, dicts, strings

OSV_URL = "https://api.osv.dev/v1"
BATCH_SIZE = 500
MAX_PAGES = 5
# Reaching either limit marks the scan as incomplete and shows a warning.
MAX_IDS_PER_PACKAGE = 1000  # an old tensorflow has over 700
MAX_TOTAL_IDS = 5000  # for the whole file, which also limits the size of the answer
LINUX_IDS = ("DEBIAN-", "UBUNTU-", "DSA-", "DLA-", "USN-")
SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")


class LookupFailed(Exception):
    """OSV could not be reached, so there is no result to show."""


async def find_vulnerabilities(
    client: httpx.AsyncClient, packages: list[Package]
) -> tuple[dict[Package, list[dict]], list[str]]:
    """Return ({package: [OSV records]}, warnings)."""
    ids_by_package, warnings = await find_ids(client, packages)

    # Several packages can share a vulnerability, so fetch each ID only once.
    all_ids = sorted({osv_id for ids in ids_by_package.values() for osv_id in ids})
    ten_at_a_time = asyncio.Semaphore(10)

    async def fetch(osv_id: str) -> dict:
        async with ten_at_a_time:
            return await fetch_record(client, osv_id)

    records = dict(zip(all_ids, await asyncio.gather(*(fetch(i) for i in all_ids))))

    if any(record.get("details_missing") for record in records.values()):
        warnings.append("Some vulnerability details could not be loaded.")

    results = {}
    for package, ids in ids_by_package.items():
        # "withdrawn" means the report turned out to be wrong.
        found = [records[i] for i in sorted(ids) if not records[i].get("withdrawn")]
        results[package] = remove_covered_advisories(found)
    return results, warnings


def remove_covered_advisories(records: list[dict]) -> list[dict]:
    """Leave out Linux advisories whose CVEs are all listed on their own too.

    One advisory, such as USN-6450-1, can cover many CVEs. Counting it as well would
    count each of them twice.
    """
    known = {name for record in records for name in record.get("aliases") or ()}
    return [
        record for record in records
        if len(record.get("covers") or ()) < 2 or not known.issuperset(record["covers"])
    ]


def is_safe_id(osv_id) -> bool:
    return isinstance(osv_id, str) and len(osv_id) <= 100 and bool(SAFE_ID.match(osv_id))


async def find_ids(client, packages):
    """OSV's batch search returns only IDs, in the same order as the questions."""
    ids: dict[Package, set[str]] = {package: set() for package in packages}
    warnings = []
    total = 0
    too_many = False

    for start in range(0, len(packages), BATCH_SIZE):
        questions = [(p, None) for p in packages[start : start + BATCH_SIZE]]

        # A long answer comes in pages. Keep asking until there are none left.
        for _ in range(MAX_PAGES):
            answers = await ask_osv(client, questions)
            next_questions = []
            for (package, _token), answer in zip(questions, answers):
                answer = as_dict(answer)
                for vuln in dicts(answer.get("vulns")):
                    osv_id = vuln.get("id")
                    if not is_safe_id(osv_id) or osv_id in ids[package]:
                        continue
                    if len(ids[package]) >= MAX_IDS_PER_PACKAGE or total >= MAX_TOTAL_IDS:
                        too_many = True
                        break
                    ids[package].add(osv_id)
                    total += 1
                if answer.get("next_page_token"):
                    next_questions.append((package, answer["next_page_token"]))
            questions = next_questions
            if not questions:
                break
        too_many = too_many or bool(questions)

    if too_many:
        warnings.append(
            "This file has more vulnerabilities than PatchSonar can list, so some packages "
            "may show too few or none. Fix the ones shown, then scan again."
        )
    return ids, warnings


async def ask_osv(client, questions) -> list[dict]:
    queries = []
    for package, page_token in questions:
        query = {
            "package": {"name": package.name, "ecosystem": package.ecosystem},
            "version": package.version,
        }
        if page_token:
            query["page_token"] = page_token
        queries.append(query)

    try:
        response = await client.post(f"{OSV_URL}/querybatch", json={"queries": queries})
        response.raise_for_status()
        answers = response.json()["results"]
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as error:
        raise LookupFailed("OSV search failed") from error
    if not isinstance(answers, list) or len(answers) != len(questions):
        raise LookupFailed("OSV returned an incomplete answer")
    return answers


async def fetch_record(client, osv_id: str) -> dict:
    try:
        response = await client.get(f"{OSV_URL}/vulns/{osv_id}")
        response.raise_for_status()
        record = as_dict(response.json())
    except (httpx.HTTPError, ValueError):
        record = {}
    if record.get("id") != osv_id:
        # We still know the package is affected, so keep it in the results.
        return {"id": osv_id, "details_missing": True}
    return slim(record)


def slim(record: dict) -> dict:
    """Keep only the parts that scoring uses.

    Some records list thousands of versions and links. Keeping them all for
    a big scan could use up the server's memory.
    """
    small = {key: record.get(key) for key in ("id", "aliases", "summary", "withdrawn")}
    severity = as_dict(record.get("database_specific")).get("severity")
    if record["id"].startswith(LINUX_IDS):
        # DEBIAN-CVE-2023-5363 is Debian's record of CVE-2023-5363, so they are the
        # same issue. An advisory can cover several, so those aren't aliases.
        covers = strings(record.get("upstream"))
        small["covers"] = covers
        small["aliases"] = strings(small["aliases"]) + (covers if len(covers) == 1 else [])
        details = record.get("details")
        small["summary"] = small["summary"] or (details[:500] if isinstance(details, str) else None)
        severity = severity or linux_severity(record)
    small["database_specific"] = {"severity": severity}
    small["affected"] = [
        {"package": affected.get("package"), "ranges": affected.get("ranges")}
        for affected in dicts(record.get("affected"))
    ]
    return small
