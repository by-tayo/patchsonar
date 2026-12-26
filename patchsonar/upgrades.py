"""Step 5: check that each suggested upgrade isn't affected by something else.

A newer version can have problems that the installed one doesn't. So OSV is asked
about the suggested version too, and a higher one is picked if needed.
"""

import asyncio

import httpx

from enrich import merge_duplicates, names_for
from lookup import LookupFailed, find_vulnerabilities
from parsers import Package
from scoring import minimum_safe_version

MAX_ROUNDS = 5
CHECK_TIMEOUT = 15  # seconds for all rounds together
NOT_CHECKED = "Some suggested versions could not be checked for newer vulnerabilities."

# For each package: issues found in a suggested version, as (that version, records).
Later = dict[Package, list[tuple[str, list[dict]]]]


async def find_later_issues(
    client: httpx.AsyncClient, groups_by_package: dict[Package, list[list[dict]]]
) -> tuple[Later, str | None]:
    """Return ({package: later issues}, warning)."""
    later: Later = {package: [] for package, groups in groups_by_package.items() if groups}
    try:
        async with asyncio.timeout(CHECK_TIMEOUT):
            finished = await run_rounds(client, groups_by_package, later)
    except (LookupFailed, TimeoutError):
        finished = False  # keep what the earlier rounds found
    return later, None if finished else NOT_CHECKED


async def run_rounds(client, groups_by_package, later: Later) -> bool:
    """Add to `later` until no suggestion has a new issue. False if some still might."""
    to_check = list(later)
    complete = True
    for _ in range(MAX_ROUNDS):
        suggested = {}
        for package in to_check:
            version = minimum_safe_version(package, groups_by_package[package], later[package])[0]
            if version is not None:
                suggested[package] = Package(package.name, version, package.ecosystem)
        if not suggested:
            return complete

        records, warnings = await find_vulnerabilities(client, list(set(suggested.values())))
        complete = complete and not warnings
        to_check = []
        for package, upgrade in suggested.items():
            groups = groups_by_package[package] + [group for _version, group in later[package]]
            known = {name for group in groups for record in group for name in names_for(record)}
            found = [
                (upgrade.version, group)
                for group in merge_duplicates(records[upgrade])
                if not any(names_for(record) & known for record in group)
            ]
            if found:
                later[package].extend(found)
                to_check.append(package)
    return complete and not to_check
