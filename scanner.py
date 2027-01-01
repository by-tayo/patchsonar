"""Runs steps 1 to 5 in order.

Try it in the terminal:  python scanner.py samples/old-requirements.txt
For a Linux list that doesn't say its system, add it:  python scanner.py list.txt kali
"""

import asyncio
import sys
from pathlib import Path

import httpx

from enrich import cves_in, load_epss, load_kev, merge_duplicates
from linux import SYSTEMS
from lookup import LookupFailed, find_vulnerabilities
from parsers import ParseError, parse_file
from scoring import level_for, list_findings, summarize_package
from upgrades import find_later_issues

FIX_LIST_LENGTH = 5


def make_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=15, headers={"User-Agent": "PatchSonar"})


async def scan_text(text: str, client: httpx.AsyncClient, system: str = "") -> dict:
    # 1. Parse
    parsed = parse_file(text, system)

    # 2. Look up
    records, warnings = await find_vulnerabilities(client, parsed.packages)

    # 3. Enrich. Group across the whole file, so that an issue which affects
    # several packages, or comes from several sources, is one finding.
    every_record = {record["id"]: record for found in records.values() for record in found}
    groups = merge_duplicates([every_record[osv_id] for osv_id in sorted(every_record)])
    group_of = {record["id"]: n for n, group in enumerate(groups) for record in group}
    cves = sorted({cve for group in groups for cve in cves_in(group)})
    (kev, kev_warning), (epss, epss_warning) = await asyncio.gather(
        load_kev(client), load_epss(client, cves)
    )
    warnings += [warning for warning in (kev_warning, epss_warning) if warning]

    # 4 and 5. Score, and check the suggested upgrades. Worst first.
    groups_by_package = {
        package: split_by_group(found, group_of) for package, found in records.items()
    }
    later, upgrade_warning = await find_later_issues(client, groups_by_package)
    if upgrade_warning:
        warnings.append(upgrade_warning)
    packages = [
        summarize_package(package, own_groups, kev, epss, later.get(package, ()))
        for package, own_groups in groups_by_package.items()
    ]
    # A Linux system always has some issues without a fix yet, so when scores are
    # equal, the ones you can fix come first.
    packages.sort(key=lambda package: (
        -package["score"],
        bool(parsed.system) and package["safe_version"] is None,
        package["name"],
    ))

    score = packages[0]["score"]
    affected = [package for package in packages if package["vulnerabilities"]]
    return {
        "file_type": parsed.file_type,
        "system": parsed.system,
        "sources_missing": parsed.sources_missing,
        "kernel_skipped": parsed.kernel_skipped,
        "score": score,
        "level": level_for(score),
        "complete": not warnings,
        "warnings": warnings,
        "skipped": parsed.skipped,
        "skipped_count": parsed.skipped_count,
        "affected_count": len(affected),
        "fix_first": [package["fix"] for package in affected[:FIX_LIST_LENGTH]],
        "findings": list_findings(packages, groups),
        "packages": packages,
    }


def split_by_group(found: list[dict], group_of: dict[str, int]) -> list[list[dict]]:
    """Put one package's records into the groups made for the whole file."""
    own_groups: dict[int, list[dict]] = {}
    for record in found:
        own_groups.setdefault(group_of[record["id"]], []).append(record)
    return list(own_groups.values())


async def main(path: str, system: str = "") -> None:
    async with make_client() as client:
        result = await scan_text(Path(path).read_text(encoding="utf-8"), client, system)

    print(f"\nRisk score: {result['score']} of 100")
    print(f"{result['affected_count']} of {len(result['packages'])} packages affected")
    print(f"{len(result['findings'])} known vulnerabilities, each counted once\n")
    for number, fix in enumerate(result["fix_first"], start=1):
        print(f"{number}. {fix}")
    if not result["affected_count"]:
        print("No known vulnerabilities found.")
    if result["skipped"]:
        print(f"\nNot checked: {', '.join(result['skipped'])}")
        if result["skipped_count"] > len(result["skipped"]):
            print(f"and {result['skipped_count'] - len(result['skipped'])} more")
    if result["sources_missing"]:
        print("\nThis list has no source package names, so many packages were not matched.")
        print("Use the command in the README for a full check.")
    if result["kernel_skipped"]:
        print("\nThe Linux kernel was not checked.")
    for warning in result["warnings"]:
        print(f"\nScan incomplete: {warning}")


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] not in SYSTEMS):
        sys.exit(f"Usage: python scanner.py <file> [system]\nSystems: {', '.join(SYSTEMS)}")
    try:
        asyncio.run(main(*sys.argv[1:]))
    except (ParseError, LookupFailed, OSError, UnicodeDecodeError) as error:
        sys.exit(f"Scan failed: {error}")
