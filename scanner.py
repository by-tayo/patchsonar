"""Runs steps 1 to 4 in order.

Try it in the terminal:  python scanner.py samples/old-requirements.txt
"""

import asyncio
import sys
from pathlib import Path

import httpx

from enrich import cves_in, load_epss, load_kev, merge_duplicates
from lookup import LookupFailed, find_vulnerabilities
from parsers import ParseError, parse_file
from scoring import level_for, score_vulnerability, summarize_package

FIX_LIST_LENGTH = 5


def make_client() -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=15, headers={"User-Agent": "PatchSonar"})


async def scan_text(text: str, client: httpx.AsyncClient) -> dict:
    # 1. Parse
    parsed = parse_file(text)

    # 2. Look up
    records, warnings = await find_vulnerabilities(client, parsed.packages)

    # 3. Enrich
    groups = {package: merge_duplicates(found) for package, found in records.items()}
    cves = sorted({cve for found in groups.values() for group in found for cve in cves_in(group)})
    (kev, kev_warning), (epss, epss_warning) = await asyncio.gather(
        load_kev(client), load_epss(client, cves)
    )
    warnings += [warning for warning in (kev_warning, epss_warning) if warning]

    # 4. Score, worst first
    packages = [
        summarize_package(
            package, [score_vulnerability(package, group, kev, epss) for group in found]
        )
        for package, found in groups.items()
    ]
    packages.sort(key=lambda package: (-package["score"], package["name"]))

    score = packages[0]["score"]
    affected = [package for package in packages if package["vulnerabilities"]]
    return {
        "file_type": parsed.file_type,
        "score": score,
        "level": level_for(score),
        "complete": not warnings,
        "warnings": warnings,
        "skipped": parsed.skipped,
        "skipped_count": parsed.skipped_count,
        "affected_count": len(affected),
        "fix_first": [package["fix"] for package in affected[:FIX_LIST_LENGTH]],
        "packages": packages,
    }


async def main(path: str) -> None:
    async with make_client() as client:
        result = await scan_text(Path(path).read_text(encoding="utf-8"), client)

    print(f"\nRisk score: {result['score']} of 100")
    print(f"{result['affected_count']} of {len(result['packages'])} packages affected\n")
    for number, fix in enumerate(result["fix_first"], start=1):
        print(f"{number}. {fix}")
    if not result["affected_count"]:
        print("No known vulnerabilities found.")
    if result["skipped"]:
        print(f"\nNot checked: {', '.join(result['skipped'])}")
        if result["skipped_count"] > len(result["skipped"]):
            print(f"and {result['skipped_count'] - len(result['skipped'])} more")
    for warning in result["warnings"]:
        print(f"\nScan incomplete: {warning}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python scanner.py <file>")
    try:
        asyncio.run(main(sys.argv[1]))
    except (ParseError, LookupFailed, OSError, UnicodeDecodeError) as error:
        sys.exit(f"Scan failed: {error}")
