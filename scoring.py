"""Step 4: turn the facts into a score, a reason and a fix.

This file never touches the internet, which makes it easy to test.
"""

from collections.abc import Container, Iterable

from packaging.utils import canonicalize_name

from enrich import cves_in, names_for
from parsers import MAX_VERSION_LENGTH, Package
from shapes import as_dict, dicts
from versions import version_key

BASE_POINTS = {"CRITICAL": 60, "HIGH": 40, "MODERATE": 20, "LOW": 10, "UNKNOWN": 25}
EPSS_POINTS = 40
MAX_SUMMARY = 500
MAX_ALIASES = 10
FINDING_KEYS = (
    "id", "url", "summary", "severity", "exploited", "malicious", "score", "level", "reason"
)


def level_for(score: int) -> str:
    if score >= 70:
        return "red"
    if score >= 40:
        return "orange"
    if score >= 1:
        return "yellow"
    return "gray"


def severity_of(group: list[dict]) -> str:
    """The highest severity that any record in the group gives."""
    found = []
    for record in group:
        value = as_dict(record.get("database_specific")).get("severity")
        value = "MODERATE" if value == "MEDIUM" else value
        if value in ("CRITICAL", "HIGH", "MODERATE", "LOW"):
            found.append(value)
    return max(found, key=BASE_POINTS.get) if found else "UNKNOWN"


def score_vulnerability(
    package: Package, group: list[dict], kev: Container[str], epss: dict[str, float]
) -> dict:
    """Score one vulnerability. `group` holds every record that describes it."""
    cves = cves_in(group)
    severity = severity_of(group)
    chances = [epss[cve] for cve in cves if cve in epss]
    chance = max(chances) if chances else None
    exploited = any(cve in kev for cve in cves)
    # OSV gives IDs starting with "MAL-" to packages that are malware themselves.
    malicious = any(record["id"].startswith("MAL-") for record in group)

    if malicious:
        score, reason = 100, "This package version is reported as malicious"
    elif exploited:
        score, reason = 100, "Attackers are known to be using this"
    else:
        score = min(100, round(BASE_POINTS[severity] + (chance or 0) * EPSS_POINTS))
        reason = describe(severity, chance)

    summaries = [record.get("summary") for record in group]
    summaries = [s[:MAX_SUMMARY] for s in summaries if isinstance(s, str) and s]
    main_id = cves[0] if cves else group[0]["id"]
    return {
        "id": main_id,
        "ids": sorted(set().union(*(names_for(record) for record in group))),
        "url": f"https://osv.dev/vulnerability/{group[0]['id']}",
        "summary": summaries[0] if summaries else "OSV has no description for this one.",
        "severity": severity.capitalize(),
        "epss": chance,
        "exploited": exploited,
        "malicious": malicious,
        "score": score,
        "level": level_for(score),
        "reason": reason,
        "fixed_in": minimum_safe_version(package, [group])[0],
    }


def describe(severity: str, chance: float | None) -> str:
    if severity == "UNKNOWN":
        text = "Needs review: no severity rating"
    else:
        text = f"{severity.capitalize()} severity"
    if chance is None:
        return f"{text}, no exploitation estimate"
    percent = "under 1%" if chance < 0.01 else f"{chance:.0%}"
    return f"{text}, {percent} chance of exploitation in 30 days"


# ---------- Finding the version that fixes it ----------

def minimum_safe_version(
    package: Package,
    groups: list[list[dict]],
    later: Iterable[tuple[str, list[dict]]] = (),
) -> tuple[str | None, int, int]:
    """Return (version, how many issues it doesn't fix, how many others it has).

    The version is the lowest one that leaves the fewest issues, or None when no
    listed fix clears any. Each group is one issue. `later` holds issues that
    upgrades.py found in newer versions, as (version it was found in, group).
    """
    current = version_key(package.version, package.ecosystem)
    if current is None:
        return None, len(groups), 0
    issues = [ranges_for(package, group, current) for group in groups]
    later_issues = []
    for version, group in later:
        found_in = version_key(version, package.ecosystem)
        later_issues.append((found_in, ranges_for(package, group, found_in)))

    fixes = {
        key: text
        for ranges in issues + [ranges for _found_in, ranges in later_issues]
        for steps in ranges
        for key, kind, text in steps
        if kind == "fixed" and key > current
    }
    best = None, len(issues), 0
    fewest = None
    for key in sorted(fixes):
        # A fix for one issue can still have another. For example, 2.0.0 may fix
        # the first while the second affects 2.0.0 to 2.0.4. So check them all.
        # An issue without usable ranges can't be ruled out, so it stays.
        left = sum(not ranges or is_affected(key, ranges) for ranges in issues)
        others = sum(
            key == found_in or is_affected(key, ranges) for found_in, ranges in later_issues
        )
        if left < len(issues) and (fewest is None or left + others < fewest):
            best, fewest = (fixes[key], left, others), left + others
        if fewest == 0:
            break
    return best


def ranges_for(package: Package, group: list[dict], current) -> list[list[tuple]]:
    """The version ranges that one issue affects, from every record about it.

    `current` is the key of a version that OSV says is affected.
    """
    ranges = []
    for record in group:
        for affected in dicts(record.get("affected")):
            target = as_dict(affected.get("package"))
            if target.get("ecosystem") != package.ecosystem:
                continue
            if not same_name(target.get("name"), package):
                continue
            for version_range in dicts(affected.get("ranges")):
                if version_range.get("type") == "GIT":
                    continue  # these list commits, not versions
                ranges.append(read_events(version_range.get("events"), package.ecosystem))

    covering = [steps for steps in ranges if is_affected(current, [steps])]
    if not covering:
        # OSV says this version is affected, but the ranges start after it. Trust
        # OSV, and count every version up to the later fixes as affected.
        start = (None, "start", "")
        return [[start, *steps] for steps in ranges if has_end(steps, current)]

    # Sometimes one source lists the fix and another hasn't added it yet. Then the
    # range without an end is out of date, and would hide the fix.
    endless = [steps for steps in covering if not has_end(steps, current)]
    if len(endless) < len(covering):
        ranges = [steps for steps in ranges if steps not in endless]
    return ranges


def read_events(events, ecosystem: str) -> list[tuple]:
    """Turn OSV's events into sorted (version key, kind, version) steps."""
    steps = []
    starts = []
    for event in dicts(events):
        for kind in ("introduced", "fixed", "last_affected"):
            if kind not in event:
                continue
            text = event[kind]
            readable = isinstance(text, str) and len(text) <= MAX_VERSION_LENGTH
            key = version_key(text, ecosystem) if readable and text != "0" else None
            if key is not None:
                steps.append((key, kind, text))
            if kind == "introduced":
                starts.append(key)
    steps.sort(key=lambda step: (step[0], step[1] == "introduced"))
    # "0" means from the first version. A missing or unreadable start counts as
    # that too, to be careful.
    if not starts or None in starts:
        steps.insert(0, (None, "start", ""))
    return steps


def is_affected(key, ranges: list[list[tuple]]) -> bool:
    """Whether a version is inside any of the ranges."""
    for steps in ranges:
        inside = False
        for step_key, kind, _text in steps:
            if kind == "start":
                inside = True
            elif kind == "last_affected":
                if key > step_key:
                    inside = False
            elif key >= step_key:
                inside = kind == "introduced"
        if inside:
            return True
    return False


def has_end(steps: list[tuple], current) -> bool:
    return any(kind in ("fixed", "last_affected") and key >= current for key, kind, _ in steps)


def same_name(name, package: Package) -> bool:
    if not isinstance(name, str):
        return False
    if package.ecosystem == "PyPI":  # Flask_Login and flask-login are the same
        return canonicalize_name(name) == canonicalize_name(package.name)
    return name.lower() == package.name.lower()


# ---------- Putting a whole package together ----------

def summarize_package(
    package: Package,
    groups: list[list[dict]],
    kev: Container[str],
    epss: dict[str, float],
    later: Iterable[tuple[str, list[dict]]] = (),
) -> dict:
    vulnerabilities = [score_vulnerability(package, group, kev, epss) for group in groups]
    vulnerabilities = sorted(vulnerabilities, key=lambda v: v["score"], reverse=True)
    score = vulnerabilities[0]["score"] if vulnerabilities else 0
    safe_version, left, others = minimum_safe_version(package, groups, later)
    malicious = any(v["malicious"] for v in vulnerabilities)
    return {
        "name": package.name,
        "version": package.version,
        "ecosystem": package.ecosystem,
        "estimated": package.estimated,
        "installed_as": list(package.installed_as),
        "score": score,
        "level": level_for(score),
        "safe_version": None if malicious else safe_version,
        "fix": fix_sentence(package, vulnerabilities, safe_version, left, others),
        "vulnerabilities": vulnerabilities,
    }


def fix_sentence(
    package: Package, vulnerabilities: list[dict], safe_version: str | None, left: int, others: int
) -> str | None:
    if not vulnerabilities:
        return None
    if any(v["malicious"] for v in vulnerabilities):
        return (
            f"Remove {package.name} {package.version} now. "
            "It is reported as malicious, so treat the computer it ran on as compromised."
        )
    if safe_version is None:
        return f"{package.name} {package.version}: no fix listed yet."

    sentence = f"Upgrade {package.name} {package.version} to >= {safe_version}."
    if left:
        sentence += f" This doesn't fix {left} of its {len(vulnerabilities)} issues."
    if others:
        sentence += f" That version has {others} other known issue{'s' if others > 1 else ''}."
    return sentence


# ---------- Listing each issue once ----------

def list_findings(packages: list[dict], groups: list[list[dict]]) -> list[dict]:
    """One entry per issue, with every package it affects. Worst first.

    `packages` are summaries, sorted from worst to least. `groups` holds the
    records for the whole file, so one issue can cover several packages.
    """
    number_of = {
        name: number
        for number, group in enumerate(groups)
        for record in group
        for name in names_for(record)
    }
    findings: dict[int, dict] = {}
    for package in packages:
        for vulnerability in package["vulnerabilities"]:
            number = number_of[vulnerability["ids"][0]]
            place = {
                "name": package["name"],
                "version": package["version"],
                "estimated": package["estimated"],
                "fixed_in": vulnerability["fixed_in"],
            }
            finding = findings.get(number)
            if finding is None or vulnerability["score"] > finding["score"]:
                # Describe the issue with its worst score.
                places = finding["packages"] if finding else []
                finding = {key: vulnerability[key] for key in FINDING_KEYS}
                finding["packages"] = places
                findings[number] = finding
            finding["packages"].append(place)

    for number, finding in findings.items():
        cves = cves_in(groups[number])
        names = sorted(set().union(*(names_for(record) for record in groups[number])))
        finding["id"] = cves[0] if cves else finding["id"]
        finding["aliases"] = [name for name in names if name != finding["id"]][:MAX_ALIASES]
    return sorted(findings.values(), key=lambda finding: (-finding["score"], finding["id"]))
