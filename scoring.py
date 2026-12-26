"""Step 4: turn the facts into a score, a reason and a fix.

This file never touches the internet, which makes it easy to test.
"""

from collections.abc import Container

from packaging.utils import canonicalize_name

from enrich import cves_in
from parsers import MAX_VERSION_LENGTH, Package
from shapes import as_dict, dicts
from versions import version_key

BASE_POINTS = {"CRITICAL": 60, "HIGH": 40, "MODERATE": 20, "LOW": 10, "UNKNOWN": 25}
EPSS_POINTS = 40
MAX_SUMMARY = 500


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
        "url": f"https://osv.dev/vulnerability/{group[0]['id']}",
        "summary": summaries[0] if summaries else "OSV has no description for this one.",
        "severity": severity.capitalize(),
        "epss": chance,
        "exploited": exploited,
        "malicious": malicious,
        "score": score,
        "level": level_for(score),
        "reason": reason,
        "fixed_in": fixed_version(package, group),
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

def fixed_version(package: Package, group: list[dict]) -> str | None:
    """The nearest fixed version that is newer than the one in use."""
    current = version_key(package.version, package.ecosystem)
    if current is None:
        return None

    newer = []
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
                for event in dicts(version_range.get("events")):
                    fixed = event.get("fixed")
                    if not isinstance(fixed, str) or len(fixed) > MAX_VERSION_LENGTH:
                        continue
                    key = version_key(fixed, package.ecosystem)
                    if key is not None and key > current:
                        newer.append((key, fixed))
    return min(newer)[1] if newer else None


def same_name(name, package: Package) -> bool:
    if not isinstance(name, str):
        return False
    if package.ecosystem == "PyPI":  # Flask_Login and flask-login are the same
        return canonicalize_name(name) == canonicalize_name(package.name)
    return name.lower() == package.name.lower()


# ---------- Putting a whole package together ----------

def summarize_package(package: Package, vulnerabilities: list[dict]) -> dict:
    vulnerabilities = sorted(vulnerabilities, key=lambda v: v["score"], reverse=True)
    score = vulnerabilities[0]["score"] if vulnerabilities else 0
    return {
        "name": package.name,
        "version": package.version,
        "ecosystem": package.ecosystem,
        "estimated": package.estimated,
        "score": score,
        "level": level_for(score),
        "fix": fix_sentence(package, vulnerabilities),
        "vulnerabilities": vulnerabilities,
    }


def fix_sentence(package: Package, vulnerabilities: list[dict]) -> str | None:
    if not vulnerabilities:
        return None
    if any(v["malicious"] for v in vulnerabilities):
        return (
            f"Remove {package.name} {package.version} now. "
            "It is reported as malicious, so treat the computer it ran on as compromised."
        )

    fixes = [v["fixed_in"] for v in vulnerabilities if v["fixed_in"]]
    if not fixes:
        return f"{package.name} {package.version}: no fix listed yet."

    # The highest of the fixes covers every problem that has one.
    best = max(fixes, key=lambda fix: version_key(fix, package.ecosystem))
    sentence = f"Update {package.name} from {package.version} to {best} or later."
    missing = len(vulnerabilities) - len(fixes)
    if missing:
        sentence += f" {missing} of its {len(vulnerabilities)} issues have no fix listed yet."
    return sentence
