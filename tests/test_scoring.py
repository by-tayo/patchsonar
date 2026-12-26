from enrich import merge_duplicates
from parsers import Package
from scoring import fixed_version, score_vulnerability, summarize_package

LODASH = Package("lodash", "4.17.15", "npm")


def record(osv_id="GHSA-1", severity="HIGH", aliases=("CVE-2021-23337",), fixed=("4.17.21",)):
    return {
        "id": osv_id,
        "aliases": list(aliases),
        "summary": "A problem",
        "database_specific": {"severity": severity},
        "affected": [{
            "package": {"name": "lodash", "ecosystem": "npm"},
            "ranges": [{"type": "SEMVER", "events": [{"fixed": version} for version in fixed]}],
        }],
    }


def score(rec, kev=frozenset(), epss=None):
    return score_vulnerability(LODASH, [rec], set(kev), epss or {})


def test_severity_plus_epss():
    result = score(record(), epss={"CVE-2021-23337": 0.5})
    assert result["score"] == 60  # 40 + 0.5 * 40
    assert result["level"] == "orange"
    assert result["reason"] == "High severity, 50% chance of exploitation in 30 days"


def test_known_exploited_is_always_100():
    assert score(record(severity="LOW"), kev={"CVE-2021-23337"})["score"] == 100


def test_malicious_package():
    result = score(record("MAL-2025-1", severity=None, aliases=(), fixed=()))
    assert result["score"] == 100
    assert summarize_package(LODASH, [result])["fix"].startswith("Remove lodash")


def test_unknown_severity_needs_review():
    result = score(record(severity=None))
    assert result["score"] == 25
    assert result["reason"].startswith("Needs review")


def test_nearest_newer_fix_is_chosen():
    versions = ("3.10.2", "5.0.0", "4.17.21", "4.17.21-beta")
    # A beta counts as older than the finished release.
    assert fixed_version(LODASH, [record(fixed=versions)]) == "4.17.21-beta"
    assert fixed_version(LODASH, [record(fixed=("4.9.0",))]) is None


def test_fix_covers_every_issue():
    found = [score(record(fixed=("4.17.19",))), score(record(fixed=("4.17.21",))), score(record(fixed=()))]
    assert summarize_package(LODASH, found)["fix"] == (
        "Update lodash from 4.17.15 to 4.17.21 or later. 1 of its 3 issues have no fix listed yet."
    )


def test_duplicates_are_merged():
    groups = merge_duplicates([
        record("GHSA-1", aliases=("CVE-2021-1000",)),
        record("PYSEC-9", aliases=("CVE-2021-2000",)),
        record("PYSEC-1", aliases=("CVE-2021-1000",)),
    ])
    assert sorted(len(group) for group in groups) == [1, 2]
