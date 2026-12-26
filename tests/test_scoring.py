from enrich import merge_duplicates
from parsers import Package
from scoring import list_findings, minimum_safe_version, score_vulnerability, summarize_package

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


def summarize(*groups):
    return summarize_package(LODASH, list(groups), set(), {})


def issue(*ranges, osv_id="GHSA-1", end="fixed"):
    """A record that affects each (introduced, end) range. An end of None means no end."""
    made = record(osv_id)
    made["affected"][0]["ranges"] = [
        {"type": "SEMVER", "events": [{"introduced": start}] + ([{end: stop}] if stop else [])}
        for start, stop in ranges
    ]
    return made


def safe(*groups):
    return minimum_safe_version(LODASH, groups)[:2]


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
    package = summarize([record("MAL-2025-1", severity=None, aliases=(), fixed=("5.0.0",))])
    assert package["fix"].startswith("Remove lodash")
    assert package["safe_version"] is None  # never suggest upgrading malware


def test_unknown_severity_needs_review():
    result = score(record(severity=None))
    assert result["score"] == 25
    assert result["reason"].startswith("Needs review")


def test_nearest_newer_fix_is_chosen():
    # A beta counts as older than the finished release.
    branches = [("0", "3.10.2"), ("4.0.0", "4.17.21-beta"), ("5.0.0-a", "5.0.0")]
    assert safe([issue(*branches)]) == ("4.17.21-beta", 0)
    assert safe([issue(("0", "4.9.0"))]) == (None, 1)


def test_fix_covers_every_issue():
    package = summarize(
        [record(fixed=("4.17.19",))], [record(fixed=("4.17.21",))], [record(fixed=())]
    )
    assert package["safe_version"] == "4.17.21"
    assert package["fix"] == (
        "Upgrade lodash 4.17.15 to >= 4.17.21. This doesn't fix 1 of its 3 issues."
    )


def test_no_fix_at_all():
    package = summarize([record(fixed=())])
    assert package["safe_version"] is None
    assert package["fix"] == "lodash 4.17.15: no fix listed yet."


def test_duplicates_are_merged():
    groups = merge_duplicates([
        record("GHSA-1", aliases=("CVE-2021-1000",)),
        record("PYSEC-9", aliases=("CVE-2021-2000",)),
        record("PYSEC-1", aliases=("CVE-2021-1000",)),
    ])
    assert sorted(len(group) for group in groups) == [1, 2]


# ---------- Minimum safe version ----------

def test_a_fix_that_has_another_issue_is_skipped():
    # 5.0.0 is the highest fix, but the second issue still affects it.
    first = [issue(("0", "5.0.0"))]
    second = [issue(("0", "4.17.19"), ("5.0.0", "5.0.4"))]
    assert safe(first, second) == ("5.0.4", 0)


def test_the_lowest_version_that_works_is_chosen():
    first = [issue(("0", "4.17.19"), ("5.0.0", "5.0.4"))]
    second = [issue(("0", "4.17.21"), ("5.0.0", "5.0.9"))]
    assert safe(first, second) == ("4.17.21", 0)


def test_versions_after_the_last_affected_one_are_clear():
    last = [issue(("0", "4.17.20"), end="last_affected")]
    assert safe(last) == (None, 1)  # OSV doesn't name the version that fixes it
    assert safe(last, [issue(("0", "4.17.20"))]) == ("4.17.20", 1)  # 4.17.20 is still affected
    assert safe(last, [issue(("0", "4.17.21"))]) == ("4.17.21", 0)


def test_sources_that_disagree():
    # The later fix wins, but a source that lists no fix doesn't hide the other's.
    assert safe([issue(("0", "4.17.19")), issue(("0", "4.17.21"))]) == ("4.17.21", 0)
    assert safe([issue(("0", None)), issue(("0", "4.17.21"))]) == ("4.17.21", 0)


def test_an_issue_that_comes_back_in_a_later_version():
    unfixed_later = [issue(("0", "4.17.19"), ("5.0.0", None))]
    assert safe(unfixed_later) == ("4.17.19", 0)
    assert safe(unfixed_later, [issue(("0", "5.1.0"))]) == ("4.17.19", 1)


def test_ranges_that_miss_the_installed_version_are_not_trusted():
    odd = [issue(("0", "4.0.0"))]
    assert safe(odd, [issue(("0", "4.17.21"))]) == ("4.17.21", 1)
    # As with CVE-2022-45199: pillow 9.0.0 is affected, but the range starts at 9.2.0.
    assert safe([issue(("4.17.18", "4.17.19"))]) == ("4.17.19", 0)


def test_python_versions():
    made = issue(("0", "2.10"))
    made["affected"][0]["package"] = {"name": "Demo_Pkg", "ecosystem": "PyPI"}
    package = Package("demo-pkg", "2.9", "PyPI")
    assert minimum_safe_version(package, [[made]])[:2] == ("2.10", 0)
    assert minimum_safe_version(Package("other", "2.9", "PyPI"), [[made]])[:2] == (None, 1)


# ---------- One finding per issue ----------

def test_a_later_record_can_join_two_groups():
    groups = merge_duplicates([
        record("GHSA-1", aliases=("CVE-2021-1000",)),
        record("PYSEC-1", aliases=()),
        record("PYSEC-2", aliases=("CVE-2021-1000", "PYSEC-1")),
    ])
    assert [[r["id"] for r in group] for group in groups] == [["GHSA-1", "PYSEC-1", "PYSEC-2"]]


def test_findings_use_the_worst_score():
    low, high = record("GHSA-1", severity="LOW"), record("PYSEC-1", severity="HIGH")
    packages = [
        summarize_package(Package(name, "4.17.15", "npm"), [[rec]], set(), {})
        for name, rec in (("first", low), ("lodash", high))
    ]
    (finding,) = list_findings(packages, merge_duplicates([low, high]))
    assert (finding["id"], finding["severity"], finding["score"]) == ("CVE-2021-23337", "High", 40)
    assert finding["aliases"] == ["GHSA-1", "PYSEC-1"]
    assert [(p["name"], p["fixed_in"]) for p in finding["packages"]] == [
        ("first", None), ("lodash", "4.17.21"),
    ]
