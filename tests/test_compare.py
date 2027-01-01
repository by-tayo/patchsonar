"""The before and after comparison. It is JavaScript, so Node.js runs it here."""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from test_app import broken, site  # noqa: F401 (fixtures)

STATIC = Path(__file__).parent.parent / "static"
NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="Node.js is not installed")


def run_js(expression, *values):
    code = (
        (STATIC / "compare.js").read_text(encoding="utf-8")
        + f"\nconst args = {json.dumps(values)};"
        + f"\nconsole.log(JSON.stringify({expression}));"
    )
    done = subprocess.run([NODE, "-"], input=code, capture_output=True, encoding="utf-8", timeout=30)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


def make_scan(packages, **changes):
    """packages: (name, version, [ids of each issue])"""
    findings = {}
    for name, version, issues in packages:
        for ids in issues:
            finding = findings.setdefault(ids[0], {"id": ids[0], "aliases": ids[1:], "packages": []})
            finding["packages"].append({"name": name, "version": version, "fixed_in": None})
    return {
        "file_type": "Linux package list", "system": "ubuntu-24.04", "sources_missing": False,
        "complete": True, "score": 50, "findings": list(findings.values()),
        "packages": [
            {"name": name, "version": version, "vulnerabilities": [{"ids": ids} for ids in issues]}
            for name, version, issues in packages
        ],
        **changes,
    }


def compare(before, after):
    result = run_js("compareScans(...args)", before, after)
    for key in ("fixed", "added", "open"):
        result[key] = {entry["finding"]["id"]: entry["changes"] for entry in result[key]}
    return result


@needs_node
def test_fixed_new_and_still_open():
    before = make_scan([("openssl", "3.0.1", [["CVE-1"], ["CVE-2"]]), ("old", "1", [["CVE-3"]])])
    after = make_scan([("openssl", "3.0.2", [["CVE-2"], ["CVE-4"]]), ("extra", "5", [["CVE-5"]])])
    assert compare(before, after) == {
        "fixed": {"CVE-1": ["openssl 3.0.1 → 3.0.2"], "CVE-3": ["old 1 is not in the new list"]},
        "added": {"CVE-4": ["openssl 3.0.1 → 3.0.2"], "CVE-5": ["extra 5 was not in the first list"]},
        "open": {"CVE-2": ["openssl 3.0.2: no fix listed yet"]},
        "warnings": [],
    }


@needs_node
def test_an_issue_is_recognized_by_its_other_names():
    before = make_scan([("a", "1", [["GHSA-1"]])])
    after = make_scan([("a", "1", [["CVE-1", "GHSA-1"]])])
    result = compare(before, after)
    assert (result["fixed"], result["added"], list(result["open"])) == ({}, {}, ["CVE-1"])


@needs_node
def test_an_issue_left_in_one_package_is_still_open():
    before = make_scan([("a", "1", [["CVE-1"]]), ("b", "1", [["CVE-1"]])])
    after = make_scan([("a", "2", []), ("b", "1", [["CVE-1"]])])
    result = compare(before, after)
    assert result["fixed"] == {}
    assert result["open"] == {"CVE-1": ["b 1: no fix listed yet"]}


@needs_node
def test_a_changed_report_is_not_called_an_upgrade():
    clean, affected = make_scan([("a", "1", [])]), make_scan([("a", "1", [["CVE-1"]])])
    assert compare(affected, clean)["fixed"] == {"CVE-1": ["a 1 is unchanged, but the report no longer covers it"]}
    assert compare(clean, affected)["added"] == {"CVE-1": ["a 1 is unchanged, but the report is new"]}


@needs_node
@pytest.mark.parametrize(
    ("change", "warning"),
    [({"complete": False}, "incomplete"), ({"sources_missing": True}, "different ways"),
     ({"file_type": "package.json", "system": ""}, "different ways"),
     ({"system": "ubuntu-26.04"}, "checked as ubuntu-24.04 and the new one as ubuntu-26.04")],
)
def test_warnings(change, warning):
    (text,) = compare(make_scan([]), make_scan([], **change))["warnings"]
    assert warning in text


@needs_node
@pytest.mark.parametrize(
    ("before", "after", "fixed", "text"),
    [(100, 64, 3, "dropped by 36"), (20, 60, 0, "rose by 40"),
     (60, 60, 0, "didn't change."), (60, 60, 3, "worst package")],
)
def test_score_change(before, after, fixed, text):
    assert text in run_js("scoreChange(...args)", {"score": before}, {"score": after}, fixed)


@needs_node
def test_real_scan_answers_can_be_compared(site):  # noqa: F811
    old, new = (
        site.post("/scan", content=json.dumps({"dependencies": {name: "4.17.15"}})).json()
        for name in ("lodash", "other")
    )
    result = compare(old, new)
    assert result["fixed"] == {"CVE-2021-23337": ["lodash 4.17.15 is not in the new list"]}
    assert (result["added"], result["open"], result["warnings"]) == ({}, {}, [])


def test_scans_are_never_saved():
    code = (STATIC / "compare.js").read_text(encoding="utf-8") + (STATIC / "app.js").read_text(encoding="utf-8")
    assert not re.search(r"localStorage|sessionStorage|indexedDB|document\.cookie|\.innerHTML", code)
