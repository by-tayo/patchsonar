"""Tests that suggested versions are checked too, with made-up OSV answers."""

import asyncio

import pytest

import upgrades
from lookup import LookupFailed
from parsers import Package
from scoring import summarize_package

DEMO = Package("demo", "1.0.0", "npm")


def issue(osv_id, introduced, fixed):
    return {"id": osv_id, "affected": [{
        "package": {"name": "demo", "ecosystem": "npm"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": introduced}, {"fixed": fixed}]}],
    }]}


FIRST = issue("GHSA-1", "0", "1.5.0")


@pytest.fixture
def check(monkeypatch):
    def run(issues_by_version, warnings=()):
        """Check DEMO's upgrade when OSV knows these issues for each version."""
        async def answer(client, packages):
            return {p: issues_by_version.get(p.version, []) for p in packages}, list(warnings)

        monkeypatch.setattr(upgrades, "find_vulnerabilities", answer)
        later, warning = asyncio.run(upgrades.find_later_issues(None, {DEMO: [[FIRST]]}))
        return summarize_package(DEMO, [[FIRST]], set(), {}, later[DEMO])["fix"], warning

    return run


def test_a_clean_upgrade_is_kept(check):
    assert check({}) == ("Upgrade demo 1.0.0 to >= 1.5.0.", None)


def test_a_new_issue_moves_the_upgrade_higher(check):
    fix, warning = check({
        "1.5.0": [issue("GHSA-2", "1.5.0", "1.6.0")],
        "1.6.0": [issue("GHSA-3", "1.6.0", "1.7.0")],
    })
    assert (fix, warning) == ("Upgrade demo 1.0.0 to >= 1.7.0.", None)


def test_a_new_issue_without_a_fix_is_mentioned(check):
    fix, warning = check({"1.5.0": [{"id": "GHSA-2"}]})
    assert fix == "Upgrade demo 1.0.0 to >= 1.5.0. That version has 1 other known issue."
    assert warning is None


def test_another_report_of_the_same_issue_is_not_new(check):
    fix, _ = check({"1.5.0": [{"id": "PYSEC-1", "aliases": ["GHSA-1"]}]})
    assert fix == "Upgrade demo 1.0.0 to >= 1.5.0."


def test_giving_up_is_reported(check):
    endless = {
        f"1.{n}.0": [issue(f"GHSA-{n}", f"1.{n}.0", f"1.{n + 1}.0")] for n in range(5, 20)
    }
    assert check(endless)[1] == upgrades.NOT_CHECKED
    assert check({}, warnings=["cut"])[1] == upgrades.NOT_CHECKED


@pytest.mark.parametrize("error", [LookupFailed, TimeoutError])
def test_a_failed_check_keeps_the_scan(monkeypatch, error):
    async def fail(client, packages):
        raise error

    monkeypatch.setattr(upgrades, "find_vulnerabilities", fail)
    later, warning = asyncio.run(upgrades.find_later_issues(None, {DEMO: [[FIRST]]}))
    assert later == {DEMO: []}
    assert warning == upgrades.NOT_CHECKED
