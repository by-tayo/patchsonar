"""Damaged answers from other sites, oversized uploads and other abuse."""

import asyncio
import json
import time
from collections import deque
from datetime import datetime, timezone
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient

import enrich
import latest
import lookup
import main
import parsers
from parsers import Package, ParseError, lowest_npm_version, parse_file
from scoring import minimum_safe_version, score_vulnerability
from test_app import FILE, RECORD, broken, site  # noqa: F401 (fixtures)

LODASH = Package("lodash", "4.17.15", "npm")
JUNK = [None, 5, "text", [], {}, ["text"], [None], [[1]], {"a": 1}]


def client_for(answer):
    return httpx.AsyncClient(transport=httpx.MockTransport(answer))


def ask(function, answer, *arguments):
    """Run an async function with a client that gets made-up answers."""
    async def run():
        async with client_for(answer) as client:
            return await function(client, *arguments)
    return asyncio.run(run())


def always(data):
    return lambda request: httpx.Response(200, json=data)


@pytest.fixture(autouse=True)
def empty_caches(monkeypatch):
    monkeypatch.setattr(enrich, "_kev_lock", asyncio.Lock())
    enrich._kev_cache.update(cves={}, warning=None, expires=0.0)
    latest._cache.update(feed=None, expires=0.0)


# ---------- Uploaded files ----------

@pytest.mark.parametrize("name", ["a" * 215, "<img src=x>", "a b", "../a", "@a/b/c", ""])
def test_impossible_npm_names_are_skipped(name):
    parsed = parse_file(json.dumps({"dependencies": {name: "1.0.0", "ok": "1.0.0"}}))
    assert parsed.packages == [Package("ok", "1.0.0", "npm")]
    assert parsed.skipped_count == 1
    assert len(parsed.skipped[0]) <= 80


def test_names_are_checked_in_every_kind_of_file():
    bad = "<b>"
    files = [
        {"lockfileVersion": 3, "packages": {f"node_modules/{bad}": {"version": "1.0.0"}}},
        {"lockfileVersion": 1, "dependencies": {bad: {"version": "1.0.0"}}},
        {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:npm/%3Cb%3E@1.0.0"}]},
    ]
    for data in files:
        with pytest.raises(ParseError):
            parse_file(json.dumps(data))


@pytest.mark.parametrize("name", ["q", "_", "@babel/core", "JSONStream", "lodash.merge"])
def test_real_npm_names_are_kept(name):
    assert parse_file(json.dumps({"dependencies": {name: "1.0.0"}})).packages[0].name == name


def test_skipped_list_is_short_but_counts_everything():
    parsed = parse_file("a==1\n" + "!!\n" * 5000)
    assert len(parsed.skipped) == parsers.MAX_SKIPPED
    assert parsed.skipped_count == 5000


@pytest.mark.parametrize("text", ["a==1.0\na>=1.0", "a>=1.0\na==1.0"])
def test_exact_version_beats_an_estimate(text):
    assert parse_file(text).packages == [Package("a", "1.0", "PyPI", estimated=False)]


def test_file_starting_with_a_bracket_is_not_json():
    assert parse_file("[options]\na==1.0").packages == [Package("a", "1.0", "PyPI")]


@pytest.mark.parametrize(
    ("rule", "version"),
    [("==1.2.*", "1.2"), ("~=1.2", "1.2"), (">=1.0,>=2.0", "2.0"), (">=2.0,>=1.0", "2.0"),
     (">=1.9,>=1.10", "1.10"), (">1.0", "1.0")],
)
def test_python_ranges(rule, version):
    assert parse_file(f"a{rule}").packages == [Package("a", version, "PyPI", estimated=True)]


@pytest.mark.parametrize(
    ("version_range", "lowest"),
    [(">=2.0.0 || >=2.0.0-beta.1", "2.0.0-beta.1"),
     (">=2.0.0-beta.10 || >=2.0.0-beta.2", "2.0.0-beta.2"),
     (">=2.0.0-beta || >=2.0.0-1", "2.0.0-1"), ("9" * 50, None)],
)
def test_npm_prereleases(version_range, lowest):
    assert lowest_npm_version(version_range) == lowest


# ---------- Damaged vulnerability records ----------

@pytest.mark.parametrize("junk", JUNK)
@pytest.mark.parametrize("field", ["aliases", "summary", "database_specific", "affected"])
def test_damaged_record_is_still_scored(field, junk):
    group = enrich.merge_duplicates([{**RECORD, field: junk}])[0]
    result = score_vulnerability(LODASH, group, set(), {})
    assert result["score"] > 0
    assert isinstance(result["summary"], str)


@pytest.mark.parametrize("junk", JUNK)
def test_damaged_fix_details_give_no_fix(junk):
    package = {"name": "lodash", "ecosystem": "npm"}
    for affected in (
        {"package": junk},
        {"package": package, "ranges": junk},
        {"package": package, "ranges": [{"events": junk}]},
        {"package": package, "ranges": [{"events": [{"fixed": junk}]}]},
        {"package": package, "versions": ["4.17.15"]},  # lists no fix, as the README says
    ):
        assert minimum_safe_version(LODASH, [[{"id": "X", "affected": [affected]}]])[0] is None


def test_python_names_match_in_any_spelling():
    record = {"id": "X", "affected": [{
        "package": {"name": "Flask_Login", "ecosystem": "PyPI"},
        "ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1.0"}]}],
    }]}
    assert minimum_safe_version(Package("flask-login", "0.1", "PyPI"), [[record]])[0] == "1.0"


# ---------- OSV ----------

@pytest.mark.parametrize("answer", [[], "text", {"results": {}}, {"results": None}, {"results": []}])
def test_damaged_osv_search_is_an_error(answer):
    with pytest.raises(lookup.LookupFailed):
        ask(lookup.find_ids, always(answer), [LODASH])


@pytest.mark.parametrize("answer", [*JUNK, {"vulns": "x"}, {"vulns": [{"id": 5}, {"id": "../x"}, {}]}])
def test_damaged_osv_entries_are_left_out(answer):
    ids, _warnings = ask(lookup.find_ids, always({"results": [answer]}), [LODASH])
    assert ids == {LODASH: set()}


def test_too_many_ids_are_cut_with_a_warning(monkeypatch):
    monkeypatch.setattr(lookup, "MAX_IDS_PER_PACKAGE", 3)
    monkeypatch.setattr(lookup, "MAX_TOTAL_IDS", 5)
    vulns = {"vulns": [{"id": f"X-{n}"} for n in range(10)]}
    packages = [LODASH, Package("a", "1.0.0", "npm"), Package("b", "1.0.0", "npm")]
    ids, warnings = ask(lookup.find_ids, always({"results": [vulns] * 3}), packages)
    assert [len(found) for found in ids.values()] == [3, 2, 0]
    assert len(warnings) == 1


@pytest.mark.parametrize("answer", [*JUNK, {"id": "OTHER"}, {"id": None}])
def test_damaged_osv_record_is_marked_missing(answer):
    record = ask(lookup.fetch_record, always(answer), "GHSA-1")
    assert record == {"id": "GHSA-1", "details_missing": True}


# ---------- KEV and EPSS ----------

def test_damaged_kev_entries_are_left_out():
    items = [None, {}, {"cveID": None}, {"cveID": "nope"}, {"cveID": "CVE-2026-1111"}]
    kev, warning = ask(enrich.load_kev, always({"vulnerabilities": items}))
    assert list(kev) == ["CVE-2026-1111"]
    assert warning is None


@pytest.mark.parametrize("status", [200, 503])
def test_scans_arriving_together_ask_for_kev_once(status):
    calls = []

    async def answer(request):
        calls.append(request)
        await asyncio.sleep(0.01)
        return httpx.Response(status, json={"vulnerabilities": [{"cveID": "CVE-2026-1111"}]})

    async def run():
        async with client_for(answer) as client:
            return await asyncio.gather(*(enrich.load_kev(client) for _ in range(5)))

    results = asyncio.run(run())
    assert len(calls) == 1
    assert all((warning is None) == (status == 200) for _kev, warning in results)


def test_epss_ignores_damaged_rows_and_bad_ids():
    asked = []

    def answer(request):
        asked.append(request.url.params["cve"])
        rows = [None, {}, {"cve": "CVE-2026-1111", "epss": "nan"}, {"cve": 5, "epss": "0.1"},
                {"cve": "CVE-2026-2222", "epss": "0.2"}]
        return httpx.Response(200, json={"data": rows})

    chances, warning = ask(enrich.load_epss, answer, ["CVE-2026-2222", "bad&id"])
    assert asked == ["CVE-2026-2222"]
    assert (chances, warning) == ({"CVE-2026-2222": 0.2}, None)


def test_slow_epss_keeps_what_arrived(monkeypatch):
    monkeypatch.setattr(enrich, "EPSS_TIMEOUT", 0.2)

    async def answer(request):
        cves = request.url.params["cve"].split(",")
        if "CVE-2026-1000" not in cves:
            await asyncio.sleep(5)
        return httpx.Response(200, json={"data": [{"cve": cves[0], "epss": "0.5"}]})

    started = time.monotonic()
    chances, warning = ask(enrich.load_epss, answer, [f"CVE-2026-{n}" for n in range(1000, 1250)])
    assert time.monotonic() - started < 2
    assert chances == {"CVE-2026-1000": 0.5}
    assert "could not be loaded" in warning


# ---------- Latest ----------

def nvd_and(kev_items, nvd_items):
    def answer(request):
        if "known_exploited" in str(request.url):
            return httpx.Response(200, json={"vulnerabilities": kev_items})
        if "nvd" in str(request.url):
            return httpx.Response(
                200, json={"totalResults": len(nvd_items), "vulnerabilities": nvd_items}
            )
        return httpx.Response(200, json={"data": []})
    return answer


def test_damaged_nvd_entries_do_not_hide_the_rest():
    good = {"cve": {"id": "CVE-2026-1111"}}
    bad = [None, {}, {"cve": None}, {"cve": {"id": 5}}]
    items, warning = ask(
        latest.load_new_cves, nvd_and([], [good, *bad]), datetime.now(timezone.utc)
    )
    assert [item["id"] for item in items] == ["CVE-2026-1111"]
    assert "4 of NVD's 5" in warning


@pytest.mark.parametrize("junk", JUNK)
def test_damaged_nvd_fields(junk):
    for cve in (
        {"descriptions": junk, "metrics": junk},
        {"descriptions": [{"lang": "en", "value": junk}] if junk != "text" else []},
        {"metrics": {"cvssMetricV31": junk}},
        {"metrics": {"cvssMetricV31": [{"cvssData": junk}]}},
    ):
        item = latest.from_nvd({"id": "CVE-2026-1111", **cve})
        assert item["summary"] == "No description yet."
        assert item["cvss"] is None


def test_kev_entry_without_a_date():
    kev = [{"cveID": "CVE-2026-1111", "dateAdded": None}, {"cveID": "CVE-2026-2222"}]
    feed = ask(latest.build_feed, nvd_and(kev, []), datetime.now(timezone.utc))
    assert feed["items"] == []


def test_surprise_in_latest_is_a_502_and_then_recovers(site, monkeypatch):  # noqa: F811
    async def crash(*_arguments):
        raise RuntimeError("surprise")

    with monkeypatch.context() as patch:
        patch.setattr(latest, "build_feed", crash)
        assert site.get("/latest").status_code == 502
    assert site.get("/latest").status_code == 502  # waits a minute before asking again
    latest._cache["expires"] = 0.0
    assert site.get("/latest").status_code == 200


def test_old_list_is_kept_when_nvd_goes_down(site, broken):  # noqa: F811
    first = site.get("/latest").json()
    broken.add("nvd.nist.gov")
    latest._cache["expires"] = 0.0
    second = site.get("/latest").json()
    assert second["items"] == first["items"]
    assert "out of date" in second["warnings"][0]


# ---------- Requests ----------

@pytest.mark.parametrize(
    ("headers", "status"),
    [({"Sec-Fetch-Site": "cross-site"}, 403), ({"Sec-Fetch-Site": "same-site"}, 403),
     ({"Sec-Fetch-Site": "same-origin"}, 200), ({"Sec-Fetch-Site": "none"}, 200),
     ({"Origin": "https://evil.example"}, 403), ({"Origin": "null"}, 403),
     ({"Origin": "http://testserver"}, 200), ({}, 200)],
)
def test_other_sites_cannot_start_scans(site, headers, status):  # noqa: F811
    assert site.post("/scan", content=FILE, headers=headers).status_code == status
    assert len(main.recent_scans) == (status == 200)  # blocked ones don't use up the limit


def test_too_many_scans_says_when_to_retry(site):  # noqa: F811
    for _ in range(10):
        site.post("/scan", content=FILE)
    assert site.post("/scan", content=FILE).headers["Retry-After"] == "60"


def request_with(headers=(), chunks=(), host="203.0.113.5"):
    async def stream():
        for chunk in chunks:
            yield chunk
    return SimpleNamespace(
        headers=httpx.Headers(dict(headers)), stream=stream, client=SimpleNamespace(host=host)
    )


def test_oversized_upload_is_refused_before_reading():
    def fail():
        raise AssertionError("the body was read")
    request = request_with({"Content-Length": "3000000"})
    request.stream = fail
    with pytest.raises(main.HTTPException) as error:
        asyncio.run(main.read_text(request))
    assert error.value.status_code == 413


def test_oversized_upload_without_a_length():
    request = request_with(chunks=[b"a" * main.MAX_BYTES, b"a"])
    with pytest.raises(main.HTTPException) as error:
        asyncio.run(main.read_text(request))
    assert error.value.status_code == 413
    assert len(asyncio.run(main.read_text(request_with(chunks=[b"a" * main.MAX_BYTES])))) == main.MAX_BYTES


@pytest.mark.parametrize(
    ("address", "visitor"),
    [("::ffff:203.0.113.5", "203.0.113.5"), ("203.0.113.5", "203.0.113.5"),
     ("2001:db8::1", "2001:db8::/64"), ("unknown", "unknown")],
)
def test_visitor_id(address, visitor):
    assert main.visitor_id(request_with(host=address)) == visitor


def test_visitor_list_stays_small(monkeypatch):
    monkeypatch.setattr(main, "MAX_VISITORS", 3)
    main.recent_scans.clear()
    for visitor in ("a", "b", "a", "c", "d"):
        main.check_rate_limit(visitor)
    assert list(main.recent_scans) == ["a", "c", "d"]  # b scanned longest ago
    main.recent_scans["a"] = deque([time.monotonic() - 61])
    main.check_rate_limit("c")
    assert "a" not in main.recent_scans


def test_only_a_few_scans_run_at_once(site, monkeypatch):  # noqa: F811
    running, most = 0, 0

    async def slow_scan(_text, _client, _system):
        nonlocal running, most
        running += 1
        most = max(most, running)
        await asyncio.sleep(0.01)
        running -= 1
        return {"file_type": "x", "packages": []}

    monkeypatch.setattr(main, "scan_text", slow_scan)
    monkeypatch.setattr(main, "SCANS_PER_MINUTE", 100)

    async def run():
        main.app.state.scan_slots = asyncio.Semaphore(main.SCANS_AT_ONCE)
        transport = httpx.ASGITransport(main.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as visitor:
            return await asyncio.gather(*(visitor.post("/scan", content=FILE) for _ in range(20)))

    assert {response.status_code for response in asyncio.run(run())} == {200}
    assert most == main.SCANS_AT_ONCE


def test_slow_scan_is_a_clear_error(site, monkeypatch):  # noqa: F811
    async def endless(_text, _client, _system):
        await asyncio.sleep(5)

    monkeypatch.setattr(main, "scan_text", endless)
    monkeypatch.setattr(main, "SCAN_TIMEOUT", 0.05)
    response = site.post("/scan", content=FILE)
    assert response.status_code == 503
    assert "nothing was checked" in response.json()["detail"]


def test_headers_on_every_answer(site, monkeypatch):  # noqa: F811
    async def crash(_text, _client, _system):
        raise RuntimeError("surprise")

    assert site.get("/latest").headers["Cache-Control"] == "max-age=60"
    monkeypatch.setattr(main, "scan_text", crash)
    visitor = TestClient(main.app, raise_server_exceptions=False)
    error = visitor.post("/scan", content=FILE)
    assert error.status_code == 500
    assert "surprise" not in error.text
    for response in (site.get("/"), site.get("/nothing-here"), error):
        for name, value in main.SECURITY_HEADERS.items():
            assert response.headers[name] == value


def test_cut_list_marks_the_whole_scan_incomplete(site, monkeypatch):  # noqa: F811
    monkeypatch.setattr(lookup, "MAX_TOTAL_IDS", 0)
    result = site.post("/scan", content=FILE).json()
    assert result["complete"] is False
    assert "may show too few or none" in result["warnings"][0]


def test_only_the_needed_parts_of_a_record_are_kept():
    big = {**RECORD, "details": "x" * 1000, "references": [{}] * 1000}
    big["affected"] = [{**RECORD["affected"][0], "versions": ["1.0.0"] * 1000}]
    record = ask(lookup.fetch_record, always(big), "GHSA-1")
    assert len(json.dumps(record)) < 500
    assert score_vulnerability(LODASH, [record], set(), {})["fixed_in"] == "4.17.21"


def test_impossibly_long_fix_is_ignored():
    fixed = [{"fixed": "5.0.0-" + "a" * 200}, {"fixed": "6.0.0"}]
    record = {**RECORD, "affected": [{**RECORD["affected"][0], "ranges": [{"events": fixed}]}]}
    assert minimum_safe_version(LODASH, [[record]])[0] == "6.0.0"


def test_old_list_is_kept_when_the_update_crashes(site, monkeypatch):  # noqa: F811
    first = site.get("/latest").json()

    async def crash(*_arguments):
        raise RuntimeError("surprise")

    monkeypatch.setattr(latest, "build_feed", crash)
    latest._cache["expires"] = 0.0
    response = site.get("/latest")
    assert response.status_code == 200
    assert response.json()["items"] == first["items"]
    assert response.json()["warnings"] == [latest.STALE]
