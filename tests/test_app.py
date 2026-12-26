"""Tests the whole app with made-up answers, so no internet is needed."""

import json

import httpx
import pytest
from fastapi.testclient import TestClient

import enrich
import main

RECORD = {
    "id": "GHSA-1",
    "aliases": ["CVE-2021-23337"],
    "summary": "<img src=x onerror=alert(1)>",
    "database_specific": {"severity": "HIGH"},
    "affected": [{
        "package": {"name": "lodash", "ecosystem": "npm"},
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}],
    }],
}


@pytest.fixture
def broken():
    """Add the name of a data source to make it fail."""
    return set()


@pytest.fixture
def site(monkeypatch, broken):
    def answer(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        for part in broken:
            if part in url:
                return httpx.Response(503)
        if url.endswith("/querybatch"):
            queries = json.loads(request.content)["queries"]
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": "GHSA-1"}]} if q["package"]["name"] == "lodash" else {}
                for q in queries
            ]})
        if "/vulns/" in url:
            return httpx.Response(200, json=RECORD)
        if "known_exploited" in url:
            return httpx.Response(200, json={"vulnerabilities": []})
        return httpx.Response(200, json={"data": [{"cve": "CVE-2021-23337", "epss": "0.5"}]})

    monkeypatch.setattr(
        main, "make_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(answer))
    )
    main.recent_scans.clear()
    enrich._kev_cache.update(cves=None, loaded_at=0.0)
    with TestClient(main.app) as client:
        yield client


FILE = '{"dependencies": {"lodash": "4.17.15", "left-pad": "1.3.0"}}'


def test_scan(site):
    result = site.post("/scan", content=FILE).json()
    assert result["score"] == 60
    assert result["complete"] is True
    assert result["affected_count"] == 1
    assert result["fix_first"] == ["Update lodash from 4.17.15 to 4.17.21 or later."]
    assert [package["name"] for package in result["packages"]] == ["lodash", "left-pad"]


def test_page_and_security_headers(site):
    response = site.get("/")
    assert "Am I affected?" in response.text
    assert "script-src 'self'" in response.headers["Content-Security-Policy"]


def test_osv_down_is_an_error_not_a_clean_result(site, broken):
    broken.add("querybatch")
    response = site.post("/scan", content=FILE)
    assert response.status_code == 502
    assert "nothing was checked" in response.json()["detail"]


@pytest.mark.parametrize("source", ["/vulns/", "known_exploited", "epss"])
def test_partial_failure_is_reported(site, broken, source):
    broken.add(source)
    result = site.post("/scan", content=FILE).json()
    assert result["complete"] is False
    assert result["affected_count"] == 1


def test_bad_uploads(site):
    assert site.post("/scan", content="{broken").status_code == 400
    assert site.post("/scan", content=b"\xff\xfe\x00").status_code == 400
    assert site.post("/scan", content="a" * (main.MAX_BYTES + 1)).status_code == 413


def test_rate_limit(site):
    codes = [site.post("/scan", content=FILE).status_code for _ in range(11)]
    assert codes == [200] * 10 + [429]


def test_visitors_are_counted_separately_on_fly(site, monkeypatch):
    monkeypatch.setenv("FLY_APP_NAME", "patchsonar")
    for number in range(11):
        headers = {"Fly-Client-IP": f"203.0.113.{number}"}
        assert site.post("/scan", content=FILE, headers=headers).status_code == 200


def test_fake_fly_header_is_ignored_elsewhere(site):
    codes = [
        site.post("/scan", content=FILE, headers={"Fly-Client-IP": f"203.0.113.{n}"}).status_code
        for n in range(11)
    ]
    assert codes[-1] == 429
