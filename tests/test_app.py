"""Tests the whole app with made-up answers, so no internet is needed."""

import json
from datetime import datetime, timezone

import httpx
import pytest
from fastapi.testclient import TestClient

import enrich
import latest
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


TODAY = datetime.now(timezone.utc).date()
KEV = [
    {"cveID": "CVE-2026-1111", "dateAdded": "2020-01-01", "vulnerabilityName": "Old"},
    {"cveID": "CVE-2026-2222", "dateAdded": TODAY.isoformat(), "vulnerabilityName": "New"},
]


def nvd_entry(cve, score, status="Received"):
    metric = {"cvssData": {"baseScore": score, "baseSeverity": "HIGH"}}
    return {"cve": {
        "id": cve,
        "vulnStatus": status,
        "descriptions": [{"lang": "es", "value": "Hola"}, {"lang": "en", "value": "Hello"}],
        "metrics": {"cvssMetricV31": [metric]} if score else {},
    }}


NVD = {"totalResults": 4, "vulnerabilities": [
    nvd_entry("CVE-2026-3333", None),
    nvd_entry("CVE-2026-4444", 7.5),
    nvd_entry("CVE-2021-23337", 1.0),
    nvd_entry("CVE-2026-5555", 9.9, status="Rejected"),
]}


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
            return httpx.Response(200, json={"vulnerabilities": KEV})
        if "nvd.nist.gov" in url:
            return httpx.Response(200, json=NVD)
        return httpx.Response(200, json={"data": [{"cve": "CVE-2021-23337", "epss": "0.5"}]})

    monkeypatch.setattr(
        main, "make_client", lambda: httpx.AsyncClient(transport=httpx.MockTransport(answer))
    )
    main.recent_scans.clear()
    enrich._kev_cache.update(cves={}, warning=None, expires=0.0)
    latest._cache.update(feed=None, expires=0.0)
    with TestClient(main.app) as client:
        yield client


FILE = '{"dependencies": {"lodash": "4.17.15", "left-pad": "1.3.0"}}'


def test_scan(site):
    result = site.post("/scan", content=FILE).json()
    assert result["score"] == 60
    assert result["complete"] is True
    assert result["affected_count"] == 1
    assert result["fix_first"] == ["Upgrade lodash 4.17.15 to >= 4.17.21."]
    assert [package["name"] for package in result["packages"]] == ["lodash", "left-pad"]


def test_one_issue_in_two_packages_is_one_finding(site):
    text = json.dumps({"lockfileVersion": 3, "packages": {
        "node_modules/lodash": {"version": "4.17.15"},
        "node_modules/a/node_modules/lodash": {"version": "4.17.20"},
    }})
    result = site.post("/scan", content=text).json()
    assert result["affected_count"] == 2
    (finding,) = result["findings"]
    assert finding["id"] == "CVE-2021-23337"
    assert finding["aliases"] == ["GHSA-1"]
    assert sorted(p["version"] for p in finding["packages"]) == ["4.17.15", "4.17.20"]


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


@pytest.mark.parametrize("header", ["X-Forwarded-For", "Fly-Client-IP", "X-Real-IP"])
def test_fake_address_headers_do_not_reset_the_limit(site, header):
    codes = [
        site.post("/scan", content=FILE, headers={header: f"203.0.113.{n}"}).status_code
        for n in range(11)
    ]
    assert codes == [200] * 10 + [429]


def test_latest_order(site):
    feed = site.get("/latest").json()
    # Exploited, then highest EPSS, then highest CVSS. Old KEV and rejected CVEs are left out.
    assert [item["id"] for item in feed["items"]] == [
        "CVE-2026-2222", "CVE-2021-23337", "CVE-2026-4444", "CVE-2026-3333",
    ]
    assert feed["warnings"] == []
    assert feed["items"][0]["exploited"] is True
    assert feed["items"][2] == {
        "id": "CVE-2026-4444", "summary": "Hello", "cvss": 7.5, "severity": "High",
        "epss": None, "exploited": False,
    }


def test_latest_is_cached(site, broken):
    first = site.get("/latest").json()
    broken.update({"nvd.nist.gov", "epss"})
    assert site.get("/latest").json() == first


def test_latest_without_nvd_still_shows_kev(site, broken):
    broken.add("nvd.nist.gov")
    feed = site.get("/latest").json()
    assert [item["id"] for item in feed["items"]] == ["CVE-2026-2222"]
    assert "NVD didn't answer" in feed["warnings"][0]


def test_latest_with_everything_down(site, broken):
    broken.update({"nvd.nist.gov", "known_exploited"})
    assert site.get("/latest").status_code == 502
