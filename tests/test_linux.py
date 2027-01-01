"""Lists of installed Linux packages, with no internet needed."""

import asyncio
import json
from pathlib import Path

import httpx
import pytest

import linux
import lookup
from parsers import Package, ParseError, parse_file
from scoring import minimum_safe_version, summarize_package
from severity import cvss3_score, linux_severity
from test_app import broken, site  # noqa: F401 (fixtures)
from versions import version_key

NOBLE = "Ubuntu:24.04:LTS"

COMMAND = """\
PRETTY_NAME="Ubuntu 24.04.5 LTS"
VERSION_ID="24.04"
ID=ubuntu
ID_LIKE=debian
installed|libssl3t64|3.0.13-0ubuntu3|openssl|3.0.13-0ubuntu3
installed|openssl|3.0.13-0ubuntu3|openssl|3.0.13-0ubuntu3
installed|bsdutils|1:2.39.3-9ubuntu6|util-linux|2.39.3-9ubuntu6
installed|linux-libc-dev|6.8.0-31.31|linux|6.8.0-31.31
config-files|old|1.0|old|1.0
"""

DPKG = """\
Desired=Unknown/Install/Remove/Purge/Hold
| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend
|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)
||/ Name           Version          Architecture Description
+++-==============-================-============-=================================
ii  bash           5.2.21-2ubuntu4  amd64        GNU Bourne Again SHell
hi  libssl3:amd64  3.0.13-0ubuntu3  amd64        Secure Sockets Layer toolkit
rc  removed        1.0-1            amd64        only its settings are left
"""

APT = """\
Listing... Done
bash/noble-updates,now 5.2.21-2ubuntu4 amd64 [installed]
curl/noble-updates 8.5.0-2ubuntu10 amd64
libssl3/noble,now 3.0.13-0ubuntu3 amd64 [installed,automatic]
"""


def test_the_command_groups_packages_by_source():
    parsed = parse_file(COMMAND)
    assert parsed.packages == [
        Package("openssl", "3.0.13-0ubuntu3", NOBLE, installed_as=("libssl3t64", "openssl")),
        Package("util-linux", "2.39.3-9ubuntu6", NOBLE, installed_as=("bsdutils",)),
    ]
    assert (parsed.system, parsed.sources_missing, parsed.kernel_skipped) == (
        "ubuntu-24.04", False, True,
    )


@pytest.mark.parametrize(("text", "system"), [(DPKG, "ubuntu-24.04"), (APT, "")])
def test_dpkg_and_apt_lists(text, system):
    parsed = parse_file(text, system)
    assert [(p.name, p.version, p.ecosystem) for p in parsed.packages] == [
        ("bash", "5.2.21-2ubuntu4", NOBLE), ("libssl3", "3.0.13-0ubuntu3", NOBLE),
    ]
    assert parsed.sources_missing is True


def test_windows_line_endings():
    assert parse_file(COMMAND.replace("\n", "\r\n")) == parse_file(COMMAND)


def test_unknown_system_asks_for_it():
    with pytest.raises(ParseError, match="Pick it in the System menu"):
        parse_file(DPKG)


def test_unsupported_system_is_a_clear_error():
    with pytest.raises(ParseError, match="can't check"):
        parse_file(COMMAND.replace("24.04", "12.10"))
    # The user can still pick the closest one.
    assert parse_file(COMMAND.replace("24.04", "12.10"), "ubuntu-20.04").packages


@pytest.mark.parametrize("text", ["ID=kali\nVERSION_ID=\"2026.4\"\n" + DPKG,
                                  APT.replace("noble-updates", "kali-rolling").replace("noble", "kali-rolling")])
def test_kali_uses_debian_testing(text):
    parsed = parse_file(text)
    assert (parsed.system, parsed.packages[0].ecosystem) == ("kali", "Debian:14")


def test_bad_names_and_versions_are_skipped():
    parsed = parse_file(COMMAND + "installed|<b>|1.0|<b>|1.0\ninstalled|ok|1 0|ok|<i>\n")
    assert len(parsed.packages) == 2
    assert parsed.skipped_count == 2


def test_only_a_kernel_is_an_error():
    with pytest.raises(ParseError, match="only Linux kernel"):
        parse_file("installed|linux-image-6.1|1|linux-signed-amd64|1", "debian-12")


@pytest.mark.parametrize(
    ("name", "kernel"),
    [("linux", True), ("linux-image-6.8.0-31-generic", True), ("linux-signed-hwe-6.8", True),
     ("linux-hwe-6.8", True), ("linux-firmware", False), ("linux-base", False), ("util-linux", False)],
)
def test_kernel_names(name, kernel):
    assert bool(linux.KERNEL.match(name)) is kernel


def test_a_requirements_file_is_not_a_linux_list():
    assert not linux.is_package_list("flask==1.0\nrequests>=2 # a b [installed]\n-r other.txt")


def test_a_full_kali_fits():
    lines = [f"installed|p{n}|1|p{n}|1" for n in range(5001)]
    assert len(parse_file("\n".join(lines[:5000]), "kali").packages) == 5000
    with pytest.raises(ParseError, match="limit is 5000"):
        parse_file("\n".join(lines), "kali")


# ---------- Versions: the same answers as `dpkg --compare-versions` ----------

ORDER = [
    "0~", "0", "0.9", "1.0~~", "1.0~rc1-1", "1.0~rc1-2", "1.0-0~", "1.0", "1.0-1", "1.0-1ubuntu0.2",
    "1.0-1ubuntu0.10", "1.0-1+deb12u1", "1.0a", "1.0+b", "1.2", "1.10", "1:0~", "1:0", "1:0.1", "2:0",
]


def test_debian_version_order():
    keys = [version_key(version, "Debian:12") for version in ORDER]
    assert keys == sorted(keys)
    assert len(set(keys)) == len(keys)
    assert version_key("1.0", NOBLE) == version_key("0:1.00-0", NOBLE)
    assert version_key("1 0", NOBLE) is None


def test_fix_for_the_right_release():
    record = {"id": "UBUNTU-CVE-2024-1", "affected": [
        {"package": {"name": "openssl", "ecosystem": ecosystem},
         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": fixed}]}]}
        for ecosystem, fixed in [("Ubuntu:22.04:LTS", "3.0.2-0ubuntu9"), (NOBLE, "3.0.13-0ubuntu3.10")]
    ]}
    package = Package("openssl", "3.0.13-0ubuntu3.9", NOBLE, installed_as=("libssl3t64",))
    assert minimum_safe_version(package, [[record]])[0] == "3.0.13-0ubuntu3.10"
    assert summarize_package(package, [[record]], set(), {})["installed_as"] == ["libssl3t64"]


# ---------- Severity ----------

@pytest.mark.parametrize(
    ("vector", "score"),
    # Scores that NVD gives for these vectors.
    [("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
     ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
     ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5),
     ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
     ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
     ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
     ("CVSS:3.1/AV:X", None), ("", None), ("nonsense/:/", None)],
)
def test_cvss(vector, score):
    assert cvss3_score(vector) == score


def test_linux_severity():
    cvss = {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}
    unimportant = {"ecosystem_specific": {"urgency": "unimportant"}}
    assert linux_severity({"severity": [cvss]}) == "CRITICAL"
    assert linux_severity({"severity": [cvss, {"type": "Ubuntu", "score": "low"}]}) == "LOW"
    assert linux_severity({"severity": [cvss], "affected": [unimportant]}) == "LOW"
    for junk in (None, 5, "x", [None], [{"type": "CVSS_V3", "score": 5}], []):
        assert linux_severity({"severity": junk, "affected": junk}) is None


# ---------- The whole scan ----------

CVE = {"id": "UBUNTU-CVE-2024-1111", "upstream": ["CVE-2024-1111"], "details": "A bug",
       "severity": [{"type": "Ubuntu", "score": "medium"}],
       "affected": [{"package": {"name": "openssl", "ecosystem": NOBLE},
                     "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.14-1"}]}]}]}
OTHER = {**CVE, "id": "UBUNTU-CVE-2024-2222", "upstream": ["CVE-2024-2222"]}
ADVISORY = {**CVE, "id": "USN-1-1", "upstream": ["CVE-2024-1111", "CVE-2024-2222"]}


def scan_with(records):
    def answer(request):
        if request.url.path.endswith("/querybatch"):
            return httpx.Response(200, json={"results": [{"vulns": [{"id": r["id"]} for r in records]}]})
        return httpx.Response(200, json=next(r for r in records if request.url.path.endswith(r["id"])))

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(answer)) as client:
            package = Package("openssl", "3.0.13-0ubuntu3", NOBLE)
            return (await lookup.find_vulnerabilities(client, [package]))[0][package]
    return asyncio.run(run())


def test_records_get_their_cve_number_and_text():
    (record,) = scan_with([CVE])
    assert record["aliases"] == ["CVE-2024-1111"]
    assert record["summary"] == "A bug"
    assert record["database_specific"]["severity"] == "MODERATE"


def test_an_advisory_is_not_counted_on_top_of_its_cves():
    assert [r["id"] for r in scan_with([CVE, OTHER, ADVISORY])] == [CVE["id"], OTHER["id"]]
    # It stays when it covers something that isn't listed on its own.
    assert [r["id"] for r in scan_with([CVE, ADVISORY])] == [CVE["id"], "USN-1-1"]


def test_scan_page_answer(site):  # noqa: F811
    result = site.post("/scan", content=DPKG).json()
    assert "System menu" in result["detail"]
    result = site.post("/scan?system=ubuntu-24.04", content=DPKG).json()
    assert (result["system"], result["sources_missing"]) == ("ubuntu-24.04", True)
    assert site.post("/scan?system=windows", content=DPKG).status_code == 400


def test_the_page_offers_every_system():
    page = (Path(__file__).parent.parent / "static" / "index.html").read_text(encoding="utf-8")
    for system in linux.SYSTEMS:
        assert f'<option value="{system}">' in page


def test_the_sample_can_be_read():
    path = Path(__file__).parent.parent / "samples" / "old-ubuntu-packages.txt"
    parsed = parse_file(path.read_text(encoding="utf-8"))
    assert "openssl" in [package.name for package in parsed.packages]
    assert json.dumps(parsed.skipped) == "[]"
