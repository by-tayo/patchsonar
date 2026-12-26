import json

import pytest

from parsers import Package, ParseError, lowest_npm_version, parse_file


def test_requirements():
    parsed = parse_file(
        "# a comment\n"
        "Jinja2==2.4.1  # pinned\n"
        "requests[socks]>=2.19.0,<3 ; python_version > '3.8'\n"
        "urllib3==1.26.0 \\\n    --hash=sha256:abc\n"
        "-r other.txt\n"
        "flask\n"
        "not a package!!\n"
    )
    assert parsed.packages == [
        Package("jinja2", "2.4.1", "PyPI"),
        Package("requests", "2.19.0", "PyPI", estimated=True),
        Package("urllib3", "1.26.0", "PyPI"),
    ]
    assert parsed.skipped == ["flask", "not a package!!"]


def test_new_package_lock():
    lock = {
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "my-app", "version": "1.0.0"},
            "node_modules/lodash": {"version": "4.17.15"},
            "node_modules/a/node_modules/@scope/b": {"version": "2.0.0-beta.1"},
            "node_modules/alias": {"name": "real-name", "version": "1.0.0"},
            "node_modules/local": {"link": True},
        },
    }
    assert parse_file(json.dumps(lock)).packages == [
        Package("lodash", "4.17.15", "npm"),
        Package("@scope/b", "2.0.0-beta.1", "npm"),
        Package("real-name", "1.0.0", "npm"),
    ]


def test_old_package_lock():
    lock = {
        "lockfileVersion": 1,
        "dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}},
    }
    assert parse_file(json.dumps(lock)).packages == [
        Package("a", "1.0.0", "npm"),
        Package("b", "2.0.0", "npm"),
    ]


def test_package_json():
    data = {
        "dependencies": {"lodash": "^4.17.0", "exact": "1.2.3", "any": "*"},
        "devDependencies": {"alias": "npm:real@~2.0.0", "local": "file:../x"},
    }
    parsed = parse_file(json.dumps(data))
    assert parsed.packages == [
        Package("lodash", "4.17.0", "npm", estimated=True),
        Package("exact", "1.2.3", "npm"),
        Package("real", "2.0.0", "npm", estimated=True),
    ]
    assert parsed.skipped == ["any", "local"]


@pytest.mark.parametrize(
    ("version_range", "lowest"),
    [("^4.17.0", "4.17.0"), ("1.x", "1.0.0"), ("^2.0.0 || ^1.5.0", "1.5.0"),
     (">=2.0.0-rc.1", "2.0.0-rc.1"), ("<2.0.0", None), ("latest", None)],
)
def test_lowest_npm_version(version_range, lowest):
    assert lowest_npm_version(version_range) == lowest


@pytest.mark.parametrize(
    "text",
    ["", "{broken", "[1, 2]", "{}", '{"lockfileVersion": 3, "packages": {"node_modules/a": 5}}',
     '{"dependencies": ["a"]}', '{"a":' * 100_000, "flask"],
)
def test_bad_files_give_a_clear_error(text):
    with pytest.raises(ParseError):
        parse_file(text)


def test_too_many_packages():
    with pytest.raises(ParseError, match="limit is 1000"):
        parse_file("\n".join(f"package-{n}==1.0" for n in range(1001)))


def test_cyclonedx_sbom():
    sbom = {"bomFormat": "CycloneDX", "components": [
        {"name": "core", "purl": "pkg:npm/%40babel/core@7.0.0?arch=x64", "components": [
            {"name": "Jinja2", "purl": "pkg:pypi/Jinja2@2.4.1"},
        ]},
        {"name": "zlib", "purl": "pkg:deb/debian/zlib@1.2"},
        {"name": "no-purl"},
        "not a component",
    ]}
    parsed = parse_file(json.dumps(sbom))
    assert parsed.file_type == "CycloneDX SBOM"
    assert parsed.packages == [
        Package("@babel/core", "7.0.0", "npm"), Package("jinja2", "2.4.1", "PyPI"),
    ]
    assert parsed.skipped == ["zlib", "no-purl"]


def test_spdx_sbom():
    sbom = {"spdxVersion": "SPDX-2.3", "packages": [
        {"name": "my-app"},
        {"name": "lodash", "externalRefs": [
            {"referenceType": "cpe23Type", "referenceLocator": "cpe:2.3:a:x"},
            {"referenceType": "purl", "referenceLocator": "pkg:npm/lodash@4.17.15"},
        ]},
    ]}
    parsed = parse_file(json.dumps(sbom))
    assert parsed.packages == [Package("lodash", "4.17.15", "npm")]
    assert parsed.skipped == ["my-app"]


@pytest.mark.parametrize("part", [None, 5, "x", {}, [None], [{"externalRefs": 1, "purl": 2}]])
def test_damaged_sbom_is_a_clear_error(part):
    for kind in ({"bomFormat": "CycloneDX", "components": part}, {"spdxVersion": "2", "packages": part}):
        with pytest.raises(ParseError):
            parse_file(json.dumps(kind))
