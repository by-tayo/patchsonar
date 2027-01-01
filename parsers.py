"""Step 1: turn an uploaded file into a list of packages.

The upload is only ever read as text. Nothing in it is installed or run.
"""

import json
import re
from dataclasses import dataclass
from urllib.parse import unquote

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

import linux
from versions import version_key

MAX_PACKAGES = 1000
MAX_LINUX_PACKAGES = 5000  # a full Kali has around 3000
MAX_LINE_LENGTH = 2000
MAX_NAME_LENGTH = 214  # npm's own limit
MAX_VERSION_LENGTH = 100
MAX_SKIPPED = 100  # how many skipped names to list; skipped_count has the total

# Some old npm packages have names such as "_" that npm no longer allows.
VALID_NAMES = {
    "npm": re.compile(r"^(@[A-Za-z0-9_~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9_~-][A-Za-z0-9._~-]*$"),
    "PyPI": re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$"),
}

# Matches the start of an npm version or range: ^4.17.0, ~1.2, >=2.0.0, 1.x
NPM_VERSION = re.compile(
    r"^(?P<operator>[\^~>=v\s]*)"
    r"(?P<major>\d+)(?:\.(?P<minor>\d+|[xX*]))?(?:\.(?P<patch>\d+|[xX*]))?"
    r"(?P<prerelease>-[0-9A-Za-z.-]+)?"
)
EXACT_NPM_VERSION = re.compile(r"^\d{1,9}\.\d{1,9}\.\d{1,9}(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$")


class ParseError(ValueError):
    """The file can't be scanned. The message is safe to show to the user."""


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    ecosystem: str  # "npm", "PyPI" or such as "Debian:12", spelled the way OSV expects
    estimated: bool = False  # True when we had to guess from a version range
    installed_as: tuple[str, ...] = ()  # Linux only: ("libssl3", "openssl")


@dataclass
class ParsedFile:
    file_type: str
    packages: list[Package]
    skipped: list[str]  # packages we could not check, up to MAX_SKIPPED
    skipped_count: int = 0  # all of them
    system: str = ""  # Linux only: a key of linux.SYSTEMS
    sources_missing: bool = False  # Linux only: see parse_linux
    kernel_skipped: bool = False  # Linux only


def parse_file(text: str, system: str = "") -> ParsedFile:
    """Work out which kind of file this is, then parse it.

    `system` is the Linux system the user picked, or "" to find it in the text.
    """
    text = text.lstrip("\ufeff")  # some Windows editors add this invisible mark
    if text.lstrip().startswith("{"):
        data = load_json(text)
        if "lockfileVersion" in data:
            parsed = parse_package_lock(data)
        elif data.get("bomFormat") == "CycloneDX" or "spdxVersion" in data:
            parsed = parse_sbom(data)
        else:
            parsed = parse_package_json(data)
    elif linux.is_package_list(text):
        parsed = parse_linux(text, system)
    else:
        parsed = parse_requirements(text)

    remove_bad_names(parsed)
    parsed.packages = remove_repeats(parsed.packages)

    if not parsed.packages:
        raise ParseError(
            "No packages with a version were found. Upload a requirements.txt, "
            "package-lock.json, package.json or SBOM (CycloneDX or SPDX JSON) file, "
            "or a list of installed Linux packages."
        )
    limit = MAX_LINUX_PACKAGES if parsed.system else MAX_PACKAGES
    if len(parsed.packages) > limit:
        raise ParseError(f"This file lists {len(parsed.packages)} packages. The limit is {limit}.")
    return parsed


def load_json(text: str) -> dict:
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        raise ParseError("This file isn't valid JSON.") from None
    return data


def remove_bad_names(parsed: ParsedFile) -> None:
    """Move impossible names and versions to the skipped list, and shorten that list.

    Every kind of file goes through here, so no parser can forget the check.
    """
    good = []
    for package in parsed.packages:
        if (
            len(package.name) <= MAX_NAME_LENGTH
            and len(package.version) <= MAX_VERSION_LENGTH
            and is_valid(package)
        ):
            good.append(package)
        else:
            parsed.skipped.append(package.name)
    parsed.packages = good
    parsed.skipped_count = len(parsed.skipped)
    parsed.skipped = [name[:80] for name in parsed.skipped[:MAX_SKIPPED]]


def is_valid(package: Package) -> bool:
    if package.ecosystem in VALID_NAMES:
        return bool(VALID_NAMES[package.ecosystem].match(package.name))
    names = (package.name, *package.installed_as)
    return all(len(name) <= MAX_NAME_LENGTH and linux.NAME.match(name) for name in names) and (
        version_key(package.version, package.ecosystem) is not None
    )


def remove_repeats(packages: list[Package]) -> list[Package]:
    """Keep one of each package and version. An exact version beats an estimated one."""
    unique: dict[tuple, Package] = {}
    for package in packages:
        key = (package.ecosystem, package.name, package.version)
        if key not in unique or unique[key].estimated:
            unique[key] = package
    return list(unique.values())


# ---------- Linux: installed packages ----------

def parse_linux(text: str, system: str) -> ParsedFile:
    system = system or linux.find_system(text)
    if system is None:
        raise ParseError(
            "This list is from a system PatchSonar can't check. "
            "It covers Ubuntu, Debian and Kali versions in the System menu."
        )
    if system not in linux.SYSTEMS:
        raise ParseError(
            "This list doesn't say which system it is from. Pick it in the System menu, "
            "then scan again."
        )

    found, kernel, sources_missing = linux.read_packages(text)
    if len(found) == 0 and kernel:
        raise ParseError("This list has only Linux kernel packages, which PatchSonar can't check.")
    packages = [
        Package(source, version, linux.SYSTEMS[system], installed_as=tuple(names))
        for (source, version), names in found.items()
    ]
    return ParsedFile(
        "Linux package list", packages, [], system=system,
        sources_missing=sources_missing, kernel_skipped=bool(kernel),
    )


# ---------- Python: requirements.txt ----------

def parse_requirements(text: str) -> ParsedFile:
    packages, skipped = [], []

    # A backslash at the end of a line means "continued on the next line".
    text = re.sub(r"\\\r?\n", " ", text)

    for line in text.splitlines():
        line = re.split(r"(?:^|\s)#", line)[0]  # remove comments
        line = line.split(" --")[0].strip()  # remove options such as --hash
        if not line or line.startswith("-"):
            continue
        if len(line) > MAX_LINE_LENGTH:
            skipped.append(line[:40] + "...")
            continue

        try:
            requirement = Requirement(line)
        except InvalidRequirement:
            skipped.append(line[:80])
            continue

        found = pick_python_version(requirement)
        if found is None:
            skipped.append(requirement.name)
            continue

        version, estimated = found
        name = canonicalize_name(requirement.name)  # Flask_Login -> flask-login
        packages.append(Package(name, version, "PyPI", estimated))

    return ParsedFile("requirements.txt", packages, skipped)


def pick_python_version(requirement: Requirement) -> tuple[str, bool] | None:
    """Return (version, estimated), or None when no version can be worked out."""
    lowest = []
    for rule in requirement.specifier:
        if rule.operator in ("==", "===") and not rule.version.endswith(".*"):
            return rule.version, False
        # "==1.2.*" and "~=1.2" both start at 1.2. It isn't written as 1.2.0,
        # because Python and OSV treat 1.2 and 1.2.0 as the same version.
        # ">1.0" doesn't allow 1.0 itself, but the next version isn't known here.
        # Checking 1.0 may report too much, which is better than too little.
        if rule.operator in ("==", ">=", "~=", ">"):
            lowest.append(rule.version.removesuffix(".*"))
    if not lowest:
        return None
    # Every rule must be met, so the highest one wins:
    # with ">=1.0,>=2.0", only 2.0 and later are allowed.
    return max(lowest, key=lambda version: version_key(version, "PyPI")), True


# ---------- JavaScript: package-lock.json ----------

def parse_package_lock(data: dict) -> ParsedFile:
    if isinstance(data.get("packages"), dict):
        entries = lock_entries_new(data["packages"])
    else:
        entries = lock_entries_old(data.get("dependencies"))

    packages, skipped = [], []
    for name, version in entries:
        if isinstance(version, str) and EXACT_NPM_VERSION.match(version):
            packages.append(Package(name, version, "npm"))
        else:
            skipped.append(name)
    return ParsedFile("package-lock.json", packages, skipped)


def lock_entries_new(entries: dict):
    """npm 7 and later: keys look like "node_modules/a/node_modules/b"."""
    for path, entry in entries.items():
        if "node_modules/" not in path or not isinstance(entry, dict):
            continue  # your own project, not something you installed
        if entry.get("link"):
            continue  # a shortcut to a local folder
        # An alias records the real package name in "name".
        name = entry.get("name") or path.split("node_modules/")[-1]
        if isinstance(name, str):
            yield name, entry.get("version")


def lock_entries_old(dependencies):
    """npm 6 and earlier: dependencies are nested inside each other."""
    to_visit = [dependencies]
    while to_visit:
        current = to_visit.pop()
        if not isinstance(current, dict):
            continue
        for name, entry in current.items():
            if not isinstance(entry, dict):
                continue
            version = entry.get("version")
            if isinstance(version, str) and version.startswith("npm:"):
                name, _, version = version[4:].rpartition("@")
            yield name, version
            to_visit.append(entry.get("dependencies"))


# ---------- JavaScript: package.json ----------

def parse_package_json(data: dict) -> ParsedFile:
    packages, skipped = [], []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        dependencies = data.get(section)
        if not isinstance(dependencies, dict):
            continue
        for name, version_range in dependencies.items():
            if not isinstance(version_range, str) or len(version_range) > 200:
                skipped.append(name)
                continue
            if version_range.startswith("npm:"):  # an alias: "npm:real-name@^1.0.0"
                name, _, version_range = version_range[4:].rpartition("@")

            if EXACT_NPM_VERSION.match(version_range.strip()):
                packages.append(Package(name, version_range.strip(), "npm"))
                continue
            lowest = lowest_npm_version(version_range)
            if name and lowest:
                packages.append(Package(name, lowest, "npm", estimated=True))
            else:
                skipped.append(name or version_range)
    return ParsedFile("package.json", packages, skipped)


def lowest_npm_version(version_range: str) -> str | None:
    """ "^4.17.0" -> "4.17.0", "1.x" -> "1.0.0", "^2.0.0 || ^1.5.0" -> "1.5.0" """
    versions = []
    for option in version_range.split("||"):
        match = NPM_VERSION.match(option.strip())
        if not match:
            continue
        numbers = []
        for part in ("major", "minor", "patch"):
            value = match[part]
            numbers.append(int(value) if value and value.isdigit() else 0)
        versions.append(".".join(str(number) for number in numbers) + (match["prerelease"] or ""))
    # "||" means "or", so the lowest option wins. version_key puts 2.0.0-beta.2
    # before 2.0.0-beta.10, and both before 2.0.0.
    # A version with impossibly long numbers has no key.
    versions = [version for version in versions if version_key(version, "npm")]
    return min(versions, key=lambda version: version_key(version, "npm"), default=None)


# ---------- SBOM: CycloneDX or SPDX, as JSON ----------

def parse_sbom(data: dict) -> ParsedFile:
    """An SBOM names each package with a "purl", such as pkg:npm/lodash@4.17.15"""
    if "spdxVersion" in data:
        file_type, entries = "SPDX SBOM", spdx_entries(data)
    else:
        file_type, entries = "CycloneDX SBOM", cyclonedx_entries(data)

    packages, skipped = [], []
    for label, purl in entries:
        package = package_from_purl(purl)
        if package:
            packages.append(package)
        else:
            skipped.append(str(label)[:80])
    return ParsedFile(file_type, packages, skipped)


def cyclonedx_entries(data: dict):
    to_visit = [data.get("components")]
    while to_visit:
        components = to_visit.pop()
        if not isinstance(components, list):
            continue
        for component in components:
            if not isinstance(component, dict) or component.get("type") == "file":
                continue
            yield component.get("name"), component.get("purl")
            to_visit.append(component.get("components"))  # components can be nested


def spdx_entries(data: dict):
    packages = data.get("packages")
    for package in packages if isinstance(packages, list) else []:
        if not isinstance(package, dict):
            continue
        references = package.get("externalRefs")
        purls = [
            reference.get("referenceLocator")
            for reference in (references if isinstance(references, list) else [])
            if isinstance(reference, dict) and reference.get("referenceType") == "purl"
        ]
        yield package.get("name"), purls[0] if purls else None


def package_from_purl(purl) -> Package | None:
    """Return None for anything that isn't an npm or PyPI package with a version."""
    if not isinstance(purl, str) or len(purl) > MAX_LINE_LENGTH:
        return None
    path = re.split(r"[?#]", purl)[0]  # remove extra details
    kind, _, rest = path.removeprefix("pkg:").partition("/")
    name, _, version = rest.rpartition("@")
    name, version = unquote(name), unquote(version)

    if kind == "npm" and name and EXACT_NPM_VERSION.match(version):
        return Package(name, version, "npm")
    if kind == "pypi" and name and version_key(version, "PyPI"):
        return Package(canonicalize_name(name), version, "PyPI")
    return None
