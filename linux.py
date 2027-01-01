"""Step 1 for Linux: read the list of packages installed on Ubuntu, Debian or Kali.

It understands the output of the command shown on the page, of `dpkg -l` and of
`apt list --installed`. PatchSonar never runs these commands itself.
"""

import re

# The systems on the page, and what OSV calls them. OSV doesn't cover Kali. Kali is
# built from Debian testing, which is Debian 14, so that is the closest match.
SYSTEMS = {
    "ubuntu-26.10": "Ubuntu:26.10",
    "ubuntu-26.04": "Ubuntu:26.04:LTS",
    "ubuntu-24.04": "Ubuntu:24.04:LTS",
    "ubuntu-22.04": "Ubuntu:22.04:LTS",
    "ubuntu-20.04": "Ubuntu:20.04:LTS",
    "debian-13": "Debian:13",
    "debian-12": "Debian:12",
    "debian-11": "Debian:11",
    "kali": "Debian:14",
}

# `apt list` shows the release's code name, as in "bash/noble-updates,now".
CODE_NAMES = {
    "resolute": "ubuntu-26.04", "noble": "ubuntu-24.04", "jammy": "ubuntu-22.04",
    "focal": "ubuntu-20.04", "trixie": "debian-13", "bookworm": "debian-12",
    "bullseye": "debian-11", "kali": "kali",
}

MAX_LINE = 2000
NAME = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")
DPKG_STATUS = re.compile(r"^[uihrp][ncHUFWti]R?$")

# A kernel has thousands of reported vulnerabilities, more than one scan can list.
KERNEL = re.compile(
    r"^linux(-(image|headers|modules|tools|cloud-tools|buildinfo|kbuild|libc-dev|source|"
    r"signed|meta|restricted|generic|virtual|lowlatency|hwe|aws|azure|gcp|gke|ibm|kvm|"
    r"nvidia|oem|oracle|raspi|realtime|riscv)([-.].*)?)?$"
)


def read_line(line: str) -> tuple[str, str, str, str] | None:
    """Return (package, version, source, source version) for an installed package.

    The source is empty when the line doesn't say it. Other lines give None.
    """
    if len(line) > MAX_LINE:
        return None

    # The page's command: installed|libssl3|3.0.2-1|openssl|3.0.2-1
    parts = line.strip().split("|")
    if len(parts) == 5:
        return tuple(parts[1:]) if parts[0] == "installed" else None

    words = line.split()
    if len(words) < 4:
        return None

    # dpkg -l: ii  libssl3:amd64  3.0.2-1  amd64  a description
    # The second letter is "i" when the package is installed. "rc" was removed.
    if DPKG_STATUS.match(words[0]):
        if words[0][1] not in "iWt":
            return None
        return words[1].split(":")[0], words[2], "", ""

    # apt list: libssl3/jammy-updates,now 3.0.2-1 amd64 [installed,automatic]
    name, slash, _suites = words[0].partition("/")
    if slash and words[3].startswith("[installed"):
        return name, words[1], "", ""
    return None


def is_package_list(text: str) -> bool:
    return any(read_line(line) for line in text.splitlines())


def find_system(text: str) -> str | None:
    """The system the list says it is from: "" if it doesn't say, None if not supported."""
    facts = dict(re.findall(r'^(ID|VERSION_ID)="?([\w.-]{1,40})"?\s*$', text, re.MULTILINE))
    if "ID" in facts:
        name = facts["ID"]
        if name != "kali":
            name += "-" + facts.get("VERSION_ID", "")
        return name if name in SYSTEMS else None

    suites = re.findall(r"^[a-z0-9][a-z0-9+.-]{1,99}/([a-z]{1,20})", text, re.MULTILINE)
    found = {CODE_NAMES[suite] for suite in suites if suite in CODE_NAMES}
    return found.pop() if len(found) == 1 else ""


def read_packages(text: str):
    """Return ({(source, version): installed names}, kernel names, whether sources are missing).

    Debian and Ubuntu report vulnerabilities by source package. One source, such as
    openssl, is installed as several packages, such as openssl and libssl3.
    """
    packages: dict[tuple[str, str], list[str]] = {}
    kernel = []
    sources_missing = False
    for line in text.splitlines():
        entry = read_line(line)
        if entry is None:
            continue
        name, version, source, source_version = entry
        if not source:
            sources_missing = True
            source, source_version = name, version
        if KERNEL.match(source) or KERNEL.match(name):
            kernel.append(name)
            continue
        names = packages.setdefault((source, source_version), [])
        if name not in names:
            names.append(name)
    return packages, kernel, sources_missing
