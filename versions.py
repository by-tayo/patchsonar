"""Puts versions in order, so that 4.9.0 comes before 4.17.0."""

import re

from packaging.version import InvalidVersion, Version

# Debian and Ubuntu: an optional number and ":", then letters, digits and . + ~ : -
DEBIAN_VERSION = re.compile(r"^(?:(\d{1,9}):)?([0-9A-Za-z.+~:-]+)$")
NPM_PARTS = re.compile(r"^(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$")


def version_key(version: str, ecosystem: str):
    """Something that sorts correctly, or None when the version can't be read."""
    if ecosystem == "PyPI":
        try:
            return Version(version)
        except InvalidVersion:
            return None
    if ecosystem.startswith(("Debian", "Ubuntu")):
        return debian_key(version)

    match = NPM_PARTS.match(version)
    if not match:
        return None
    major, minor, patch, prerelease = match.groups()
    numbers = (int(major), int(minor), int(patch))
    if prerelease is None:
        return numbers, 1, ()
    # 2.0.0-beta comes before 2.0.0, and beta.2 comes before beta.10.
    # Numbers come before words, as the npm rules say.
    parts = tuple(
        (0, int(part), "") if part.isdigit() and len(part) < 20 else (1, 0, part)
        for part in prerelease.split(".")
    )
    return numbers, 0, parts


def debian_key(version: str):
    """The same order as `dpkg --compare-versions`: 1.0~rc1, 1.0, 1.0-1, 1.0-1ubuntu2."""
    match = DEBIAN_VERSION.match(version)
    if not match:
        return None
    epoch, rest = match.groups()
    upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "")
    return int(epoch or 0), debian_part(upstream), debian_part(revision)


def debian_part(text: str) -> tuple:
    """Split "1.2~rc1" into pairs of (text, number), which are compared in turn."""
    pairs = []
    for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text):
        # "~" comes before the end of the text, which is 0. Letters come next, then the rest.
        order = [-1 if c == "~" else ord(c) if c.isalpha() else ord(c) + 256 for c in letters]
        pairs.append(((*order, 0), int(digits or 0)))
    end = ((0,), 0)
    while pairs and pairs[-1] == end:  # "1.0" and "1.0-0" are the same version
        pairs.pop()
    # Twice, because the first pair of "0~" looks like an end too.
    return *pairs, end, end
