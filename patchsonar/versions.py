"""Puts versions in order, so that 4.9.0 comes before 4.17.0."""

import re

from packaging.version import InvalidVersion, Version

NPM_PARTS = re.compile(r"^(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$")


def version_key(version: str, ecosystem: str):
    """Something that sorts correctly, or None when the version can't be read."""
    if ecosystem == "PyPI":
        try:
            return Version(version)
        except InvalidVersion:
            return None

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
