"""Works out how severe a Debian or Ubuntu record is.

GitHub writes a word such as HIGH in its records. Ubuntu writes its own priority
somewhere else, and Debian usually gives only a CVSS vector to calculate from.
"""

from shapes import as_dict, dicts

UBUNTU_WORDS = {
    "critical": "CRITICAL", "high": "HIGH", "medium": "MODERATE", "low": "LOW", "negligible": "LOW",
}

# The numbers and formula are from the CVSS 3.1 specification, section 7:
# https://www.first.org/cvss/v3-1/specification-document
CVSS_NUMBERS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0},
    "I": {"H": 0.56, "L": 0.22, "N": 0},
    "A": {"H": 0.56, "L": 0.22, "N": 0},
}
PRIVILEGES = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def linux_severity(record: dict) -> str | None:
    """CRITICAL, HIGH, MODERATE or LOW, or None when the record doesn't say."""
    ratings = [r for r in dicts(record.get("severity")) if isinstance(r.get("score"), str)]
    for rating in ratings:
        if rating.get("type") == "Ubuntu" and rating["score"] in UBUNTU_WORDS:
            return UBUNTU_WORDS[rating["score"]]

    # Debian marks issues that don't matter in practice as unimportant.
    urgencies = {
        str(as_dict(affected.get("ecosystem_specific")).get("urgency"))
        for affected in dicts(record.get("affected"))
    }
    if urgencies == {"unimportant"}:
        return "LOW"

    scores = [cvss3_score(r["score"]) for r in ratings if r.get("type") == "CVSS_V3"]
    score = max((score for score in scores if score is not None), default=0)
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MODERATE"
    return "LOW" if score > 0 else None


def cvss3_score(vector: str) -> float | None:
    """ "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" -> 9.8 """
    parts = dict(part.split(":", 1) for part in vector[:200].split("/") if ":" in part)
    try:
        number = {key: values[parts[key]] for key, values in CVSS_NUMBERS.items()}
        changed = parts["S"] == "C"
        privileges = PRIVILEGES[parts["S"]][parts["PR"]]
    except KeyError:
        return None

    base = 1 - (1 - number["C"]) * (1 - number["I"]) * (1 - number["A"])
    if changed:
        impact = 7.52 * (base - 0.029) - 3.25 * (base - 0.02) ** 15
    else:
        impact = 6.42 * base
    if impact <= 0:
        return 0.0
    ease = 8.22 * number["AV"] * number["AC"] * privileges * number["UI"]
    return round_up(min((impact + ease) * (1.08 if changed else 1), 10))


def round_up(value: float) -> float:
    """Up to one decimal place, done in whole numbers as the specification says."""
    whole = round(value * 100_000)
    return whole / 100_000 if whole % 10_000 == 0 else (whole // 10_000 + 1) / 10
