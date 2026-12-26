"""Small helpers for reading JSON from other sites, which may not look as expected."""


def as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def dicts(value) -> list[dict]:
    """The dicts in a list. Anything else is left out."""
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def strings(value) -> list[str]:
    """The non-empty strings in a list. Anything else is left out."""
    return [s for s in value if isinstance(s, str) and s] if isinstance(value, list) else []
